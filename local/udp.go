package local

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	udpPacketMaxSize     = 65535
	udpPacketConcurrency = 1024
	udpSessionIdle       = 2 * time.Minute
	udpSessionGCPeriod   = 30 * time.Second
	sessionTouchInterval = int64(time.Second)
)

var errSessionEvicted = errors.New("UDP session evicted before initialization completed")

var udpBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, udpPacketMaxSize+socks5UDPMaxHeaderLen)
		return &buf
	},
}

func getUDPBuf() *[]byte {
	return udpBufPool.Get().(*[]byte)
}

func putUDPBuf(p *[]byte) {
	if p != nil && cap(*p) >= udpPacketMaxSize+socks5UDPMaxHeaderLen {
		udpBufPool.Put(p)
	}
}

type udpForwarder interface {
	Start()
	// The payload is buf[headroom:]. The prefix is writable for encapsulation.
	WriteWithHeadroom(buf []byte, headroom int) error
	Close() error
}

type udpSessionKey struct {
	client netip.AddrPort
	token  uint32
	// The registry can reuse an expired token for another destination.
	dest netip.AddrPort
}

type udpSession struct {
	udpSessionKey
	tokenOOB  []byte
	forwarder udpForwarder
	ready     chan struct{}
	initErr   error
	lastSeen  atomic.Int64 // monotonic nanoseconds since monotonicEpoch
}

func (s *udpSession) touch(now time.Time) {
	s.lastSeen.Store(monotonicNano(now))
}

func (s *udpSession) touchIfStale(now time.Time) {
	nowNano := monotonicNano(now)
	if prev := s.lastSeen.Load(); nowNano < prev || nowNano-prev >= sessionTouchInterval {
		s.lastSeen.Store(nowNano)
	}
}

// UDPProxy forwards local UDP packets to their registered destinations.
type UDPProxy struct {
	local *Local

	conn *net.UDPConn

	ctx           context.Context
	cancel        context.CancelFunc
	startOnce     sync.Once
	closeOnce     sync.Once
	mu            sync.RWMutex
	sessions      map[udpSessionKey]*udpSession
	socks5Clients map[netip.AddrPort]*socks5UDPClient
	packetSem     chan struct{}
}

func enableIPv4Pktinfo(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

const cmsgWordSize = int(unsafe.Sizeof(uintptr(0)))

func cmsgAlignOf(salen int) int {
	return (salen + cmsgWordSize - 1) &^ (cmsgWordSize - 1)
}

var (
	pktinfoDataLen  = int(unsafe.Sizeof(syscall.Inet4Pktinfo{}))
	pktinfoHdrLen   = syscall.CmsgLen(0)
	pktinfoCmsgLen  = syscall.CmsgLen(pktinfoDataLen)
	pktinfoOOBSpace = syscall.CmsgSpace(pktinfoDataLen)
)

func parseIPv4PktinfoDst(oob []byte) (uint32, bool) {
	for len(oob) >= pktinfoHdrLen {
		hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
		cmsgLen := int(hdr.Len)
		if cmsgLen < pktinfoHdrLen || cmsgLen > len(oob) {
			break
		}
		if hdr.Level == syscall.IPPROTO_IP && hdr.Type == syscall.IP_PKTINFO &&
			cmsgLen >= pktinfoHdrLen+pktinfoDataLen {
			info := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&oob[pktinfoHdrLen]))
			return binary.BigEndian.Uint32(info.Addr[:]), true
		}
		step := cmsgAlignOf(cmsgLen)
		if step <= 0 || step > len(oob) {
			break
		}
		oob = oob[step:]
	}
	return 0, false
}

func buildIPv4PktinfoOOB(token uint32) []byte {
	oob := make([]byte, pktinfoOOBSpace)
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = syscall.IPPROTO_IP
	hdr.Type = syscall.IP_PKTINFO
	hdr.SetLen(pktinfoCmsgLen)
	info := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&oob[pktinfoHdrLen]))
	binary.BigEndian.PutUint32(info.Spec_dst[:], token)
	return oob
}

// ListenUDPProxy binds a generic UDP listener for token-routed datagrams.
func (l *Local) ListenUDPProxy() (*UDPProxy, int, error) {
	udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, 0, fmt.Errorf("listen UDP proxy: %w", err)
	}
	if err := enableIPv4Pktinfo(udp4); err != nil {
		_ = udp4.Close()
		return nil, 0, fmt.Errorf("enable UDP destination control message: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &UDPProxy{
		local:         l,
		conn:          udp4,
		ctx:           ctx,
		cancel:        cancel,
		sessions:      make(map[udpSessionKey]*udpSession),
		socks5Clients: make(map[netip.AddrPort]*socks5UDPClient),
		packetSem:     make(chan struct{}, udpPacketConcurrency),
	}

	port := udp4.LocalAddr().(*net.UDPAddr).Port
	return p, port, nil
}

// StartUDPProxy starts a generic UDP listener for token-routed datagrams.
func (l *Local) StartUDPProxy() (*UDPProxy, int, error) {
	p, port, err := l.ListenUDPProxy()
	if err != nil {
		return nil, 0, err
	}
	p.Start()
	return p, port, nil
}

// Start serves packets on a listener that was already bound by ListenUDPProxy.
func (p *UDPProxy) Start() {
	if p == nil {
		return
	}
	p.startOnce.Do(func() {
		go p.serve()
		go p.gcLoop()
		port := p.conn.LocalAddr().(*net.UDPAddr).Port
		log.Infof("graftcp UDP proxy started on 0.0.0.0:%d", port)
	})
}

func (p *UDPProxy) Close() error {
	if p == nil {
		return nil
	}

	var closeErr error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.cancel()
		sessions := p.sessions
		p.sessions = nil
		socks5Clients := p.socks5Clients
		p.socks5Clients = nil
		for _, c := range socks5Clients {
			c.byDest = nil
		}
		p.mu.Unlock()

		for _, c := range socks5Clients {
			if err := c.assoc.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		for _, session := range sessions {
			if session.forwarder != nil {
				if err := session.forwarder.Close(); err != nil && closeErr == nil {
					closeErr = err
				}
			}
		}
		if err := p.conn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	})
	return closeErr
}

func (p *UDPProxy) serve() {
	buf := make([]byte, socks5UDPMaxHeaderLen+udpPacketMaxSize)
	oob := make([]byte, pktinfoOOBSpace)
	for {
		n, oobn, _, src, err := p.conn.ReadMsgUDPAddrPort(buf[socks5UDPMaxHeaderLen:], oob)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("UDP proxy read err: %s", err.Error())
			}
			return
		}
		token, ok := parseIPv4PktinfoDst(oob[:oobn])
		if !ok {
			if logEnabled() {
				log.Errorf("UDP proxy missing destination address for %s", src.String())
			}
			continue
		}
		if !isManagedLoopbackTokenValue(token) {
			if logEnabled() {
				log.Debugf("UDP proxy ignoring packet for non-token destination %s from %s",
					tokenToIP(token).String(), src.String())
			}
			continue
		}
		client := canonicalAddrPort(src)

		// Fast path: established, ready session writes synchronously in FIFO
		// order without copying the payload or spawning a goroutine.
		dest, ok := p.local.udpRoutes.LookupToken(token)
		if !ok {
			if logEnabled() {
				log.Errorf("UDP proxy route lookup failed for token %s from %s",
					tokenToIP(token).String(), client.String())
			}
			continue
		}
		key := udpSessionKey{client: client, token: token, dest: dest}
		p.mu.RLock()
		session := p.sessions[key]
		ready := session != nil && session.forwarder != nil
		p.mu.RUnlock()
		if ready {
			session.touchIfStale(time.Now())
			p.writePacket(session, buf[:socks5UDPMaxHeaderLen+n])
			continue
		}

		select {
		case p.packetSem <- struct{}{}:
			pktBuf := getUDPBuf()
			packet := (*pktBuf)[:socks5UDPMaxHeaderLen+n]
			copy(packet[socks5UDPMaxHeaderLen:], buf[socks5UDPMaxHeaderLen:])
			go func() {
				defer func() {
					putUDPBuf(pktBuf)
					<-p.packetSem
				}()
				p.handlePacket(key, packet)
			}()
		default:
			if logEnabled() {
				log.Warnf("UDP proxy dropping packet for %s from %s: handlers busy",
					tokenToIP(token).String(), client.String())
			}
		}
	}
}

func (p *UDPProxy) handlePacket(key udpSessionKey, buf []byte) {
	session, err := p.getSession(key)
	if err != nil {
		if logEnabled() && !errors.Is(err, net.ErrClosed) && !errors.Is(err, errSessionEvicted) {
			log.Errorf("UDP proxy session for %s -> %s err: %s", key.client.String(), key.dest.String(), err.Error())
		}
		return
	}
	p.writePacket(session, buf)
}

func (p *UDPProxy) writePacket(session *udpSession, buf []byte) {
	if err := session.forwarder.WriteWithHeadroom(buf, socks5UDPMaxHeaderLen); err != nil {
		if logEnabled() {
			log.Errorf("UDP proxy write for %s -> %s err: %s", session.client.String(), session.dest.String(), err.Error())
		}
		p.removeSession(session)
	}
}

// The first packet's worker initializes the session. Only other workers for
// the same key wait on ready. The listener never waits for a handshake.
func (p *UDPProxy) getSession(key udpSessionKey) (*udpSession, error) {
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	if session := p.sessions[key]; session != nil {
		session.touch(time.Now())
		p.mu.Unlock()
		select {
		case <-session.ready:
			if session.initErr != nil {
				return nil, session.initErr
			}
			return session, nil
		case <-p.ctx.Done():
			return nil, net.ErrClosed
		}
	}
	session := &udpSession{
		udpSessionKey: key,
		tokenOOB:      buildIPv4PktinfoOOB(key.token),
		ready:         make(chan struct{}),
	}
	session.touch(time.Now())
	p.sessions[key] = session
	p.mu.Unlock()

	forwarder, err := p.newUDPForwarder(session)

	p.mu.Lock()
	if stateErr := p.checkSessionLocked(session); stateErr != nil {
		err = stateErr
	} else if err != nil {
		delete(p.sessions, key)
	} else {
		session.forwarder = forwarder
		forwarder.Start()
	}
	session.initErr = err
	close(session.ready)
	p.mu.Unlock()

	if err != nil {
		if forwarder != nil {
			_ = forwarder.Close()
		}
		return nil, err
	}
	return session, nil
}

// Close clears the session map, so check cancellation before eviction.
func (p *UDPProxy) checkSessionLocked(session *udpSession) error {
	if p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if p.sessions[session.udpSessionKey] != session {
		return errSessionEvicted
	}
	return nil
}

func (p *UDPProxy) sendToClient(payload []byte, tokenOOB []byte, client netip.AddrPort) error {
	_, _, err := p.conn.WriteMsgUDPAddrPort(payload, tokenOOB, client)
	return err
}

func (p *UDPProxy) removeSession(session *udpSession) {
	p.mu.Lock()
	if p.sessions[session.udpSessionKey] != session {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, session.udpSessionKey)
	p.mu.Unlock()
	if session.forwarder != nil {
		_ = session.forwarder.Close()
	}
}

func (p *UDPProxy) gcLoop() {
	ticker := time.NewTicker(udpSessionGCPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			p.closeIdleSessions(time.Now())
		case <-p.ctx.Done():
			return
		}
	}
}

func (p *UDPProxy) closeIdleSessions(now time.Time) {
	var expired []*udpSession
	nowNano := monotonicNano(now)
	maxIdleNano := udpSessionIdle.Nanoseconds()

	p.mu.Lock()
	for key, session := range p.sessions {
		if nowNano-session.lastSeen.Load() > maxIdleNano {
			delete(p.sessions, key)
			expired = append(expired, session)
		}
	}
	p.mu.Unlock()

	for _, session := range expired {
		if logEnabled() {
			log.Infof("UDP proxy session idle timeout: %s -> %s", session.client.String(), session.dest.String())
		}
		if session.forwarder != nil {
			_ = session.forwarder.Close()
		}
	}
	p.local.udpRoutes.SweepIdle(now, udpSessionIdle)
}

func (p *UDPProxy) newUDPForwarder(session *udpSession) (udpForwarder, error) {
	l := p.local
	switch l.selectMode {
	case OnlyHTTPProxyMode:
		return nil, fmt.Errorf("HTTP proxy mode does not support UDP")
	case DirectMode:
		return newDirectUDPForwarder(p, session)
	case OnlySocks5Mode:
		return p.newSocks5UDPForwarder(session)
	default:
		if l.socks5Addr != "" {
			forwarder, err := p.newSocks5UDPForwarder(session)
			if err == nil {
				return forwarder, nil
			}
			// A replacement can take over during the shared handshake.
			p.mu.RLock()
			stateErr := p.checkSessionLocked(session)
			p.mu.RUnlock()
			if stateErr != nil {
				return nil, stateErr
			}
			log.Infof("SOCKS5 UDP associate failed for %s, fallback direct: %s", session.dest.String(), err.Error())
		}
		return newDirectUDPForwarder(p, session)
	}
}

type directUDPForwarder struct {
	proxy   *UDPProxy
	session *udpSession
	conn    *net.UDPConn

	closeOnce sync.Once
}

func newDirectUDPForwarder(proxy *UDPProxy, session *udpSession) (udpForwarder, error) {
	destUDPAddr := net.UDPAddrFromAddrPort(session.dest)
	conn, err := net.DialUDP("udp", nil, destUDPAddr)
	if err != nil {
		return nil, fmt.Errorf("dial UDP destination %q: %w", session.dest.String(), err)
	}
	return &directUDPForwarder{
		proxy:   proxy,
		session: session,
		conn:    conn,
	}, nil
}

func (f *directUDPForwarder) Start() {
	go f.readLoop()
}

func (f *directUDPForwarder) WriteWithHeadroom(buf []byte, headroom int) error {
	_, err := f.conn.Write(buf[headroom:])
	return err
}

func (f *directUDPForwarder) Close() error {
	var err error
	f.closeOnce.Do(func() {
		err = f.conn.Close()
	})
	return err
}

func (f *directUDPForwarder) readLoop() {
	bufPtr := getUDPBuf()
	defer putUDPBuf(bufPtr)
	buf := (*bufPtr)[:udpPacketMaxSize]
	for {
		n, err := f.conn.Read(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("UDP direct read err: %s", err.Error())
				f.proxy.removeSession(f.session)
			}
			return
		}
		f.session.touchIfStale(time.Now())
		if err := f.proxy.sendToClient(buf[:n], f.session.tokenOOB, f.session.client); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("UDP proxy response write to %s err: %s", f.session.client.String(), err.Error())
				f.proxy.removeSession(f.session)
			}
			return
		}
	}
}

func isManagedLoopbackTokenValue(token uint32) bool {
	return token >= loopbackStartToken && token <= loopbackEndToken
}
