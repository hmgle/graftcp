package local

import (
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
	Write([]byte) error
	Close() error
}

type headroomUDPForwarder interface {
	WriteWithHeadroom(buf []byte, headroom, payloadLen int) error
}

func writeForwarderWithHeadroom(f udpForwarder, buf []byte, headroom, payloadLen int) error {
	if hw, ok := f.(headroomUDPForwarder); ok {
		return hw.WriteWithHeadroom(buf, headroom, payloadLen)
	}
	return f.Write(buf[headroom : headroom+payloadLen])
}

type udpSessionKey struct {
	client netip.AddrPort
	token  uint32
	// The registry can reuse an expired token for another destination.
	dest netip.AddrPort
}

type udpSession struct {
	key       udpSessionKey
	client    netip.AddrPort
	token     uint32
	tokenOOB  []byte
	dest      netip.AddrPort
	forwarder udpForwarder
	ready     chan struct{}
	readyFlag atomic.Bool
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

	startOnce sync.Once
	closeOnce sync.Once
	mu        sync.RWMutex
	sessions  map[udpSessionKey]*udpSession
	closed    chan struct{}
	packetSem chan struct{}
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
	p := &UDPProxy{
		local:     l,
		conn:      udp4,
		sessions:  make(map[udpSessionKey]*udpSession),
		closed:    make(chan struct{}),
		packetSem: make(chan struct{}, udpPacketConcurrency),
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
		close(p.closed)
		sessions := p.sessions
		p.sessions = nil
		p.mu.Unlock()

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
		client := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())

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
		p.mu.RUnlock()
		if session != nil && session.readyFlag.Load() {
			session.touchIfStale(time.Now())
			if err := writeForwarderWithHeadroom(session.forwarder, buf, socks5UDPMaxHeaderLen, n); err != nil {
				if logEnabled() {
					log.Errorf("UDP proxy write for %s -> %s err: %s",
						client.String(), dest.String(), err.Error())
				}
				p.removeSession(session)
			}
			continue
		}

		select {
		case p.packetSem <- struct{}{}:
			pktBuf := getUDPBuf()
			copy((*pktBuf)[socks5UDPMaxHeaderLen:socks5UDPMaxHeaderLen+n], buf[socks5UDPMaxHeaderLen:socks5UDPMaxHeaderLen+n])
			go func() {
				defer func() {
					putUDPBuf(pktBuf)
					<-p.packetSem
				}()
				p.handlePacketResolved(client, token, dest, *pktBuf, socks5UDPMaxHeaderLen, n)
			}()
		default:
			if logEnabled() {
				log.Warnf("UDP proxy dropping packet for %s from %s: handlers busy",
					tokenToIP(token).String(), client.String())
			}
		}
	}
}

func (p *UDPProxy) handlePacket(clientAddr *net.UDPAddr, tokenIP net.IP, payload []byte) {
	token, ok := ipToToken(tokenIP)
	if !ok {
		return
	}
	dest, ok := p.local.udpRoutes.LookupToken(token)
	if !ok {
		if logEnabled() {
			log.Errorf("UDP proxy route lookup failed for token %s from %s",
				tokenIP.String(), clientAddr.String())
		}
		return
	}
	ap := clientAddr.AddrPort()
	client := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	p.handlePacketResolved(client, token, dest, payload, 0, len(payload))
}

func (p *UDPProxy) handlePacketResolved(client netip.AddrPort, token uint32, dest netip.AddrPort, buf []byte, headroom, payloadLen int) {
	session, err := p.getSessionAddrPort(client, token, dest)
	if err != nil {
		if !errors.Is(err, net.ErrClosed) && logEnabled() {
			log.Errorf("UDP proxy session for %s -> %s err: %s", client.String(), dest.String(), err.Error())
		}
		return
	}
	select {
	case <-session.ready:
	case <-p.closed:
		return
	}
	if session.initErr != nil {
		if !errors.Is(session.initErr, errSessionEvicted) && !errors.Is(session.initErr, net.ErrClosed) && logEnabled() {
			log.Errorf("UDP proxy session for %s -> %s err: %s", client.String(), dest.String(), session.initErr.Error())
		}
		return
	}
	if err := writeForwarderWithHeadroom(session.forwarder, buf, headroom, payloadLen); err != nil {
		if logEnabled() {
			log.Errorf("UDP proxy write for %s -> %s err: %s", client.String(), dest.String(), err.Error())
		}
		p.removeSession(session)
	}
}

func (p *UDPProxy) getSession(clientAddr *net.UDPAddr, tokenIP net.IP, destAddr string) (*udpSession, error) {
	token, _ := ipToToken(tokenIP)
	dest, err := netip.ParseAddrPort(destAddr)
	if err != nil {
		return nil, err
	}
	ap := clientAddr.AddrPort()
	client := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	return p.getSessionAddrPort(client, token, dest)
}

func (p *UDPProxy) getSessionAddrPort(client netip.AddrPort, token uint32, dest netip.AddrPort) (*udpSession, error) {
	key := udpSessionKey{client: client, token: token, dest: dest}
	now := time.Now()

	p.mu.RLock()
	select {
	case <-p.closed:
		p.mu.RUnlock()
		return nil, net.ErrClosed
	default:
	}
	if session, ok := p.sessions[key]; ok {
		session.touch(now)
		p.mu.RUnlock()
		return session, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	select {
	case <-p.closed:
		p.mu.Unlock()
		return nil, net.ErrClosed
	default:
	}
	if session, ok := p.sessions[key]; ok {
		session.touch(now)
		p.mu.Unlock()
		return session, nil
	}
	session := &udpSession{
		key:      key,
		client:   client,
		token:    token,
		tokenOOB: buildIPv4PktinfoOOB(token),
		dest:     dest,
		ready:    make(chan struct{}),
	}
	session.touch(now)
	p.sessions[key] = session
	p.mu.Unlock()

	go p.initSession(session)
	return session, nil
}

func (p *UDPProxy) initSession(session *udpSession) {
	defer close(session.ready)
	select {
	case <-p.closed:
		session.initErr = net.ErrClosed
		return
	default:
	}
	forwarder, err := p.local.newUDPForwarder(p, session)

	p.mu.Lock()
	current := p.sessions[session.key] == session
	if current {
		session.forwarder = forwarder
		session.initErr = err
		if err == nil && forwarder != nil {
			session.readyFlag.Store(true)
		}
	} else {
		session.initErr = errSessionEvicted
	}
	p.mu.Unlock()

	if !current {
		if forwarder != nil {
			_ = forwarder.Close()
		}
		return
	}

	if err != nil {
		p.removeSession(session)
	}
}

func (p *UDPProxy) sendToClient(payload []byte, tokenOOB []byte, client netip.AddrPort) error {
	_, _, err := p.conn.WriteMsgUDPAddrPort(payload, tokenOOB, client)
	return err
}

func (p *UDPProxy) removeSession(session *udpSession) {
	p.mu.Lock()
	if p.sessions[session.key] != session {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, session.key)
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
		case <-p.closed:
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

func (l *Local) newUDPForwarder(proxy *UDPProxy, session *udpSession) (udpForwarder, error) {
	switch l.selectMode {
	case OnlyHTTPProxyMode:
		return nil, fmt.Errorf("HTTP proxy mode does not support UDP")
	case DirectMode:
		return newDirectUDPForwarder(proxy, session)
	case OnlySocks5Mode:
		return l.newSocks5UDPForwarder(proxy, session)
	default:
		if l.socks5Addr != "" {
			forwarder, err := l.newSocks5UDPForwarder(proxy, session)
			if err == nil {
				return forwarder, nil
			}
			log.Infof("SOCKS5 UDP associate failed for %s, fallback direct: %s", session.dest.String(), err.Error())
		}
		return newDirectUDPForwarder(proxy, session)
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
	f := &directUDPForwarder{
		proxy:   proxy,
		session: session,
		conn:    conn,
	}
	go f.readLoop()
	return f, nil
}

func (f *directUDPForwarder) Write(payload []byte) error {
	_, err := f.conn.Write(payload)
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

func makeUDPSessionKey(clientAddr *net.UDPAddr, tokenIP net.IP, destAddr string) udpSessionKey {
	client := clientAddr.AddrPort()
	token, _ := ipToToken(tokenIP)
	dest, _ := netip.ParseAddrPort(destAddr)
	return udpSessionKey{
		client: netip.AddrPortFrom(client.Addr().Unmap(), client.Port()),
		token:  token,
		dest:   dest,
	}
}

func isManagedLoopbackTokenValue(token uint32) bool {
	return token >= loopbackStartToken && token <= loopbackEndToken
}
