package local

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	dnsSmallBufSize      = 4096
	dnsPacketMaxSize     = 65535
	dnsTCPTimeout        = 10 * time.Second
	dnsPacketConcurrency = 1024
	dnsPoolMaxIdle       = 8
	dnsPoolIdleTTL       = 30 * time.Second
)

var (
	dnsSmallBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, dnsSmallBufSize)
			return &buf
		},
	}
	dnsLargeBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 2+dnsPacketMaxSize)
			return &buf
		},
	}
)

func getDNSBuf(size int) *[]byte {
	if size <= dnsSmallBufSize {
		return dnsSmallBufPool.Get().(*[]byte)
	}
	return dnsLargeBufPool.Get().(*[]byte)
}

func putDNSBuf(p *[]byte) {
	if p == nil {
		return
	}
	switch cap(*p) {
	case dnsSmallBufSize:
		dnsSmallBufPool.Put(p)
	case 2 + dnsPacketMaxSize:
		dnsLargeBufPool.Put(p)
	}
}

type pooledDNSConn struct {
	conn     net.Conn
	lastUsed time.Time
}

// DNSProxy forwards local UDP DNS queries to an upstream DNS server over TCP.
type DNSProxy struct {
	local    *Local
	upstream string
	ipv6Port int

	ctx       context.Context
	cancel    context.CancelFunc
	startOnce sync.Once
	mu        sync.Mutex
	closed    bool
	conns     []*net.UDPConn
	pool      []pooledDNSConn
	active    map[net.Conn]struct{}
	packetSem chan struct{}
}

// IPv6Port returns the bound [::1] UDP listener port, or 0 when IPv6 DNS
// listening is disabled.
func (p *DNSProxy) IPv6Port() int {
	if p == nil {
		return 0
	}
	return p.ipv6Port
}

// ListenDNSProxy binds DNS UDP listeners on 127.0.0.1 and best-effort ::1.
func (l *Local) ListenDNSProxy(upstream string) (*DNSProxy, int, error) {
	if upstream == "" {
		return nil, 0, fmt.Errorf("empty DNS upstream")
	}
	if _, _, err := net.SplitHostPort(upstream); err != nil {
		return nil, 0, fmt.Errorf("invalid DNS upstream %q: %w", upstream, err)
	}

	udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, 0, fmt.Errorf("listen DNS udp4: %w", err)
	}
	port := udp4.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	p := &DNSProxy{
		local:     l,
		upstream:  upstream,
		ctx:       ctx,
		cancel:    cancel,
		conns:     []*net.UDPConn{udp4},
		active:    make(map[net.Conn]struct{}),
		packetSem: make(chan struct{}, dnsPacketConcurrency),
	}

	if udp6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err == nil {
		p.conns = append(p.conns, udp6)
		p.ipv6Port = udp6.LocalAddr().(*net.UDPAddr).Port
	} else {
		log.Warnf("DNS udp6 listener disabled on [::1]: %s (IPv6 DNS queries will fall back to 127.0.0.1:%d)", err.Error(), port)
	}

	return p, port, nil
}

// StartDNSProxy starts a DNS UDP listener on 127.0.0.1 and best-effort ::1.
func (l *Local) StartDNSProxy(upstream string) (*DNSProxy, int, error) {
	p, port, err := l.ListenDNSProxy(upstream)
	if err != nil {
		return nil, 0, err
	}
	p.Start()
	return p, port, nil
}

// Start serves packets on listeners that were already bound by ListenDNSProxy.
func (p *DNSProxy) Start() {
	if p == nil {
		return
	}
	p.startOnce.Do(func() {
		p.mu.Lock()
		conns := append([]*net.UDPConn(nil), p.conns...)
		p.mu.Unlock()

		for _, conn := range conns {
			go p.serve(conn)
		}
		if len(conns) > 0 {
			port := conns[0].LocalAddr().(*net.UDPAddr).Port
			if p.ipv6Port > 0 {
				log.Infof("graftcp DNS proxy started on 127.0.0.1:%d and [::1]:%d, upstream %s", port, p.ipv6Port, p.upstream)
			} else {
				log.Infof("graftcp DNS proxy started on 127.0.0.1:%d, upstream %s", port, p.upstream)
			}
		}
	})
}

// Close stops all UDP listeners and closes idle and in-flight upstream TCP connections.
func (p *DNSProxy) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.closed = true
	cancel := p.cancel
	conns := p.conns
	p.conns = nil
	pool := p.pool
	p.pool = nil
	active := p.active
	p.active = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var closeErr error
	for _, conn := range conns {
		if err := conn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	for _, entry := range pool {
		_ = entry.conn.Close()
	}
	for conn := range active {
		_ = conn.Close()
	}
	return closeErr
}

func (p *DNSProxy) untrackActiveConn(conn net.Conn) {
	p.mu.Lock()
	delete(p.active, conn)
	p.mu.Unlock()
}

func (p *DNSProxy) acquireTCPConn(allowReuse bool) (net.Conn, bool, error) {
	if allowReuse {
		now := time.Now()
		var expired []net.Conn

		p.mu.Lock()
		for len(p.pool) > 0 {
			last := p.pool[len(p.pool)-1]
			p.pool[len(p.pool)-1] = pooledDNSConn{}
			p.pool = p.pool[:len(p.pool)-1]
			if now.Sub(last.lastUsed) <= dnsPoolIdleTTL {
				if p.active == nil {
					p.active = make(map[net.Conn]struct{})
				}
				p.active[last.conn] = struct{}{}
				p.mu.Unlock()
				for _, c := range expired {
					_ = c.Close()
				}
				return last.conn, true, nil
			}
			expired = append(expired, last.conn)
		}
		closed := p.closed
		p.mu.Unlock()

		for _, c := range expired {
			_ = c.Close()
		}
		if closed {
			return nil, false, net.ErrClosed
		}
	} else {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return nil, false, net.ErrClosed
		}
	}

	baseCtx := p.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, dnsTCPTimeout)
	defer cancel()
	conn, err := p.local.dialTCPContext(ctx, p.upstream)
	if err != nil {
		return nil, false, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return nil, false, net.ErrClosed
	}
	if p.active == nil {
		p.active = make(map[net.Conn]struct{})
	}
	p.active[conn] = struct{}{}
	p.mu.Unlock()
	return conn, false, nil
}

func (p *DNSProxy) releaseTCPConn(conn net.Conn) {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		p.untrackActiveConn(conn)
		_ = conn.Close()
		return
	}
	now := time.Now()
	var expired []net.Conn

	p.mu.Lock()
	delete(p.active, conn)
	// Trim expired entries from the oldest (front) end of the LIFO pool so
	// idle sockets at the bottom do not linger or consume pool capacity.
	evict := 0
	for evict < len(p.pool) && now.Sub(p.pool[evict].lastUsed) > dnsPoolIdleTTL {
		expired = append(expired, p.pool[evict].conn)
		evict++
	}
	if evict > 0 {
		remaining := copy(p.pool, p.pool[evict:])
		for i := remaining; i < len(p.pool); i++ {
			p.pool[i] = pooledDNSConn{}
		}
		p.pool = p.pool[:remaining]
	}
	if p.closed || len(p.pool) >= dnsPoolMaxIdle {
		p.mu.Unlock()
		for _, c := range expired {
			_ = c.Close()
		}
		_ = conn.Close()
		return
	}
	p.pool = append(p.pool, pooledDNSConn{conn: conn, lastUsed: now})
	p.mu.Unlock()

	for _, c := range expired {
		_ = c.Close()
	}
}

func (p *DNSProxy) serve(conn *net.UDPConn) {
	buf := make([]byte, dnsPacketMaxSize)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("DNS udp read err: %s", err.Error())
			}
			return
		}
		if n == 0 {
			continue
		}
		select {
		case p.packetSem <- struct{}{}:
			// Leave 2 leading bytes for the RFC 7766 TCP length prefix.
			frameLen := 2 + n
			framePtr := getDNSBuf(frameLen)
			frame := (*framePtr)[:frameLen]
			binary.BigEndian.PutUint16(frame[:2], uint16(n))
			copy(frame[2:], buf[:n])
			go func() {
				defer func() {
					putDNSBuf(framePtr)
					<-p.packetSem
				}()
				p.handleFramed(conn, addr, frame)
			}()
		default:
			if logEnabled() {
				log.Warnf("DNS proxy dropping query from %s: handlers busy", addr.String())
			}
		}
	}
}

func (p *DNSProxy) handleFramed(udpConn *net.UDPConn, clientAddr netip.AddrPort, frame []byte) {
	respPtr, response, err := p.exchangeTCPFramed(frame)
	if err != nil {
		if !errors.Is(err, net.ErrClosed) && logEnabled() {
			log.Errorf("DNS exchange for %s err: %s", clientAddr.String(), err.Error())
		}
		return
	}
	defer putDNSBuf(respPtr)
	if _, err := udpConn.WriteToUDPAddrPort(response, clientAddr); err != nil && !errors.Is(err, net.ErrClosed) {
		if logEnabled() {
			log.Errorf("DNS udp write to %s err: %s", clientAddr.String(), err.Error())
		}
	}
}

func (p *DNSProxy) exchangeTCPFramed(frame []byte) (*[]byte, []byte, error) {
	if len(frame) < 2 || len(frame)-2 > dnsPacketMaxSize {
		return nil, nil, fmt.Errorf("DNS query invalid size: %d", len(frame)-2)
	}

	var lastErr error
	for attempt := range 2 {
		conn, reused, err := p.acquireTCPConn(attempt == 0)
		if err != nil {
			return nil, nil, err
		}
		respPtr, resp, err := doDNSTCPExchange(conn, frame)
		if err == nil {
			p.releaseTCPConn(conn)
			return respPtr, resp, nil
		}
		p.untrackActiveConn(conn)
		_ = conn.Close()
		lastErr = err
		if !reused {
			break
		}
	}
	return nil, nil, lastErr
}

func doDNSTCPExchange(conn net.Conn, frame []byte) (*[]byte, []byte, error) {
	if err := conn.SetDeadline(time.Now().Add(dnsTCPTimeout)); err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write(frame); err != nil {
		return nil, nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 {
		return nil, nil, fmt.Errorf("empty DNS TCP response")
	}
	respPtr := getDNSBuf(respLen)
	response := (*respPtr)[:respLen]
	if _, err := io.ReadFull(conn, response); err != nil {
		putDNSBuf(respPtr)
		return nil, nil, err
	}
	return respPtr, response, nil
}
