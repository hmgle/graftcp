package local

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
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
	close    func()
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
	upstreams sync.WaitGroup
	conns     []*net.UDPConn
	pool      []*pooledDNSConn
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
		conns := p.conns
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
	if p.cancel != nil {
		p.cancel()
	}
	conns := p.conns
	p.conns = nil
	p.pool = nil
	p.mu.Unlock()

	var closeErr error
	for _, conn := range conns {
		if err := conn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	p.upstreams.Wait()
	return closeErr
}

func (p *DNSProxy) dialTCPConn() (*pooledDNSConn, error) {
	if p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(p.ctx, dnsTCPTimeout)
	defer cancel()
	conn, err := p.local.dialTCPContext(ctx, p.upstream)
	if err != nil {
		return nil, err
	}

	// Register once per socket, across all queries and idle periods. Serialize
	// registration with Close so it waits for every cancellation callback.
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	p.upstreams.Add(1)
	p.mu.Unlock()

	closeConn := func() {
		_ = conn.Close()
		p.upstreams.Done()
	}
	stop := context.AfterFunc(p.ctx, closeConn)
	return &pooledDNSConn{conn: conn, close: func() {
		if stop() {
			closeConn()
		}
	}}, nil
}

func (p *DNSProxy) takeIdleTCPConn() *pooledDNSConn {
	p.mu.Lock()
	if len(p.pool) == 0 {
		p.mu.Unlock()
		return nil
	}
	i := len(p.pool) - 1
	entry := p.pool[i]
	if time.Since(entry.lastUsed) > dnsPoolIdleTTL {
		// Even the newest connection is stale.
		expired := p.pool
		p.pool = nil
		p.mu.Unlock()
		for _, c := range expired {
			c.close()
		}
		return nil
	}
	p.pool[i] = nil
	p.pool = p.pool[:i]
	p.mu.Unlock()
	return entry
}

func (p *DNSProxy) releaseTCPConn(entry *pooledDNSConn) {
	if err := entry.conn.SetDeadline(time.Time{}); err != nil {
		entry.close()
		return
	}

	p.mu.Lock()
	now := time.Now()
	// The LIFO pool is ordered by release time, oldest first.
	n := 0
	for n < len(p.pool) && now.Sub(p.pool[n].lastUsed) > dnsPoolIdleTTL {
		n++
	}
	expired := slices.Clone(p.pool[:n])
	p.pool = slices.Delete(p.pool, 0, n)
	if p.ctx.Err() == nil && len(p.pool) < dnsPoolMaxIdle {
		entry.lastUsed = now
		p.pool = append(p.pool, entry)
	} else {
		expired = append(expired, entry)
	}
	p.mu.Unlock()

	for _, c := range expired {
		c.close()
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
		if logEnabled() && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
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

	if idle := p.takeIdleTCPConn(); idle != nil {
		if buf, resp, err := p.exchangeOnConn(idle, frame); err == nil {
			return buf, resp, nil
		}
		// The upstream may have closed the idle connection. Retry once.
	}
	entry, err := p.dialTCPConn()
	if err != nil {
		return nil, nil, err
	}
	return p.exchangeOnConn(entry, frame)
}

func (p *DNSProxy) exchangeOnConn(entry *pooledDNSConn, frame []byte) (*[]byte, []byte, error) {
	buf, resp, err := doDNSTCPExchange(entry.conn, frame)
	if err != nil {
		entry.close()
		return nil, nil, err
	}
	p.releaseTCPConn(entry)
	return buf, resp, nil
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
