package local

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDNSProxyForwardsUDPQueryOverTCP(t *testing.T) {
	query := []byte{0x12, 0x34, 0x01, 0x00}
	response := []byte{0x12, 0x34, 0x81, 0x80}

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer upstream.Close()

	gotQuery := make(chan []byte, 1)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		gotQuery <- payload

		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(response)))
		_, _ = conn.Write(lenBuf[:])
		_, _ = conn.Write(response)
	}()

	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatalf("NewLocal() error = %v", err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatalf("SetSelectMode() error = %v", err)
	}

	proxy, port, err := l.StartDNSProxy(upstream.Addr().String())
	if err != nil {
		t.Fatalf("StartDNSProxy() error = %v", err)
	}
	defer proxy.Close()

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("DialUDP() error = %v", err)
	}
	defer client.Close()

	if _, err := client.Write(query); err != nil {
		t.Fatalf("client.Write() error = %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	buf := make([]byte, 512)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("client.Read() error = %v", err)
	}
	if string(buf[:n]) != string(response) {
		t.Fatalf("DNS response = %v, want %v", buf[:n], response)
	}

	select {
	case got := <-gotQuery:
		if string(got) != string(query) {
			t.Fatalf("upstream query = %v, want %v", got, query)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive query")
	}
}

func TestStartDNSProxyRejectsInvalidUpstream(t *testing.T) {
	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatalf("NewLocal() error = %v", err)
	}
	if _, _, err := l.StartDNSProxy("1.1.1.1"); err == nil {
		t.Fatal("StartDNSProxy() accepted upstream without port")
	}
}

func TestDNSProxyReusesPersistentTCPConnectionAndRetriesClosedPool(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	var accepts atomic.Int32
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			n := accepts.Add(1)
			go func(c net.Conn, connIdx int32) {
				defer c.Close()
				var lenBuf [2]byte
				var payload [64]byte
				// First connection serves 2 queries then closes; second serves 1.
				limit := 2
				if connIdx > 1 {
					limit = 1
				}
				for range limit {
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					sz := binary.BigEndian.Uint16(lenBuf[:])
					if _, err := io.ReadFull(c, payload[:sz]); err != nil {
						return
					}
					payload[0] ^= 0xff
					_, _ = c.Write(lenBuf[:])
					_, _ = c.Write(payload[:sz])
				}
			}(conn, n)
		}
	}()

	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartDNSProxy(upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Send 3 sequential queries: first 2 reuse connection #1; query #3 sees
	// EOF on pooled connection #1 and transparently retries on connection #2.
	for i := range 3 {
		q := []byte{byte(i + 1), 0x34, 0x01, 0x00}
		if _, err := client.Write(q); err != nil {
			t.Fatalf("query %d Write() error = %v", i, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var resp [64]byte
		n, err := client.Read(resp[:])
		if err != nil {
			t.Fatalf("query %d Read() error = %v", i, err)
		}
		if n != len(q) || resp[0] != q[0]^0xff {
			t.Fatalf("query %d response = %x, want first byte %x", i, resp[:n], q[0]^0xff)
		}
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("upstream TCP accepts = %d, want 2 (2 reused + 1 retry)", got)
	}
}

func newPipeDNSProxy(t *testing.T) *DNSProxy {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	p := &DNSProxy{ctx: ctx, cancel: cancel, local: &Local{selectMode: DirectMode}}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func dialDNSPipe(t *testing.T, p *DNSProxy) (*pooledDNSConn, net.Conn) {
	t.Helper()
	client, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	p.local.directDialer = &counterDialer{conn: client}
	entry, err := p.dialTCPConn()
	if err != nil {
		t.Fatal(err)
	}
	return entry, peer
}

func TestDNSProxyCloseInterruptsReusedConnection(t *testing.T) {
	p := newPipeDNSProxy(t)
	entry, peer := dialDNSPipe(t, p)
	p.releaseTCPConn(entry)
	frame := []byte{0, 1, 42}
	done := make(chan error, 1)
	go func() {
		_, _, err := p.exchangeTCPFramed(frame)
		done <- err
	}()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, len(frame))); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("exchange during shutdown = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt the pending DNS response")
	}
}

func TestDNSProxyReleaseEvictsExpiredPoolEntries(t *testing.T) {
	p := newPipeDNSProxy(t)
	old1, old1B := dialDNSPipe(t, p)
	old2, old2B := dialDNSPipe(t, p)
	fresh, freshB := dialDNSPipe(t, p)
	entry, newB := dialDNSPipe(t, p)

	stale := time.Now().Add(-dnsPoolIdleTTL - time.Second)
	old1.lastUsed, old2.lastUsed, fresh.lastUsed = stale, stale, time.Now()
	p.pool = []*pooledDNSConn{old1, old2, fresh}
	p.releaseTCPConn(entry)

	p.mu.Lock()
	poolLen := len(p.pool)
	p.mu.Unlock()
	if poolLen != 2 {
		t.Fatalf("pool length after evicting expired prefix = %d, want 2", poolLen)
	}
	// Evicted connections must be closed promptly.
	for i, peer := range []net.Conn{old1B, old2B} {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := peer.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expired conn %d peer Read() = %v, want EOF", i, err)
		}
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	for _, peer := range []net.Conn{freshB, newB} {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("idle connection after Close = %v, want EOF", err)
		}
	}
	if _, err := p.dialTCPConn(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dialTCPConn() after Close() = %v, want net.ErrClosed", err)
	}
}

func TestDNSProxyForwardsIPv6QueryOverIndependentPort(t *testing.T) {
	query := []byte{0xab, 0xcd, 0x01, 0x00}
	response := []byte{0xab, 0xcd, 0x81, 0x80}

	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(response)))
		_, _ = conn.Write(lenBuf[:])
		_, _ = conn.Write(response)
	}()

	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	proxy, _, err := l.StartDNSProxy(upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	port6 := proxy.IPv6Port()
	if port6 == 0 {
		t.Skip("IPv6 loopback listener is unavailable")
	}

	client, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IPv6loopback, Port: port6})
	if err != nil {
		t.Fatalf("DialUDP(udp6) error = %v", err)
	}
	defer client.Close()

	if _, err := client.Write(query); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var got [32]byte
	n, err := client.Read(got[:])
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if string(got[:n]) != string(response) {
		t.Fatalf("IPv6 DNS response = %x, want %x", got[:n], response)
	}
}

func TestDNSProxyLogsTimeoutButNotShutdown(t *testing.T) {
	var output bytes.Buffer
	logger := &writerLogger{w: &output}
	defer SetLogger(log.get())
	SetLogger(logger)
	p := newPipeDNSProxy(t)
	p.local.directDialer = contextTestDialer{
		dialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			_ = p.Close()
			return nil, fmt.Errorf("dial interrupted: %w", ctx.Err())
		},
	}
	client := netip.MustParseAddrPort("127.0.0.1:12345")
	frame := []byte{0, 1, 42}
	p.handleFramed(nil, client, frame)
	timeout := newPipeDNSProxy(t)
	timeout.local.directDialer = &counterDialer{err: context.DeadlineExceeded}
	timeout.handleFramed(nil, client, frame)

	logger.mu.Lock()
	defer logger.mu.Unlock()
	if bytes.Contains(output.Bytes(), []byte("dial interrupted")) {
		t.Errorf("logged shutdown cancellation: %s", &output)
	}
	if !bytes.Contains(output.Bytes(), []byte(context.DeadlineExceeded.Error())) {
		t.Errorf("missing timeout diagnostic: %s", &output)
	}
}

func TestDNSProxyCloseCancelsInFlightDial(t *testing.T) {
	dialStarted := make(chan struct{})
	dialErr := make(chan error, 1)

	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	l.directDialer = contextTestDialer{
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			close(dialStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	p, _, err := l.ListenDNSProxy("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := p.dialTCPConn()
		dialErr <- err
	}()

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight DNS dial did not start")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case err := <-dialErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dialTCPConn() error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DNSProxy.Close() did not cancel in-flight dial")
	}
}

func TestDNSProxyCloseCancelsHTTPConnectHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport, peer := net.Pipe()
		defer transport.Close()
		defer peer.Close()

		p := newPipeDNSProxy(t)
		p.upstream = "1.1.1.1:53"
		p.local.selectMode = OnlyHTTPProxyMode
		p.local.directDialer = &counterDialer{conn: transport}
		if err := p.local.ConfigureHTTPProxy("127.0.0.1:8080"); err != nil {
			t.Fatal(err)
		}

		reqRead := make(chan struct{})
		go func() {
			if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
				t.Error(err)
				return
			}
			close(reqRead)
		}()

		start := time.Now()
		dialErr := make(chan error, 1)
		go func() {
			_, err := p.dialTCPConn()
			dialErr <- err
		}()

		<-reqRead
		synctest.Wait()
		if err := p.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}

		if err := <-dialErr; !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("dialTCPConn() returned %v after %v, want immediate context.Canceled", err, time.Since(start))
		}
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("peer Read() after Close() = %v, want EOF", err)
		}
	})
}

func TestDNSProxyTieredBuffersLargeQueryAndResponse(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	largeResp := make([]byte, dnsSmallBufSize+1024)
	for i := range largeResp {
		largeResp[i] = byte(i*31 + 7)
	}
	smallResp := []byte{0xde, 0xad, 0xbe, 0xef}

	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		for range 2 {
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
			q := make([]byte, qlen)
			if _, err := io.ReadFull(conn, q); err != nil {
				return
			}
			resp := smallResp
			if qlen > dnsSmallBufSize {
				resp = largeResp
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
			_, _ = conn.Write(lenBuf[:])
			_, _ = conn.Write(resp)
		}
	}()

	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartDNSProxy(upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 1. Small query -> small response (uses small buffer tier).
	if _, err := client.Write([]byte{0x01, 0x02, 0x03, 0x04}); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, len(largeResp)+64)
	n, err := client.Read(buf)
	if err != nil || string(buf[:n]) != string(smallResp) {
		t.Fatalf("small DNS response = %x, %v, want %x", buf[:n], err, smallResp)
	}

	// 2. Oversized query (> dnsSmallBufSize) -> oversized response (> dnsSmallBufSize).
	largeQuery := make([]byte, dnsSmallBufSize+256)
	largeQuery[0] = 0xaa
	largeQuery[len(largeQuery)-1] = 0x55
	if _, err := client.Write(largeQuery); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(buf)
	if err != nil || n != len(largeResp) || string(buf[:n]) != string(largeResp) {
		t.Fatalf("large DNS response len = %d, err = %v, want len %d", n, err, len(largeResp))
	}
}
