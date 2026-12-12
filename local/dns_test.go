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

func startTestDNSUpstream(t *testing.T, maxPerConn func(connIdx int32) int, handle func(query []byte) []byte) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var accepts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			idx := accepts.Add(1)
			go func(c net.Conn, connIdx int32) {
				defer c.Close()
				limit := 0
				if maxPerConn != nil {
					limit = maxPerConn(connIdx)
				}
				var lenBuf [2]byte
				for served := 0; limit == 0 || served < limit; served++ {
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					resp := handle(q)
					binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
					if _, err := c.Write(lenBuf[:]); err != nil {
						return
					}
					if _, err := c.Write(resp); err != nil {
						return
					}
				}
			}(conn, idx)
		}
	}()
	return ln.Addr().String(), &accepts
}

func startDirectDNSProxy(t *testing.T, upstream string) (*DNSProxy, int) {
	t.Helper()
	l, err := NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	p, port, err := l.StartDNSProxy(upstream)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, port
}

func dialDNSUDPClient(t *testing.T, network string, ip net.IP, port int) *net.UDPConn {
	t.Helper()
	client, err := net.DialUDP(network, nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		t.Fatalf("DialUDP(%s) error = %v", network, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func queryDNSUDP(t *testing.T, client *net.UDPConn, query []byte, maxResp int) []byte {
	t.Helper()
	if _, err := client.Write(query); err != nil {
		t.Fatalf("client.Write() error = %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	buf := make([]byte, maxResp)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("client.Read() error = %v", err)
	}
	return buf[:n]
}

func TestDNSProxyForwardsUDPQueryOverTCP(t *testing.T) {
	query := []byte{0x12, 0x34, 0x01, 0x00}
	response := []byte{0x12, 0x34, 0x81, 0x80}

	gotQuery := make(chan []byte, 1)
	upstream, _ := startTestDNSUpstream(t, nil, func(q []byte) []byte {
		gotQuery <- q
		return response
	})
	_, port := startDirectDNSProxy(t, upstream)
	client := dialDNSUDPClient(t, "udp4", net.IPv4(127, 0, 0, 1), port)

	if got := queryDNSUDP(t, client, query, 512); !bytes.Equal(got, response) {
		t.Fatalf("DNS response = %v, want %v", got, response)
	}
	select {
	case got := <-gotQuery:
		if !bytes.Equal(got, query) {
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
	// First connection serves 2 queries then closes; second serves 1.
	upstream, accepts := startTestDNSUpstream(t, func(connIdx int32) int {
		if connIdx == 1 {
			return 2
		}
		return 1
	}, func(q []byte) []byte {
		resp := bytes.Clone(q)
		resp[0] ^= 0xff
		return resp
	})
	_, port := startDirectDNSProxy(t, upstream)
	client := dialDNSUDPClient(t, "udp4", net.IPv4(127, 0, 0, 1), port)

	// Send 3 sequential queries: first 2 reuse connection #1; query #3 sees
	// EOF on pooled connection #1 and transparently retries on connection #2.
	for i := range 3 {
		q := []byte{byte(i + 1), 0x34, 0x01, 0x00}
		resp := queryDNSUDP(t, client, q, 64)
		if len(resp) != len(q) || resp[0] != q[0]^0xff {
			t.Fatalf("query %d response = %x, want first byte %x", i, resp, q[0]^0xff)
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

	upstream, _ := startTestDNSUpstream(t, nil, func([]byte) []byte { return response })
	proxy, _ := startDirectDNSProxy(t, upstream)

	port6 := proxy.IPv6Port()
	if port6 == 0 {
		t.Skip("IPv6 loopback listener is unavailable")
	}
	client := dialDNSUDPClient(t, "udp6", net.IPv6loopback, port6)
	if got := queryDNSUDP(t, client, query, 32); !bytes.Equal(got, response) {
		t.Fatalf("IPv6 DNS response = %x, want %x", got, response)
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
	t.Run("direct", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newPipeDNSProxy(t)
			p.upstream = "1.1.1.1:53"
			dialStarted := make(chan struct{})
			p.local.directDialer = contextTestDialer{
				dialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(dialStarted)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			}
			start := time.Now()
			dialErr := make(chan error, 1)
			go func() {
				_, err := p.dialTCPConn()
				dialErr <- err
			}()

			<-dialStarted
			synctest.Wait()
			if err := p.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if err := <-dialErr; !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
				t.Fatalf("dialTCPConn() returned %v after %v, want immediate context.Canceled", err, time.Since(start))
			}
		})
	})

	t.Run("http_connect", func(t *testing.T) {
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
	})
}

func TestDNSProxyTieredBuffersLargeQueryAndResponse(t *testing.T) {
	largeResp := make([]byte, dnsSmallBufSize+1024)
	for i := range largeResp {
		largeResp[i] = byte(i*31 + 7)
	}
	smallResp := []byte{0xde, 0xad, 0xbe, 0xef}

	upstream, _ := startTestDNSUpstream(t, nil, func(q []byte) []byte {
		if len(q) > dnsSmallBufSize {
			return largeResp
		}
		return smallResp
	})
	_, port := startDirectDNSProxy(t, upstream)
	client := dialDNSUDPClient(t, "udp4", net.IPv4(127, 0, 0, 1), port)

	// 1. Small query -> small response (uses small buffer tier).
	if got := queryDNSUDP(t, client, []byte{0x01, 0x02, 0x03, 0x04}, len(largeResp)+64); !bytes.Equal(got, smallResp) {
		t.Fatalf("small DNS response = %x, want %x", got, smallResp)
	}
	// 2. Oversized query (> dnsSmallBufSize) -> oversized response (> dnsSmallBufSize).
	largeQuery := make([]byte, dnsSmallBufSize+256)
	largeQuery[0] = 0xaa
	largeQuery[len(largeQuery)-1] = 0x55
	if got := queryDNSUDP(t, client, largeQuery, len(largeResp)+64); !bytes.Equal(got, largeResp) {
		t.Fatalf("large DNS response len = %d, want len %d", len(got), len(largeResp))
	}
}
