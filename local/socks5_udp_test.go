package local

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakeSocks5UDPServer struct {
	tcpLn        net.Listener
	udpConn      *net.UDPConn
	accepts      atomic.Int32
	associated   chan struct{}
	closeControl func()
}

func startFakeSocks5UDPServer(t *testing.T, tcpLn net.Listener, onUDP func(relay *net.UDPConn, from *net.UDPAddr, dst netip.AddrPort, payload []byte)) *fakeSocks5UDPServer {
	t.Helper()
	if tcpLn == nil {
		var err error
		tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp error = %v", err)
		}
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("Listen udp error = %v", err)
	}
	controlDone := make(chan struct{})
	closeControl := sync.OnceFunc(func() { close(controlDone) })
	s := &fakeSocks5UDPServer{
		tcpLn:        tcpLn,
		udpConn:      udpConn,
		associated:   make(chan struct{}, 8),
		closeControl: closeControl,
	}
	t.Cleanup(func() {
		closeControl()
		_ = tcpLn.Close()
		_ = udpConn.Close()
	})

	go func() {
		udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, c, int64(hdr[1])); err != nil {
					return
				}
				if _, err := c.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, c, 10); err != nil {
					return
				}
				reply := []byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, byte(udpPort >> 8), byte(udpPort)}
				if _, err := c.Write(reply); err != nil {
					return
				}
				select {
				case s.associated <- struct{}{}:
				default:
				}
				<-controlDone
			}(conn)
		}
	}()

	if onUDP != nil {
		go func() {
			buf := make([]byte, 512)
			for {
				n, from, err := udpConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				dst, payload, err := parseSocks5UDPDatagram(buf[:n])
				if err != nil {
					t.Errorf("parse SOCKS5 UDP datagram: %v", err)
					return
				}
				onUDP(udpConn, from, dst, payload)
			}
		}()
	}
	return s
}

func (s *fakeSocks5UDPServer) TCPAddr() string {
	return s.tcpLn.Addr().String()
}

func encodeSocks5UDPDatagram(dest netip.AddrPort, payload []byte) []byte {
	var header [socks5UDPMaxHeaderLen]byte
	n, err := encodeSocks5UDPHeader(dest, &header)
	if err != nil {
		panic(err)
	}
	out := make([]byte, n+len(payload))
	copy(out, header[:n])
	copy(out[n:], payload)
	return out
}

func waitUDPSessionsCleared(t *testing.T, proxy *UDPProxy) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		proxy.mu.RLock()
		nSessions := len(proxy.sessions)
		nClients := len(proxy.socks5Clients)
		proxy.mu.RUnlock()
		if nSessions == 0 && nClients == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("UDP sessions remained after SOCKS5 TCP control connection closed")
}

func TestUDPProxyForwardsThroughSocks5UDPAssociate(t *testing.T) {
	payloads := make(chan []byte, 1)
	server := startFakeSocks5UDPServer(t, nil, func(relay *net.UDPConn, from *net.UDPAddr, dst netip.AddrPort, payload []byte) {
		payloads <- bytes.Clone(payload)
		_, _ = relay.WriteToUDP(encodeSocks5UDPDatagram(dst, []byte("pong")), from)
	})
	proxy, port := startTestUDPProxy(t, server.TCPAddr(), "only_socks5")

	token, err := proxy.local.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9999)
	if err != nil {
		t.Fatalf("UDP Register() error = %v", err)
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: tokenToIP(token), Port: port})
	if err != nil {
		t.Fatalf("DialUDP token error = %v", err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("client.Write() error = %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := client.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("SOCKS5 UDP response = %q, %v; want pong", buf[:n], err)
	}
	select {
	case got := <-payloads:
		if string(got) != "ping" {
			t.Fatalf("SOCKS5 relay payload = %q, want ping", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 relay did not receive payload")
	}
}

func TestSocks5UDPAddressEncoding(t *testing.T) {
	for _, tc := range []struct {
		dest string
		want []byte
	}{
		{"192.0.2.1:12345", []byte{1, 192, 0, 2, 1, 0x30, 0x39}},
		{"[::ffff:192.0.2.1]:12345", []byte{1, 192, 0, 2, 1, 0x30, 0x39}},
		{"[2001:db8::1]:12345", []byte{4, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x30, 0x39}},
	} {
		dest := netip.MustParseAddrPort(tc.dest)
		req, err := encodeSocks5UDPAssociateRequest(net.UDPAddrFromAddrPort(dest))
		if err != nil || !bytes.Equal(req, append([]byte{5, 3, 0}, tc.want...)) {
			t.Fatalf("ASSOCIATE for %s = %x, %v", dest, req, err)
		}
		var hdr [socks5UDPMaxHeaderLen]byte
		n, err := encodeSocks5UDPHeader(dest, &hdr)
		if err != nil || !bytes.Equal(hdr[:n], append([]byte{0, 0, 0}, tc.want...)) {
			t.Fatalf("datagram header for %s = %x, %v", dest, hdr[:n], err)
		}
	}
	for _, addr := range []*net.UDPAddr{nil, {Port: 12345}, {IP: net.IPv4zero, Port: 12345}} {
		want := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
		if addr != nil {
			want[8], want[9] = 0x30, 0x39
		}
		if req, err := encodeSocks5UDPAssociateRequest(addr); err != nil || !bytes.Equal(req, want) {
			t.Fatalf("ASSOCIATE for %v = %x, %v, want %x", addr, req, err, want)
		}
	}
	if _, err := encodeSocks5UDPAssociateRequest(&net.UDPAddr{IP: net.IP{1, 2}}); err == nil {
		t.Fatal("accepted invalid bind IP")
	}
}

func TestSocks5UDPReplacesTokenForSameDestination(t *testing.T) {
	server := startFakeSocks5UDPServer(t, nil, nil)
	p := listenTestUDPProxy(t)
	if err := p.local.SetSelectMode("only_socks5"); err != nil {
		t.Fatal(err)
	}
	if err := p.local.ConfigureSOCKS5(server.TCPAddr(), "", ""); err != nil {
		t.Fatal(err)
	}
	key := udpSessionKey{
		client: netip.MustParseAddrPort("127.0.0.1:12345"),
		token:  loopbackStartToken,
		dest:   netip.MustParseAddrPort("198.51.100.10:9999"),
	}
	old, err := p.getSession(key)
	if err != nil {
		t.Fatal(err)
	}
	key.token++
	current, err := p.getSession(key)
	if err != nil {
		t.Fatal(err)
	}
	// A delayed close of the old forwarder must not detach its replacement.
	if err := old.forwarder.Close(); err != nil {
		t.Fatal(err)
	}
	p.mu.RLock()
	c := p.socks5Clients[key.client]
	ok := len(p.sessions) == 1 && p.sessions[key] == current && c != nil && c.byDest[key.dest] == current
	p.mu.RUnlock()
	if !ok {
		t.Fatal("expected only the replacement session to own the destination")
	}

	p.removeSession(current)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.socks5Clients) != 0 {
		t.Fatal("last destination left its association registered")
	}
}

func TestSocks5UDPControlCloseRemovesSession(t *testing.T) {
	server := startFakeSocks5UDPServer(t, nil, nil)
	proxy, port := startTestUDPProxy(t, server.TCPAddr(), "only_socks5")

	token, err := proxy.local.UDPRegistry().Register(syscall.AF_INET, "198.51.100.20", 9999)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: tokenToIP(token), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.associated:
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 UDP association never established")
	}

	server.closeControl()
	waitUDPSessionsCleared(t, proxy)
}

func TestListenSocks5UDPUnmapsIPv4MappedIPv6(t *testing.T) {
	conn, err := listenSocks5UDPForAddr(netip.MustParseAddr("::ffff:127.0.0.1"))
	if err != nil {
		t.Fatalf("listenSocks5UDPForAddr() error = %v", err)
	}
	defer conn.Close()

	addr := conn.LocalAddr().(*net.UDPAddr)
	if addr.IP.To4() == nil {
		t.Fatalf("listenSocks5UDPForAddr() bound %s, want IPv4 socket", addr.String())
	}
}

func TestSocks5UDPIPv6ControlWithIPv4Relay(t *testing.T) {
	tcpLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	server := startFakeSocks5UDPServer(t, tcpLn, func(relay *net.UDPConn, from *net.UDPAddr, dst netip.AddrPort, _ []byte) {
		_, _ = relay.WriteToUDP(encodeSocks5UDPDatagram(dst, []byte("pong64")), from)
	})
	proxy, port := startTestUDPProxy(t, server.TCPAddr(), "only_socks5")

	token, err := proxy.local.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9999)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: tokenToIP(token), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("ping64")); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [64]byte
	n, err := client.Read(buf[:])
	if err != nil || string(buf[:n]) != "pong64" {
		t.Fatalf("cross-family SOCKS5 UDP reply = %q, %v; want pong64", buf[:n], err)
	}
}

func TestSocks5UDPAssociateRejectsZeroPort(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = io.CopyN(io.Discard, server, 10)
		_, _ = server.Write([]byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0, 0})
	}()

	if _, err := socks5UDPAssociate(t.Context(), client, "127.0.0.1:1080", nil); err == nil {
		t.Fatal("socks5UDPAssociate() accepted port 0")
	}
}

func TestSocks5UDPWriteWithHeadroom(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	assoc := &socks5UDPAssociation{
		udp:       clientUDP,
		relayAddr: canonicalAddrPort(relay.LocalAddr().(*net.UDPAddr).AddrPort()),
	}
	defer assoc.Close()

	dest := netip.MustParseAddrPort("[2001:db8::1]:5353")
	var hdr [socks5UDPMaxHeaderLen]byte
	hdrLen, err := encodeSocks5UDPHeader(dest, &hdr)
	if err != nil {
		t.Fatal(err)
	}
	f := &socks5UDPForwarder{
		header:    hdr,
		headerLen: hdrLen,
		client:    &socks5UDPClient{assoc: assoc},
	}

	payload := []byte("headroom-payload")
	buf := make([]byte, socks5UDPMaxHeaderLen+len(payload))
	copy(buf[socks5UDPMaxHeaderLen:], payload)

	if err := f.WriteWithHeadroom(buf, socks5UDPMaxHeaderLen); err != nil {
		t.Fatalf("WriteWithHeadroom() error = %v", err)
	}
	_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 128)
	n, _, err := relay.ReadFromUDP(got)
	if err != nil {
		t.Fatalf("relay.ReadFromUDP() error = %v", err)
	}
	if !bytes.Equal(got[:hdrLen], hdr[:hdrLen]) {
		t.Fatalf("SOCKS5 header = %x, want %x", got[:hdrLen], hdr[:hdrLen])
	}
	if !bytes.Equal(got[hdrLen:n], payload) {
		t.Fatalf("SOCKS5 payload = %q, want %q", got[hdrLen:n], payload)
	}

	// Insufficient headroom requires a separate buffer.
	if err := f.WriteWithHeadroom(payload, 0); err != nil {
		t.Fatalf("WriteWithHeadroom(headroom=0) error = %v", err)
	}
	n, _, err = relay.ReadFromUDP(got)
	if err != nil || !bytes.Equal(got[hdrLen:n], payload) {
		t.Fatalf("fallback payload = %q, err = %v", got[hdrLen:n], err)
	}
}

func TestSocks5UDPMultiplexesPerClientAndValidatesReplySource(t *testing.T) {
	spoofRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer spoofRelay.Close()

	// Relay echoes payload with "reply:" prefix tagged with the exact destination,
	// after first injecting a spoofed relay packet and an unsolicited source packet
	// which must both be dropped.
	var firstAssocPort atomic.Int32
	var portMismatch atomic.Bool
	unsolicitedSrc := netip.MustParseAddrPort("198.51.100.99:7777")
	server := startFakeSocks5UDPServer(t, nil, func(relay *net.UDPConn, from *net.UDPAddr, dst netip.AddrPort, payload []byte) {
		if !firstAssocPort.CompareAndSwap(0, int32(from.Port)) &&
			firstAssocPort.Load() != int32(from.Port) {
			portMismatch.Store(true)
		}
		// 1. Spoofed packet from wrong relay port with valid destination header.
		_, _ = spoofRelay.WriteToUDP(encodeSocks5UDPDatagram(dst, []byte("wrong-relay")), from)
		// 2. Unsolicited remote source IP/port from the real relay.
		_, _ = relay.WriteToUDP(encodeSocks5UDPDatagram(unsolicitedSrc, []byte("unsolicited")), from)
		// 3. Genuine reply from the queried destination.
		_, _ = relay.WriteToUDP(encodeSocks5UDPDatagram(dst, append([]byte("reply:"), payload...)), from)
	})
	proxy, port := startTestUDPProxy(t, server.TCPAddr(), "only_socks5")

	token1, err := proxy.local.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9001)
	if err != nil {
		t.Fatal(err)
	}
	token2, err := proxy.local.UDPRegistry().Register(syscall.AF_INET, "198.51.100.20", 9002)
	if err != nil {
		t.Fatal(err)
	}

	// Single unconnected client socket sending to two distinct destinations.
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	dst1 := &net.UDPAddr{IP: tokenToIP(token1), Port: port}
	dst2 := &net.UDPAddr{IP: tokenToIP(token2), Port: port}
	if _, err := client.WriteToUDP([]byte("one"), dst1); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WriteToUDP([]byte("two"), dst2); err != nil {
		t.Fatal(err)
	}

	got := make(map[string]string)
	buf := make([]byte, 128)
	for len(got) < 2 {
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("client.ReadFromUDP() = %v (got %v)", err, got)
		}
		got[from.IP.String()] = string(buf[:n])
	}
	if got[tokenToIP(token1).String()] != "reply:one" {
		t.Fatalf("reply for token1 = %q, want reply:one", got[tokenToIP(token1).String()])
	}
	if got[tokenToIP(token2).String()] != "reply:two" {
		t.Fatalf("reply for token2 = %q, want reply:two", got[tokenToIP(token2).String()])
	}
	if accepts := server.accepts.Load(); accepts != 1 {
		t.Fatalf("SOCKS5 TCP control accepts = %d, want 1 (shared per client socket)", accepts)
	}
	if portMismatch.Load() {
		t.Fatal("multiplexed destinations used different local UDP ports")
	}

	// Expiring one destination keeps the shared association alive for the other.
	stale := time.Now().Add(-udpSessionIdle - time.Second)
	proxy.mu.Lock()
	for k, s := range proxy.sessions {
		if k.token == token1 {
			s.touch(stale)
		}
	}
	proxy.mu.Unlock()
	proxy.closeIdleSessions(time.Now())

	if _, err := client.WriteToUDP([]byte("two-again"), dst2); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := client.ReadFromUDP(buf)
	if err != nil || from.IP.String() != tokenToIP(token2).String() || string(buf[:n]) != "reply:two-again" {
		t.Fatalf("reply after expiring sibling = %q from %v, err=%v", buf[:n], from, err)
	}
	if accepts := server.accepts.Load(); accepts != 1 {
		t.Fatalf("SOCKS5 TCP control accepts after sibling expiry = %d, want 1", accepts)
	}

	// Closing the single TCP control connection tears down the remaining session.
	server.closeControl()
	waitUDPSessionsCleared(t, proxy)
}
