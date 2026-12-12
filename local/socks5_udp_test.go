package local

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestUDPProxyForwardsThroughSocks5UDPAssociate(t *testing.T) {
	server := startFakeSocks5UDPServer(t, []byte("pong"))
	defer server.Close()

	l, err := NewLocal(":0", server.TCPAddr(), "", "", "")
	if err != nil {
		t.Fatalf("NewLocal() error = %v", err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatalf("SetSelectMode() error = %v", err)
	}
	proxy, port, err := l.StartUDPProxy()
	if err != nil {
		t.Fatalf("StartUDPProxy() error = %v", err)
	}
	defer proxy.Close()

	token, err := l.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9999)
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
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	buf := make([]byte, 512)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("client.Read() error = %v", err)
	}
	if got, want := string(buf[:n]), "pong"; got != want {
		t.Fatalf("SOCKS5 UDP response = %q, want %q", got, want)
	}

	select {
	case got := <-server.payloads:
		if string(got) != "ping" {
			t.Fatalf("SOCKS5 relay payload = %q, want %q", got, "ping")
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
	server := startFakeSocks5UDPServer(t, nil)
	defer server.Close()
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
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	closeControl := make(chan struct{})
	associated := make(chan struct{})
	go func() {
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNone})
		req := make([]byte, 10)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
		reply := []byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, byte(udpPort >> 8), byte(udpPort)}
		_, _ = conn.Write(reply)
		close(associated)
		<-closeControl
	}()

	l, err := NewLocal(":0", tcpLn.Addr().String(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartUDPProxy()
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	token, err := l.UDPRegistry().Register(syscall.AF_INET, "198.51.100.20", 9999)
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
	case <-associated:
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 UDP association never established")
	}

	// Close the SOCKS5 TCP control connection; session must be removed promptly.
	close(closeControl)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		proxy.mu.RLock()
		n := len(proxy.sessions)
		proxy.mu.RUnlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("UDP session remained after SOCKS5 TCP control connection closed")
}

type fakeSocks5UDPServer struct {
	tcpLn    net.Listener
	udpConn  *net.UDPConn
	payloads chan []byte
	once     sync.Once
}

func startFakeSocks5UDPServer(t *testing.T, response []byte) *fakeSocks5UDPServer {
	t.Helper()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp error = %v", err)
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("Listen udp error = %v", err)
	}
	server := &fakeSocks5UDPServer{
		tcpLn:    tcpLn,
		udpConn:  udpConn,
		payloads: make(chan []byte, 1),
	}
	go server.serveTCP(t, response)
	go server.serveUDP(t, response)
	return server
}

func (s *fakeSocks5UDPServer) TCPAddr() string {
	return s.tcpLn.Addr().String()
}

func (s *fakeSocks5UDPServer) Close() {
	s.once.Do(func() {
		_ = s.tcpLn.Close()
		_ = s.udpConn.Close()
	})
}

func (s *fakeSocks5UDPServer) serveTCP(t *testing.T, response []byte) {
	conn, err := s.tcpLn.Accept()
	if err != nil {
		return
	}
	defer conn.Close()

	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Errorf("read greeting header: %v", err)
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		t.Errorf("read methods: %v", err)
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		t.Errorf("write auth reply: %v", err)
		return
	}

	req := make([]byte, 10)
	if _, err := io.ReadFull(conn, req); err != nil {
		t.Errorf("read UDP associate request: %v", err)
		return
	}
	udpPort := s.udpConn.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, byte(udpPort >> 8), byte(udpPort)}
	if _, err := conn.Write(reply); err != nil {
		t.Errorf("write UDP associate reply: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

func encodeSocks5UDPDatagram(dest *net.UDPAddr, payload []byte) ([]byte, error) {
	if dest == nil {
		return nil, fmt.Errorf("nil SOCKS5 UDP destination")
	}
	var header [socks5UDPMaxHeaderLen]byte
	n, err := encodeSocks5UDPHeader(dest.AddrPort(), &header)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n+len(payload))
	copy(out, header[:n])
	copy(out[n:], payload)
	return out, nil
}

func (s *fakeSocks5UDPServer) serveUDP(t *testing.T, response []byte) {
	buf := make([]byte, 512)
	n, addr, err := s.udpConn.ReadFromUDP(buf)
	if err != nil {
		return
	}
	_, payload, err := parseSocks5UDPDatagram(buf[:n])
	if err != nil {
		t.Errorf("parse SOCKS5 UDP datagram: %v", err)
		return
	}
	s.payloads <- payload
	packet, err := encodeSocks5UDPDatagram(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 9999}, response)
	if err != nil {
		t.Errorf("encode SOCKS5 UDP datagram: %v", err)
		return
	}
	_, _ = s.udpConn.WriteToUDP(packet, addr)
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
	defer tcpLn.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	server := &fakeSocks5UDPServer{
		tcpLn:    tcpLn,
		udpConn:  udpConn,
		payloads: make(chan []byte, 1),
	}
	defer server.Close()
	go server.serveTCP(t, []byte("pong64"))
	go server.serveUDP(t, []byte("pong64"))

	l, err := NewLocal(":0", tcpLn.Addr().String(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartUDPProxy()
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	token, err := l.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9999)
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
		req := make([]byte, 10)
		_, _ = io.ReadFull(server, req)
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
	defer clientUDP.Close()

	relayAP := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	dest := netip.MustParseAddrPort("[2001:db8::1]:5353")
	var hdr [socks5UDPMaxHeaderLen]byte
	hdrLen, err := encodeSocks5UDPHeader(dest, &hdr)
	if err != nil {
		t.Fatal(err)
	}
	f := &socks5UDPForwarder{
		header:    hdr,
		headerLen: hdrLen,
		client: &socks5UDPClient{assoc: &socks5UDPAssociation{
			udp:       clientUDP,
			relayAddr: canonicalAddrPort(relayAP),
		}},
	}

	payload := []byte("headroom-payload")
	buf := make([]byte, socks5UDPMaxHeaderLen+len(payload))
	copy(buf[socks5UDPMaxHeaderLen:], payload)

	if err := f.WriteWithHeadroom(buf, socks5UDPMaxHeaderLen, len(payload)); err != nil {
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

	// Insufficient headroom falls back to Write cleanly.
	if err := f.WriteWithHeadroom(payload, 0, len(payload)); err != nil {
		t.Fatalf("WriteWithHeadroom(headroom=0) error = %v", err)
	}
	n, _, err = relay.ReadFromUDP(got)
	if err != nil || !bytes.Equal(got[hdrLen:n], payload) {
		t.Fatalf("fallback payload = %q, err = %v", got[hdrLen:n], err)
	}
}

func TestSocks5UDPMultiplexesPerClientAndValidatesReplySource(t *testing.T) {
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	relayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relayConn.Close()
	spoofRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer spoofRelay.Close()

	var tcpAccepts atomic.Int32
	closeControl := make(chan struct{})
	closeControlOnce := sync.OnceFunc(func() { close(closeControl) })
	defer closeControlOnce()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			tcpAccepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{socks5Version, socks5AuthNone})
				req := make([]byte, 10)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				udpPort := relayConn.LocalAddr().(*net.UDPAddr).Port
				reply := []byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, byte(udpPort >> 8), byte(udpPort)}
				_, _ = c.Write(reply)
				<-closeControl
			}(conn)
		}
	}()

	// Relay echoes payload with "reply:" prefix tagged with the exact destination,
	// after first injecting a spoofed relay packet and an unsolicited source packet
	// which must both be dropped.
	var firstAssocPort atomic.Int32
	var portMismatch atomic.Bool
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !firstAssocPort.CompareAndSwap(0, int32(from.Port)) &&
				firstAssocPort.Load() != int32(from.Port) {
				portMismatch.Store(true)
			}
			dst, payload, err := parseSocks5UDPDatagram(buf[:n])
			if err != nil {
				t.Errorf("relay parse err: %v", err)
				return
			}
			// 1. Spoofed packet from wrong relay port with valid destination header.
			spoofPkt, _ := encodeSocks5UDPDatagram(net.UDPAddrFromAddrPort(dst), []byte("wrong-relay"))
			_, _ = spoofRelay.WriteToUDP(spoofPkt, from)
			// 2. Unsolicited remote source IP/port from the real relay.
			unsolicitedPkt, _ := encodeSocks5UDPDatagram(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 7777}, []byte("unsolicited"))
			_, _ = relayConn.WriteToUDP(unsolicitedPkt, from)
			// 3. Genuine reply from the queried destination.
			realPkt, _ := encodeSocks5UDPDatagram(net.UDPAddrFromAddrPort(dst), append([]byte("reply:"), payload...))
			_, _ = relayConn.WriteToUDP(realPkt, from)
		}
	}()

	l, err := NewLocal(":0", tcpLn.Addr().String(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartUDPProxy()
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	token1, err := l.UDPRegistry().Register(syscall.AF_INET, "198.51.100.10", 9001)
	if err != nil {
		t.Fatal(err)
	}
	token2, err := l.UDPRegistry().Register(syscall.AF_INET, "198.51.100.20", 9002)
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
	if accepts := tcpAccepts.Load(); accepts != 1 {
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
	if accepts := tcpAccepts.Load(); accepts != 1 {
		t.Fatalf("SOCKS5 TCP control accepts after sibling expiry = %d, want 1", accepts)
	}

	// Closing the single TCP control connection tears down the remaining session.
	closeControlOnce()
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
	t.Fatal("multiplexed sessions remained after SOCKS5 TCP control connection closed")
}
