package local

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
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

func TestEncodeSocks5UDPAssociateRequestUsesBindPort(t *testing.T) {
	req, err := encodeSocks5UDPAssociateRequest(&net.UDPAddr{
		IP:   net.IPv4zero,
		Port: 12345,
	})
	if err != nil {
		t.Fatalf("encodeSocks5UDPAssociateRequest() error = %v", err)
	}
	want := []byte{
		socks5Version, socks5CmdUDP, 0x00,
		socks5AtypIPv4, 0, 0, 0, 0,
		0x30, 0x39,
	}
	if !bytes.Equal(req, want) {
		t.Fatalf("encodeSocks5UDPAssociateRequest() = %v, want %v", req, want)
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
	var header [22]byte
	n, err := encodeSocks5UDPHeader(dest.AddrPort(), header[:])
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
	payload, err := parseSocks5UDPDatagram(buf[:n])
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
	hdrLen, err := encodeSocks5UDPHeader(dest, hdr[:])
	if err != nil {
		t.Fatal(err)
	}
	f := &socks5UDPForwarder{
		header:    hdr,
		headerLen: hdrLen,
		association: &socks5UDPAssociation{
			udp:       clientUDP,
			relayAddr: netip.AddrPortFrom(relayAP.Addr().Unmap(), relayAP.Port()),
		},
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
