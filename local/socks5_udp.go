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

	"golang.org/x/net/proxy"
)

const (
	socks5Version         = 0x05
	socks5AuthNone        = 0x00
	socks5AuthUserPass    = 0x02
	socks5AuthNoAccept    = 0xff
	socks5CmdUDP          = 0x03
	socks5AtypIPv4        = 0x01
	socks5AtypDomain      = 0x03
	socks5AtypIPv6        = 0x04
	socks5HandshakeTime   = 10 * time.Second
	socks5UDPMaxHeaderLen = 22
)

type socks5UDPForwarder struct {
	proxy       *UDPProxy
	session     *udpSession
	header      [socks5UDPMaxHeaderLen]byte // pre-encoded RFC 1928 UDP header (10B IPv4 or 22B IPv6)
	headerLen   int
	association *socks5UDPAssociation
}

type socks5UDPAssociation struct {
	tcp       net.Conn
	udp       *net.UDPConn
	relayAddr netip.AddrPort
	closeOnce sync.Once
}

func encodeSocks5UDPHeader(dest netip.AddrPort, dst []byte) (int, error) {
	if !dest.IsValid() {
		return 0, fmt.Errorf("invalid SOCKS5 UDP destination")
	}
	addr := dest.Addr()
	dst[0] = 0x00
	dst[1] = 0x00
	dst[2] = 0x00
	if addr.Is4() || addr.Is4In6() {
		v4 := addr.As4()
		dst[3] = socks5AtypIPv4
		copy(dst[4:8], v4[:])
		binary.BigEndian.PutUint16(dst[8:10], dest.Port())
		return 10, nil
	}
	v6 := addr.As16()
	dst[3] = socks5AtypIPv6
	copy(dst[4:20], v6[:])
	binary.BigEndian.PutUint16(dst[20:22], dest.Port())
	return 22, nil
}

func (l *Local) newSocks5UDPForwarder(proxy *UDPProxy, session *udpSession) (udpForwarder, error) {
	if l.socks5Addr == "" {
		return nil, fmt.Errorf("SOCKS5 proxy is not configured")
	}
	if l.socks5Network != "tcp" {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE over %s proxy transport is unsupported", l.socks5Network)
	}
	var header [22]byte
	headerLen, err := encodeSocks5UDPHeader(session.dest, header[:])
	if err != nil {
		return nil, err
	}
	forward := l.directDialer
	if forward == nil {
		forward = timeoutDialer{timeout: socks5HandshakeTime}
	}
	association, err := newSocks5UDPAssociation(forward, l.socks5Addr, l.socks5Username, l.socks5Password)
	if err != nil {
		return nil, err
	}
	forwarder := &socks5UDPForwarder{
		proxy:       proxy,
		session:     session,
		header:      header,
		headerLen:   headerLen,
		association: association,
	}
	go forwarder.watchControl()
	go forwarder.readLoop()
	return forwarder, nil
}

func (f *socks5UDPForwarder) Write(payload []byte) error {
	total := f.headerLen + len(payload)
	if total <= udpPacketMaxSize+socks5UDPMaxHeaderLen {
		bufPtr := getUDPBuf()
		pkt := (*bufPtr)[:total]
		copy(pkt, f.header[:f.headerLen])
		copy(pkt[f.headerLen:], payload)
		_, err := f.association.udp.WriteToUDPAddrPort(pkt, f.association.relayAddr)
		putUDPBuf(bufPtr)
		return err
	}
	pkt := make([]byte, total)
	copy(pkt, f.header[:f.headerLen])
	copy(pkt[f.headerLen:], payload)
	_, err := f.association.udp.WriteToUDPAddrPort(pkt, f.association.relayAddr)
	return err
}

// WriteWithHeadroom prepends the pre-encoded SOCKS5 UDP header into the
// caller-reserved prefix of buf[:headroom] to avoid copying the payload.
func (f *socks5UDPForwarder) WriteWithHeadroom(buf []byte, headroom, payloadLen int) error {
	if headroom < f.headerLen {
		return f.Write(buf[headroom : headroom+payloadLen])
	}
	start := headroom - f.headerLen
	copy(buf[start:headroom], f.header[:f.headerLen])
	_, err := f.association.udp.WriteToUDPAddrPort(buf[start:headroom+payloadLen], f.association.relayAddr)
	return err
}

func (f *socks5UDPForwarder) Close() error {
	return f.association.Close()
}

// RFC 1928 section 7: a UDP association terminates when its TCP control
// connection closes. Tear down the session immediately on control EOF/error.
func (f *socks5UDPForwarder) watchControl() {
	var buf [1]byte
	for {
		_, err := f.association.tcp.Read(buf[:])
		if err != nil {
			_ = f.association.Close()
			f.proxy.removeSession(f.session)
			return
		}
	}
}

func (f *socks5UDPForwarder) readLoop() {
	bufPtr := getUDPBuf()
	defer putUDPBuf(bufPtr)
	buf := (*bufPtr)[:udpPacketMaxSize]
	for {
		n, _, err := f.association.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("SOCKS5 UDP read err: %s", err.Error())
				f.proxy.removeSession(f.session)
			}
			return
		}
		payload, err := parseSocks5UDPDatagram(buf[:n])
		if err != nil {
			log.Errorf("SOCKS5 UDP response parse err: %s", err.Error())
			continue
		}
		f.session.touchIfStale(time.Now())
		if err := f.proxy.sendToClient(payload, f.session.tokenOOB, f.session.client); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("SOCKS5 UDP response write to %s err: %s", f.session.client.String(), err.Error())
				f.proxy.removeSession(f.session)
			}
			return
		}
	}
}

func (a *socks5UDPAssociation) Close() error {
	var closeErr error
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		if a.udp != nil {
			if err := a.udp.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.tcp != nil {
			if err := a.tcp.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

func newSocks5UDPAssociation(forward proxy.Dialer, proxyAddr, username, password string) (*socks5UDPAssociation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), socks5HandshakeTime)
	defer cancel()
	deadline, _ := ctx.Deadline()

	tcpConn, err := dialWithContext(ctx, forward, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 proxy %q: %w", proxyAddr, err)
	}
	if err := tcpConn.SetDeadline(deadline); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	if err := socks5NegotiateAuth(tcpConn, username, password); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	relayAddr, err := socks5UDPAssociate(ctx, tcpConn, proxyAddr, nil)
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	udpConn, err := listenSocks5UDPForAddr(relayAddr.Addr())
	if err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("create SOCKS5 UDP socket: %w", err)
	}
	if err := clearProxyDeadline(tcpConn); err != nil {
		_ = udpConn.Close()
		return nil, err
	}
	return &socks5UDPAssociation{
		tcp:       tcpConn,
		udp:       udpConn,
		relayAddr: relayAddr,
	}, nil
}

func listenSocks5UDPForAddr(addr netip.Addr) (*net.UDPConn, error) {
	network := "udp"
	if addr.IsValid() {
		addr = addr.Unmap()
		if addr.Is4() {
			network = "udp4"
		} else if addr.Is6() {
			network = "udp6"
		}
	}
	return net.ListenUDP(network, nil)
}

func socks5NegotiateAuth(conn net.Conn, username, password string) error {
	var req [4]byte
	req[0] = socks5Version
	n := 3
	if username != "" {
		req[1] = 2
		req[2] = socks5AuthNone
		req[3] = socks5AuthUserPass
		n = 4
	} else {
		req[1] = 1
		req[2] = socks5AuthNone
	}
	if _, err := conn.Write(req[:n]); err != nil {
		return err
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != socks5Version {
		return fmt.Errorf("bad SOCKS5 auth version %d", resp[0])
	}
	switch resp[1] {
	case socks5AuthNone:
		return nil
	case socks5AuthUserPass:
		return socks5UsernamePasswordAuth(conn, username, password)
	case socks5AuthNoAccept:
		return fmt.Errorf("SOCKS5 proxy rejected all auth methods")
	default:
		return fmt.Errorf("SOCKS5 proxy selected unsupported auth method %d", resp[1])
	}
}

func socks5UsernamePasswordAuth(conn net.Conn, username, password string) error {
	if len(username) > 255 || len(password) > 255 {
		return fmt.Errorf("SOCKS5 username/password is too long")
	}
	req := make([]byte, 0, 3+len(username)+len(password))
	req = append(req, 0x01, byte(len(username)))
	req = append(req, username...)
	req = append(req, byte(len(password)))
	req = append(req, password...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("bad SOCKS5 username/password auth version %d", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 username/password authentication failed")
	}
	return nil
}

func socks5UDPAssociate(ctx context.Context, conn net.Conn, proxyAddr string, bindAddr *net.UDPAddr) (netip.AddrPort, error) {
	req, err := encodeSocks5UDPAssociateRequest(bindAddr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.Write(req); err != nil {
		return netip.AddrPort{}, err
	}
	_, host, port, err := readSocks5Reply(conn)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("SOCKS5 UDP associate returned invalid port %d", port)
	}
	if isUnspecifiedHost(host) {
		if proxyHost, _, splitErr := net.SplitHostPort(proxyAddr); splitErr == nil {
			host = proxyHost
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
	}
	ips, err := (&net.Resolver{}).LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no IP addresses resolved for SOCKS5 UDP relay %q", host)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

// isUnspecifiedHost reports whether host is empty or refers to the IPv4/IPv6
// "any" address. The SOCKS5 spec lets relays advertise such addresses to mean
// "use the same host you connected to me on".
func isUnspecifiedHost(host string) bool {
	if host == "" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		return true
	}
	return false
}

func encodeSocks5UDPAssociateRequest(bindAddr *net.UDPAddr) ([]byte, error) {
	var port uint16
	atyp := byte(socks5AtypIPv4)
	addr := []byte{0x00, 0x00, 0x00, 0x00}
	if bindAddr != nil {
		port = uint16(bindAddr.Port)
		if ip4 := bindAddr.IP.To4(); ip4 != nil {
			addr = ip4
		} else if ip16 := bindAddr.IP.To16(); ip16 != nil {
			atyp = socks5AtypIPv6
			addr = ip16
		} else if len(bindAddr.IP) != 0 {
			return nil, fmt.Errorf("invalid SOCKS5 UDP bind IP %q", bindAddr.IP.String())
		}
	}
	buf := make([]byte, 4+len(addr)+2)
	buf[0] = socks5Version
	buf[1] = socks5CmdUDP
	buf[2] = 0x00
	buf[3] = atyp
	copy(buf[4:], addr)
	binary.BigEndian.PutUint16(buf[4+len(addr):], port)
	return buf, nil
}

func readSocks5Reply(conn net.Conn) (byte, string, int, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, "", 0, err
	}
	if header[0] != socks5Version {
		return 0, "", 0, fmt.Errorf("bad SOCKS5 reply version %d", header[0])
	}
	if header[1] != 0x00 {
		return 0, "", 0, fmt.Errorf("SOCKS5 UDP associate failed with reply %d", header[1])
	}

	host, err := readSocks5Address(conn, header[3])
	if err != nil {
		return 0, "", 0, err
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return 0, "", 0, err
	}
	return header[3], host, int(binary.BigEndian.Uint16(portBuf[:])), nil
}

func readSocks5Address(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return netip.AddrFrom4(ip).String(), nil
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return netip.AddrFrom16(ip).String(), nil
	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", err
		}
		name := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		return string(name), nil
	default:
		return "", fmt.Errorf("unsupported SOCKS5 address type %d", atyp)
	}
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

// The returned payload shares the packet's backing array.
func parseSocks5UDPDatagram(packet []byte) ([]byte, error) {
	if len(packet) < 4 {
		return nil, fmt.Errorf("short SOCKS5 UDP datagram")
	}
	if packet[0] != 0x00 || packet[1] != 0x00 {
		return nil, fmt.Errorf("bad SOCKS5 UDP reserved field")
	}
	if packet[2] != 0x00 {
		return nil, fmt.Errorf("fragmented SOCKS5 UDP datagram is unsupported")
	}
	offset := 4
	switch packet[3] {
	case socks5AtypIPv4:
		offset += net.IPv4len
	case socks5AtypIPv6:
		offset += net.IPv6len
	case socks5AtypDomain:
		if len(packet) < offset+1 {
			return nil, fmt.Errorf("short SOCKS5 UDP domain header")
		}
		offset += 1 + int(packet[offset])
	default:
		return nil, fmt.Errorf("unsupported SOCKS5 UDP address type %d", packet[3])
	}
	offset += 2
	if len(packet) < offset {
		return nil, fmt.Errorf("short SOCKS5 UDP address header")
	}
	return packet[offset:], nil
}
