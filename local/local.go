package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

type modeT int

var errBadDialer = errors.New("bad dialer")

const (
	tcpDialTimeout = 30 * time.Second
	tcpRouteIdle   = 2 * time.Minute
	tcpRouteGC     = 30 * time.Second

	// AutoSelectMode select socks5 if socks5 is reachable, else HTTP proxy
	AutoSelectMode modeT = iota
	// RandomSelectMode select a configured proxy randomly
	RandomSelectMode
	// OnlySocks5Mode force use socks5
	OnlySocks5Mode
	// OnlyHTTPProxyMode force use HTTP proxy
	OnlyHTTPProxyMode
	// DirectMode direct connect
	DirectMode
)

// Local ...
type Local struct {
	faddr *net.TCPAddr // Frontend address for the embedded local proxy

	faddrString string

	socks5Dialer    proxy.Dialer
	httpProxyDialer proxy.Dialer
	directDialer    proxy.Dialer
	socks5Network   string
	socks5Addr      string
	socks5Username  string
	socks5Password  string

	routes    *RouteRegistry
	udpRoutes *DatagramRouteRegistry

	selectMode modeT
}

type timeoutDialer struct {
	timeout time.Duration
}

func (d timeoutDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d timeoutDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.timeout}
	return dialer.DialContext(ctx, network, addr)
}

type socks5ProxyEndpoint struct {
	network string
	address string
}

// SOCKS5.Dial returns the raw transport, preserving CloseWrite and splice.
// SOCKS5.DialContext wraps the transport in *socks.Conn, so only use it when
// a caller supplies a cancellable/deadline context (such as DNS-over-TCP).
type socks5ConnectDialer struct{ proxy.Dialer }

func (d socks5ConnectDialer) Dial(network, addr string) (net.Conn, error) {
	conn, err := d.Dialer.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	if err := clearProxyDeadline(conn); err != nil {
		return nil, err
	}
	return conn, nil
}

func (d socks5ConnectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx.Done() == nil {
		return d.Dial(network, addr)
	}
	conn, err := dialWithContext(ctx, d.Dialer, network, addr)
	if err != nil {
		return nil, err
	}
	if err := clearProxyDeadline(conn); err != nil {
		return nil, err
	}
	return conn, nil
}

func dialWithContext(ctx context.Context, dialer proxy.Dialer, network, addr string) (net.Conn, error) {
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	if ctx.Done() == nil {
		return dialer.Dial(network, addr)
	}
	return dialProxyContext(ctx, dialer, network, addr)
}

func (e socks5ProxyEndpoint) String() string {
	if e.network == "unix" {
		return "unix:" + e.address
	}
	return e.address
}

func resolveSocks5ProxyEndpoint(addr string) (socks5ProxyEndpoint, error) {
	if path, ok := socks5UnixSocketPath(addr); ok {
		unixAddr, err := net.ResolveUnixAddr("unix", path)
		if err != nil {
			return socks5ProxyEndpoint{}, err
		}
		if unixAddr.Name == "" {
			return socks5ProxyEndpoint{}, fmt.Errorf("empty unix socket path")
		}
		return socks5ProxyEndpoint{network: "unix", address: unixAddr.Name}, nil
	}

	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return socks5ProxyEndpoint{}, err
	}
	return socks5ProxyEndpoint{network: "tcp", address: tcpAddr.String()}, nil
}

func socks5UnixSocketPath(addr string) (string, bool) {
	switch {
	case strings.HasPrefix(addr, "unix://"):
		return strings.TrimPrefix(addr, "unix://"), true
	case strings.HasPrefix(addr, "unix:"):
		return strings.TrimPrefix(addr, "unix:"), true
	case strings.HasPrefix(addr, "/"):
		return addr, true
	default:
		return "", false
	}
}

// GetFAddr return faddrString and faddr of l.
func (l *Local) GetFAddr() (faddrString string, faddr *net.TCPAddr) {
	return l.faddrString, l.faddr
}

// NewLocalListener creates a Local with only its frontend listener address and registries.
func NewLocalListener(listenAddr string) (*Local, error) {
	listenTCPAddr, err := net.ResolveTCPAddr("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve frontend %q: %w", listenAddr, err)
	}
	local := &Local{
		faddr:       listenTCPAddr,
		faddrString: listenAddr,
		routes:      NewRouteRegistry(),
		udpRoutes:   NewDatagramRouteRegistry(),
	}
	local.directDialer = timeoutDialer{timeout: tcpDialTimeout}

	return local, nil
}

// NewLocal ...
func NewLocal(listenAddr, socks5Addr, socks5Username, socks5Password, httpProxyAddr string) (*Local, error) {
	local, err := NewLocalListener(listenAddr)
	if err != nil {
		return nil, err
	}
	if err := local.ConfigureProxy(socks5Addr, socks5Username, socks5Password, httpProxyAddr); err != nil {
		return nil, err
	}
	return local, nil
}

// ConfigureProxy configures the upstream proxy dialers used by the local
// listener. Both halves are independent; passing an empty address clears the
// corresponding dialer without touching the other one. Errors leave the
// affected dialer unset and are returned to the caller.
func (l *Local) ConfigureProxy(socks5Addr, socks5Username, socks5Password, httpProxyAddr string) error {
	var errs []error
	if err := l.ConfigureSOCKS5(socks5Addr, socks5Username, socks5Password); err != nil {
		errs = append(errs, err)
	}
	if err := l.ConfigureHTTPProxy(httpProxyAddr); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return l.ValidateProxyConfig()
}

// ConfigureSOCKS5 installs (or clears) the SOCKS5 dialer.
func (l *Local) ConfigureSOCKS5(addr, username, password string) error {
	l.socks5Dialer = nil
	l.socks5Network = ""
	l.socks5Addr = ""
	l.socks5Username = ""
	l.socks5Password = ""

	if addr == "" {
		return nil
	}
	endpoint, err := resolveSocks5ProxyEndpoint(addr)
	if err != nil {
		return fmt.Errorf("resolve socks5 proxy %q: %w", addr, err)
	}
	var auth *proxy.Auth
	if username != "" {
		auth = &proxy.Auth{User: username, Password: password}
	}
	forward := l.directDialer
	if forward == nil {
		forward = timeoutDialer{timeout: tcpDialTimeout}
	}
	dialer, err := proxy.SOCKS5(endpoint.network, endpoint.address, auth, proxyHandshakeTransport{forward})
	if err != nil {
		return fmt.Errorf("create SOCKS5 proxy %q: %w", endpoint.String(), err)
	}
	l.socks5Dialer = socks5ConnectDialer{dialer}
	l.socks5Network = endpoint.network
	l.socks5Addr = endpoint.address
	l.socks5Username = username
	l.socks5Password = password
	return nil
}

// ConfigureHTTPProxy installs (or clears) the HTTP CONNECT dialer.
// Accepts either host:port or an http://[user:pass@]host:port URL.
func (l *Local) ConfigureHTTPProxy(addr string) error {
	l.httpProxyDialer = nil

	if addr == "" {
		return nil
	}
	hostPort := addr
	var isAuth bool
	var username, password string
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return fmt.Errorf("parse http proxy %q: %w", addr, err)
		}
		if !strings.EqualFold(u.Scheme, "http") {
			return fmt.Errorf("unsupported http proxy scheme %q in %q (only http:// is supported)", u.Scheme, addr)
		}
		if u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid http proxy URL %q", addr)
		}
		hostPort = u.Host
		if u.User != nil {
			isAuth = true
			username = u.User.Username()
			password, _ = u.User.Password()
		}
	}
	tcpAddr, err := net.ResolveTCPAddr("tcp", hostPort)
	if err != nil {
		return fmt.Errorf("resolve http proxy %q: %w", addr, err)
	}
	forward := l.directDialer
	if forward == nil {
		forward = timeoutDialer{timeout: tcpDialTimeout}
	}
	d := &httpDialer{
		host:     tcpAddr.String(),
		isAuth:   isAuth,
		username: username,
		password: password,
		forward:  forward,
	}
	if d.isAuth {
		d.authHeader = d.proxyAuthHeader()
	}
	l.httpProxyDialer = d
	return nil
}

// Registry exposes the route registry used by the local proxy listener.
func (l *Local) Registry() *RouteRegistry {
	return l.routes
}

// UDPRegistry exposes the datagram route registry used by the local UDP proxy.
func (l *Local) UDPRegistry() *DatagramRouteRegistry {
	return l.udpRoutes
}

var selectModes = map[string]modeT{
	"auto":            AutoSelectMode,
	"random":          RandomSelectMode,
	"only_http_proxy": OnlyHTTPProxyMode,
	"only_socks5":     OnlySocks5Mode,
	"direct":          DirectMode,
}

// SetSelectMode set the select mode for l.
func (l *Local) SetSelectMode(mode string) error {
	m, ok := selectModes[mode]
	if !ok {
		return fmt.Errorf("unknown proxy selection mode %q", mode)
	}
	l.selectMode = m
	return nil
}

// ValidateProxyConfig reports selection modes that cannot possibly dial with
// the currently configured upstreams.
func (l *Local) ValidateProxyConfig() error {
	switch l.selectMode {
	case OnlySocks5Mode:
		if l.socks5Dialer == nil {
			return fmt.Errorf("proxy selection mode only_socks5 requires --socks5")
		}
	case OnlyHTTPProxyMode:
		if l.httpProxyDialer == nil {
			return fmt.Errorf("proxy selection mode only_http_proxy requires --http_proxy")
		}
	}
	return nil
}

type dialerKind uint8

const (
	dialerNone dialerKind = iota
	dialerSocks5
	dialerHTTP
	dialerDirect
)

func (l *Local) selectDialer() (proxy.Dialer, dialerKind) {
	switch l.selectMode {
	case AutoSelectMode:
		if l.socks5Dialer != nil {
			return l.socks5Dialer, dialerSocks5
		} else if l.httpProxyDialer != nil {
			return l.httpProxyDialer, dialerHTTP
		}
		return l.directDialer, dialerDirect
	case RandomSelectMode:
		if l.socks5Dialer != nil && l.httpProxyDialer != nil {
			if rand.Intn(2) == 0 {
				return l.socks5Dialer, dialerSocks5
			}
			return l.httpProxyDialer, dialerHTTP
		} else if l.socks5Dialer != nil {
			return l.socks5Dialer, dialerSocks5
		} else if l.httpProxyDialer != nil {
			return l.httpProxyDialer, dialerHTTP
		}
		return l.directDialer, dialerDirect
	case OnlySocks5Mode:
		return l.socks5Dialer, dialerSocks5
	case OnlyHTTPProxyMode:
		return l.httpProxyDialer, dialerHTTP
	case DirectMode:
		return l.directDialer, dialerDirect
	default:
		return l.socks5Dialer, dialerSocks5
	}
}

func (l *Local) proxySelector() proxy.Dialer {
	dialer, _ := l.selectDialer()
	return dialer
}

func (l *Local) dialTCP(destAddr string) (net.Conn, error) {
	return l.dialTCPContext(context.Background(), destAddr)
}

func (l *Local) dialTCPContext(ctx context.Context, destAddr string) (net.Conn, error) {
	dialer, kind := l.selectDialer()
	if dialer == nil {
		return nil, errBadDialer
	}
	destConn, err := dialWithContext(ctx, dialer, "tcp", destAddr)
	if err != nil && ctx.Err() == nil && l.selectMode == AutoSelectMode {
		if l.httpProxyDialer != nil && kind != dialerHTTP {
			log.Infof("try http_proxy for %s", destAddr)
			destConn, err = dialWithContext(ctx, l.httpProxyDialer, "tcp", destAddr)
		}
		if err != nil && ctx.Err() == nil && kind != dialerDirect {
			log.Infof("dial %s direct", destAddr)
			direct := l.directDialer
			if direct == nil {
				direct = timeoutDialer{timeout: tcpDialTimeout}
			}
			destConn, err = dialWithContext(ctx, direct, "tcp", destAddr)
		}
	}
	return destConn, err
}

// StartListen start listening.
func (l *Local) StartListen() (*net.TCPListener, error) {
	ln, err := net.ListenTCP("tcp", l.faddr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", l.faddr.String(), err)
	}
	if bound, ok := ln.Addr().(*net.TCPAddr); ok {
		l.faddr = bound
		l.faddrString = bound.String()
	}
	log.Infof("graftcp local listener started on %s", l.faddrString)
	return ln, nil
}

// StartService start service.
func (l *Local) StartService(ln *net.TCPListener) {
	done := make(chan struct{})
	go l.gcRouteLoop(done)
	defer close(done)

	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Errorf("accept err: %s", err.Error())
			}
			break
		}
		go l.HandleConn(conn)
	}
}

func (l *Local) gcRouteLoop(done <-chan struct{}) {
	ticker := time.NewTicker(tcpRouteGC)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.routes.SweepIdle(time.Now(), tcpRouteIdle)
		case <-done:
			return
		}
	}
}

// Start listening and service.
func (l *Local) Start() {
	ln, err := l.StartListen()
	if err != nil {
		log.Fatalf("l.StartListen err: %s", err.Error())
		return
	}
	defer ln.Close()

	l.StartService(ln)
}

// HandleConn handle conn.
func (l *Local) HandleConn(conn *net.TCPConn) error {
	laddr := conn.LocalAddr().(*net.TCPAddr)
	dest, ok := l.routes.ConsumeAddrPort(laddr.IP)
	if !ok {
		raddr := conn.RemoteAddr().(*net.TCPAddr)
		log.Errorf("route lookup failed for source %s, local %s", raddr.String(), laddr.String())
		conn.Close()
		return fmt.Errorf("can't find the destAddr for %s", raddr.String())
	}
	destAddr := dest.String()
	if logEnabled() {
		raddr := conn.RemoteAddr().(*net.TCPAddr)
		log.Infof("Request Token: %s, Source Addr: %s, Dest Addr: %s", laddr.IP.String(), raddr.String(), destAddr)
	}

	destConn, err := l.dialTCP(destAddr)
	if errors.Is(err, errBadDialer) {
		log.Errorf("bad dialer, please check the config for proxy")
		conn.Close()
		return err
	}
	if err != nil {
		log.Errorf("dialer.Dial(%s) err: %s", destAddr, err.Error())
		conn.Close()
		return err
	}
	defer conn.Close()
	defer destConn.Close()
	relay(conn, destConn)
	return nil
}

// A clean EOF ends one direction. Keep the reverse stream open for replies.
func relay(a, b net.Conn) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := copyAndCloseWrite(a, b); err != nil {
			closeBoth()
		}
	}()
	if err := copyAndCloseWrite(b, a); err != nil {
		closeBoth()
	}
	<-done
}

func copyAndCloseWrite(dst, src net.Conn) error {
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	return closeWrite(dst)
}

func closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
