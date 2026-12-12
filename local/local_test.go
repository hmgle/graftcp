package local

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

type counterDialer struct {
	called atomic.Int32
	err    error
	conn   net.Conn
}

func (d *counterDialer) Dial(network, addr string) (net.Conn, error) {
	d.called.Add(1)
	if d.err != nil {
		return nil, d.err
	}
	return d.conn, nil
}

// TestDialTCPReturnsErrBadDialerWhenAllProxiesUnset exercises the BadDialer
// branch reached from HandleConn when the user picks a mode whose dialer was
// never configured (e.g. only_socks5 without a SOCKS5 address).
func TestDialTCPReturnsErrBadDialerWhenAllProxiesUnset(t *testing.T) {
	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatalf("NewLocalListener() error = %v", err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatalf("SetSelectMode() error = %v", err)
	}

	if _, err := l.dialTCP("example.com:80"); err == nil {
		t.Fatal("dialTCP() unexpectedly succeeded with no SOCKS5 dialer")
	} else if err != errBadDialer {
		t.Fatalf("dialTCP() err = %v, want errBadDialer", err)
	}
}

// TestDialTCPAutoFallsBackToHTTPThenDirect verifies that auto-select first
// tries the SOCKS5 dialer, then HTTP, then a direct net.Dial. The direct path
// uses a real loopback listener.
func TestDialTCPAutoFallsBackToHTTPThenDirect(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatalf("NewLocalListener() error = %v", err)
	}
	if err := l.SetSelectMode("auto"); err != nil {
		t.Fatalf("SetSelectMode() error = %v", err)
	}

	socks := &counterDialer{err: errBadDialer}
	httpd := &counterDialer{err: errBadDialer}
	l.socks5Dialer = socks
	l.httpProxyDialer = httpd

	conn, err := l.dialTCP(upstream.Addr().String())
	if err != nil {
		t.Fatalf("dialTCP() error = %v", err)
	}
	defer conn.Close()

	if got := socks.called.Load(); got != 1 {
		t.Fatalf("socks5 dialer called %d times, want 1", got)
	}
	if got := httpd.called.Load(); got != 1 {
		t.Fatalf("http dialer called %d times, want 1", got)
	}
}

func TestInitialDirectDialRequiresConfiguredDialer(t *testing.T) {
	for _, mode := range []string{"direct", "auto", "random"} {
		var l Local
		if err := l.SetSelectMode(mode); err != nil {
			t.Fatal(err)
		}
		if _, err := l.dialTCP("127.0.0.1:0"); !errors.Is(err, errBadDialer) {
			t.Errorf("%s without a dialer returned %v, want errBadDialer", mode, err)
		}
	}
}

// S, H and D record SOCKS5, HTTP and direct attempts. Function dialers
// also exercise selection with non-comparable interface values.
func TestDialTCPSelectionOrder(t *testing.T) {
	for _, tc := range []struct {
		mode, configured, want string
	}{
		{"", "SH", "S"}, // Legacy NewLocal callers without SetSelectMode.
		{"auto", "SH", "SHD"},
		{"auto", "H", "HD"},
		{"auto", "S", "SD"},
		{"auto", "", "D"},
		{"direct", "SH", "D"},
		{"only_http_proxy", "SH", "H"},
		{"only_socks5", "SH", "S"},
		{"random", "H", "H"},
		{"random", "S", "S"},
		{"random", "", "D"},
	} {
		l, err := NewLocalListener(":0")
		if err != nil {
			t.Fatal(err)
		}
		if tc.mode != "" {
			if err := l.SetSelectMode(tc.mode); err != nil {
				t.Fatal(err)
			}
		}
		var calls string
		fail := func(name string) dialerFunc {
			return func(string, string) (net.Conn, error) {
				calls += name
				return nil, errBadDialer
			}
		}
		if strings.Contains(tc.configured, "S") {
			l.socks5Dialer = fail("S")
		}
		if strings.Contains(tc.configured, "H") {
			l.httpProxyDialer = fail("H")
		}
		l.directDialer = fail("D")
		if _, err := l.dialTCP("example.com:80"); err != errBadDialer || calls != tc.want {
			t.Errorf("mode %q with %q: calls = %q, err = %v, want %q", tc.mode, tc.configured, calls, err, tc.want)
		}
	}
}

func TestConfigureProxyValidatesForcedModes(t *testing.T) {
	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatalf("NewLocalListener() error = %v", err)
	}
	if err := l.SetSelectMode("only_socks5"); err != nil {
		t.Fatalf("SetSelectMode() error = %v", err)
	}
	if err := l.ConfigureProxy("", "", "", ""); err == nil {
		t.Fatal("ConfigureProxy() succeeded without required SOCKS5 proxy")
	}
}

func TestConfigureProxyReturnsAddressErrors(t *testing.T) {
	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatalf("NewLocalListener() error = %v", err)
	}
	if err := l.ConfigureProxy("bad address", "", "", "also bad"); err == nil {
		t.Fatal("ConfigureProxy() succeeded for invalid proxy addresses")
	} else if msg := err.Error(); !strings.Contains(msg, "resolve socks5 proxy") ||
		!strings.Contains(msg, "resolve http proxy") {
		t.Fatalf("ConfigureProxy() err = %v, want both address errors", err)
	}
}

func TestDialTCPContextSkipsFallbackOnCanceledContext(t *testing.T) {
	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("auto"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	socks := contextTestDialer{
		dialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			cancel()
			return nil, c.Err()
		},
	}
	httpd := &counterDialer{err: errors.New("should not be called")}
	direct := &counterDialer{err: errors.New("should not be called")}
	l.socks5Dialer = socks
	l.httpProxyDialer = httpd
	l.directDialer = direct

	if _, err := l.dialTCPContext(ctx, "127.0.0.1:1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("dialTCPContext() err = %v, want context.Canceled", err)
	}
	if httpd.called.Load() != 0 || direct.called.Load() != 0 {
		t.Fatalf("unexpected fallback calls after cancel: http=%d direct=%d", httpd.called.Load(), direct.called.Load())
	}
}

func TestConfigureHTTPProxyURLAndAuth(t *testing.T) {
	l, err := NewLocalListener(":0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ConfigureHTTPProxy("http://alice:secret@127.0.0.1:8080"); err != nil {
		t.Fatalf("ConfigureHTTPProxy(URL) error = %v", err)
	}
	d, ok := l.httpProxyDialer.(*httpDialer)
	if !ok {
		t.Fatalf("httpProxyDialer = %T, want *httpDialer", l.httpProxyDialer)
	}
	if d.host != "127.0.0.1:8080" || d.authHeader != "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n" {
		t.Fatalf("unexpected httpDialer config: %+v", d)
	}
	if err := l.ConfigureHTTPProxy("https://127.0.0.1:8443"); err == nil {
		t.Fatal("ConfigureHTTPProxy(https://) unexpectedly succeeded")
	}
}
