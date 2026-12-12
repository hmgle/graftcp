package local

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/proxy"
)

type dialerFunc func(network, addr string) (net.Conn, error)

func (f dialerFunc) Dial(network, addr string) (net.Conn, error) {
	return f(network, addr)
}

type contextTestDialer struct {
	dialerFunc
	dialContext func(context.Context, string, string) (net.Conn, error)
}

func (d contextTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dialContext(ctx, network, addr)
}

func TestHTTPProxyConnectDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		forward := contextTestDialer{
			dialerFunc: func(string, string) (net.Conn, error) {
				time.Sleep(2 * tcpDialTimeout)
				return nil, errors.New("used Dial instead of DialContext")
			},
			dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(start.Add(tcpDialTimeout)) {
					return nil, errors.New("missing HTTP attempt deadline")
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		dialer := httpDialer{forward: forward}
		_, err := dialer.Dial("tcp", "target.test:443")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tcpDialTimeout {
			t.Fatalf("Dial returned %v after %v, want connect timeout after %v", err, time.Since(start), tcpDialTimeout)
		}
	})
}

func TestHTTPProxyClosesLateConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport, peer := net.Pipe()
		defer transport.Close()
		defer peer.Close()
		dialer := httpDialer{forward: dialerFunc(func(string, string) (net.Conn, error) {
			time.Sleep(2 * tcpDialTimeout)
			return transport, nil
		})}
		start := time.Now()
		_, err := dialer.Dial("tcp", "target.test:443")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tcpDialTimeout {
			t.Fatalf("Dial returned %v after %v, want connect timeout after %v", err, time.Since(start), tcpDialTimeout)
		}
		peer.SetReadDeadline(start.Add(3 * tcpDialTimeout))
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late connection was not closed: %v", err)
		}
	})
}

func newPipeHTTPProxy(t *testing.T, serve func(peer net.Conn, req *http.Request)) (httpDialer, net.Conn, net.Conn) {
	t.Helper()
	transport, peer := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = transport.Close()
		_ = peer.Close()
		<-done
	})
	go func() {
		defer close(done)
		req, err := http.ReadRequest(bufio.NewReader(peer))
		if err != nil {
			t.Errorf("ReadRequest() error = %v", err)
			return
		}
		if serve != nil {
			serve(peer, req)
		}
	}()
	return httpDialer{
		host: "proxy.test:8080",
		forward: dialerFunc(func(network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != "proxy.test:8080" {
				t.Errorf("forward Dial(%q, %q), want (tcp, proxy.test:8080)", network, addr)
			}
			return transport, nil
		}),
	}, transport, peer
}

func TestHTTPProxyHandshakeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer, transport, peer := newPipeHTTPProxy(t, func(peer net.Conn, _ *http.Request) {
			time.Sleep(tcpDialTimeout / 4)
			if _, err := io.WriteString(peer, "HTTP/1.1 103 Early Hints\r\n\r\n"); err != nil {
				t.Error(err)
			}
			// Keep the tunnel open without sending a final response.
		})
		// Bound the test even if the dialer never installs its own deadline.
		guard := time.AfterFunc(2*tcpDialTimeout, func() { peer.Close() })
		defer guard.Stop()
		dialer.forward = dialerFunc(func(string, string) (net.Conn, error) {
			time.Sleep(tcpDialTimeout / 4)
			return transport, nil
		})
		start := time.Now()
		_, err := dialer.Dial("tcp", "target.test:443")
		if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != tcpDialTimeout {
			t.Fatalf("Dial returned %v after %v, want timeout after %v", err, time.Since(start), tcpDialTimeout)
		}
	})
}

func TestHTTPProxyCancelDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reqRead := make(chan struct{})
		dialer, _, peer := newPipeHTTPProxy(t, func(net.Conn, *http.Request) {
			close(reqRead)
			// Stall without sending a CONNECT response.
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		start := time.Now()
		done := make(chan error, 1)
		go func() {
			conn, err := dialer.DialContext(ctx, "tcp", "target.test:443")
			if conn != nil {
				_ = conn.Close()
				t.Error("canceled DialContext returned a connection")
			}
			done <- err
		}()

		<-reqRead
		synctest.Wait()
		cancel()

		if err := <-done; !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("DialContext returned %v after %v, want immediate context.Canceled", err, time.Since(start))
		}
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("peer Read() after cancel = %v, want EOF", err)
		}
	})
}

func TestHTTPProxyClearsHandshakeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer, _, _ := newPipeHTTPProxy(t, func(peer net.Conn, _ *http.Request) {
			if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(2 * tcpDialTimeout)
			if _, err := io.WriteString(peer, "OK"); err != nil {
				t.Error(err)
			}
		})
		conn, err := dialer.Dial("tcp", "target.test:443")
		if err != nil {
			t.Fatal(err)
		}
		var buf [2]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "OK" {
			t.Fatalf("reading tunnel beyond handshake timeout: got %q, err %v", buf, err)
		}
	})
}

func TestHTTPProxyDialReturnsTransportWithoutBufferedData(t *testing.T) {
	dialer, transport, _ := newPipeHTTPProxy(t, func(peer net.Conn, _ *http.Request) {
		_, _ = io.WriteString(peer, "HTTP/1.1 200 Connection Established\r\n\r\n")
	})
	conn, err := dialer.Dial("tcp", "target.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if conn != transport {
		t.Fatalf("Dial returned %T, want original transport %T", conn, transport)
	}
}

func TestHTTPProxyDialPreservesBufferedTunnelData(t *testing.T) {
	const tunnelData = "first-rest"
	for _, tc := range []struct{ name, headers string }{
		{"plain", "200 OK\r\n"},
		{"early_hints", "103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 Connection Established\r\n"},
		{"multiple_interim", "100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n"},
		{"content_length", "200 OK\r\nContent-Length: 4\r\n"},
		{"transfer_encoding", "200 OK\r\nTransfer-Encoding: chunked\r\n"},
		{"other_success", "201 Created\r\n"},
		{"invalid_framing", "200 OK\r\nContent-Length: invalid\r\nTransfer-Encoding: unknown\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer, _, _ := newPipeHTTPProxy(t, func(peer net.Conn, _ *http.Request) {
				defer peer.Close()
				if _, err := io.WriteString(peer, "HTTP/1.1 "+tc.headers+"\r\n"+tunnelData); err != nil {
					t.Errorf("write CONNECT response: %v", err)
				}
			})
			conn, err := dialer.Dial("tcp", "target.test:443")
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			defer conn.Close()
			buf, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll() error = %v", err)
			}
			if got := string(buf); got != tunnelData {
				t.Fatalf("tunnel data = %q, want %q", got, tunnelData)
			}
		})
	}
}

// TestHTTPProxyDialNon200StatusReturnsErrorWithoutPanic guards against the
// previous "strings.SplitN(resp.Status, ' ', 2)[1]" formatter, which panicked
// when the proxy returned a non-standard status line lacking a space.
func TestHTTPProxyDialNon200StatusReturnsErrorWithoutPanic(t *testing.T) {
	cases := []struct{ name, response, want string }{
		{"standard status", "HTTP/1.1 502 Bad Gateway\r\n\r\n", "connect proxy error: 502 Bad Gateway"},
		{"single-token line", "HTTP/1.1 503\r\n\r\n", "connect proxy error: 503"},
		{"final error after hints", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 407 Proxy Authentication Required\r\n\r\n", "connect proxy error: 407 Proxy Authentication Required"},
		{"unexpected upgrade", "HTTP/1.1 101 Switching Protocols\r\n\r\n", "connect proxy error: 101 Switching Protocols"},
		{"missing final response", "HTTP/1.1 103 Early Hints\r\n\r\n", "EOF"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialer, _, _ := newPipeHTTPProxy(t, func(peer net.Conn, _ *http.Request) {
				defer peer.Close()
				_, _ = io.WriteString(peer, tc.response)
			})
			_, err := dialer.Dial("tcp", "target.test:443")
			if err == nil {
				t.Fatal("Dial() succeeded for non-200 response")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestHTTPProxyUsesProxyAuthorizationHeader(t *testing.T) {
	gotAuth := make(chan string, 1)
	_, transport, _ := newPipeHTTPProxy(t, func(peer net.Conn, req *http.Request) {
		defer peer.Close()
		gotAuth <- req.Header.Get("Proxy-Authorization")
		if req.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Authorization header: %q", req.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\n")
	})

	u := &url.URL{Scheme: "http", Host: "proxy.test:8080", User: url.UserPassword("alice", "secret")}
	dialer, err := proxy.FromURL(u, &counterDialer{conn: transport})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", "target.test:443")
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()

	const want = "Basic YWxpY2U6c2VjcmV0"
	if got := <-gotAuth; got != want {
		t.Fatalf("Proxy-Authorization = %q, want %q", got, want)
	}
}

func TestBufferedConnImplementsWriterToAndReaderFrom(t *testing.T) {
	var conn net.Conn = &bufferedConn{}
	if _, ok := conn.(io.WriterTo); !ok {
		t.Fatal("bufferedConn does not implement io.WriterTo")
	}
	if _, ok := conn.(io.ReaderFrom); !ok {
		t.Fatal("bufferedConn does not implement io.ReaderFrom")
	}
}

func TestHTTPProxyRejectsInvalidTargetAddr(t *testing.T) {
	called := false
	dialer := &httpDialer{
		host: "proxy.test:8080",
		forward: dialerFunc(func(network, addr string) (net.Conn, error) {
			called = true
			return nil, errors.New("should not dial")
		}),
	}
	for _, bad := range []string{"", "target:443\r\nX-Injected: 1", "target:443 HTTP/1.1", "target:443\n"} {
		if _, err := dialer.Dial("tcp", bad); err == nil {
			t.Fatalf("Dial(%q) unexpectedly succeeded", bad)
		}
	}
	if called {
		t.Fatal("forward dialer was called for invalid target address")
	}
}

func TestHTTPProxyRejectsOversizedAndExcessiveResponses(t *testing.T) {
	cases := []struct {
		name     string
		response string
	}{
		{
			name:     "oversized status line",
			response: "HTTP/1.1 200 " + strings.Repeat("A", maxHTTPHeaderLineBytes+64) + "\r\n\r\n",
		},
		{
			name:     "oversized header line",
			response: "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("B", maxHTTPHeaderLineBytes+64) + "\r\n\r\n",
		},
		{
			name:     "too many headers",
			response: "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-H: 1\r\n", maxHTTPHeaderCount+5) + "\r\n",
		},
		{
			name:     "too many interim responses",
			response: strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", maxHTTPInterimResponses+2) + "HTTP/1.1 200 OK\r\n\r\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := bufio.NewReaderSize(strings.NewReader(tc.response), 4096)
			if err := readConnectResponse(r); err == nil {
				t.Fatalf("readConnectResponse() unexpectedly succeeded for %s", tc.name)
			}
		})
	}
}
