package local

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/proxy"
)

const (
	maxHTTPHeaderLineBytes  = 8 * 1024
	maxHTTPHeaderCount      = 256
	maxHTTPInterimResponses = 8
)

var httpReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 4096)
	},
}

type httpDialer struct {
	host       string
	authHeader string
	forward    proxy.Dialer
}

type bufferedConn struct {
	net.Conn
	buf []byte
}

func (c *bufferedConn) CloseWrite() error {
	return closeWrite(c.Conn)
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		if len(c.buf) == 0 {
			c.buf = nil
		}
		return n, nil
	}
	return c.Conn.Read(b)
}

// WriteTo drains any coalesced response bytes and hands off to io.Copy on the
// underlying connection so Linux TCP-to-TCP transfers still hit splice(2).
func (c *bufferedConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if len(c.buf) > 0 {
		n, err := w.Write(c.buf)
		c.buf = c.buf[n:]
		written += int64(n)
		if err != nil {
			return written, err
		}
		c.buf = nil
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

// ReadFrom delegates directly to the underlying connection to preserve splice(2).
func (c *bufferedConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

func (h *httpDialer) Dial(network, addr string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, addr)
}

func (h *httpDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == "" || strings.ContainsAny(addr, "\r\n \t") {
		return nil, fmt.Errorf("invalid HTTP CONNECT target %q", addr)
	}
	conn, err := (proxyHandshakeTransport{h.forward}).DialContext(ctx, "tcp", h.host)
	if err != nil {
		return nil, err
	}
	stopCancel := func() bool { return true }
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
	}
	fail := func(err error) (net.Conn, error) {
		canceled := !stopCancel()
		_ = conn.Close()
		if canceled {
			return nil, ctx.Err()
		}
		return nil, err
	}

	var stackBuf [256]byte
	req := stackBuf[:0]
	req = append(req, "CONNECT "...)
	req = append(req, addr...)
	req = append(req, " HTTP/1.1\r\nHost: "...)
	req = append(req, addr...)
	req = append(req, "\r\n"...)
	req = append(req, h.authHeader...)
	req = append(req, "\r\n"...)

	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	r := httpReaderPool.Get().(*bufio.Reader)
	r.Reset(conn)
	defer func() {
		r.Reset(nil)
		httpReaderPool.Put(r)
	}()
	if err := readConnectResponse(r); err != nil {
		return fail(err)
	}
	if !stopCancel() {
		_ = conn.Close()
		return nil, ctx.Err()
	}

	var buffered []byte
	if n := r.Buffered(); n > 0 {
		buffered = make([]byte, n)
		_, _ = io.ReadFull(r, buffered)
	}

	if err := clearProxyDeadline(conn); err != nil {
		return nil, err
	}
	if len(buffered) == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, buf: buffered}, nil
}

func readHTTPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if err == nil {
		return trimCRLF(string(line)), nil
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		if len(line) > 0 && errors.Is(err, io.EOF) {
			return trimCRLF(string(line)), nil
		}
		return "", err
	}
	var b strings.Builder
	b.Write(line)
	for errors.Is(err, bufio.ErrBufferFull) {
		if b.Len() > maxHTTPHeaderLineBytes {
			return "", fmt.Errorf("HTTP proxy response line exceeds %d bytes", maxHTTPHeaderLineBytes)
		}
		line, err = r.ReadSlice('\n')
		b.Write(line)
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if !errors.Is(err, io.EOF) {
				return "", err
			}
			break
		}
	}
	if b.Len() > maxHTTPHeaderLineBytes {
		return "", fmt.Errorf("HTTP proxy response line exceeds %d bytes", maxHTTPHeaderLineBytes)
	}
	return trimCRLF(b.String()), nil
}

func trimCRLF(s string) string {
	if n := len(s); n > 0 && s[n-1] == '\n' {
		s = s[:n-1]
		if n > 1 && s[n-2] == '\r' {
			s = s[:n-2]
		}
	}
	return s
}

func skipHTTPHeaders(r *bufio.Reader) error {
	for count := 0; ; count++ {
		if count > maxHTTPHeaderCount {
			return fmt.Errorf("HTTP proxy response exceeds %d header lines", maxHTTPHeaderCount)
		}
		line, err := r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				lineBytes := len(line)
				for errors.Is(err, bufio.ErrBufferFull) {
					if lineBytes > maxHTTPHeaderLineBytes {
						return fmt.Errorf("HTTP proxy header line exceeds %d bytes", maxHTTPHeaderLineBytes)
					}
					line, err = r.ReadSlice('\n')
					lineBytes += len(line)
				}
				if err != nil {
					return err
				}
				if lineBytes > maxHTTPHeaderLineBytes {
					return fmt.Errorf("HTTP proxy header line exceeds %d bytes", maxHTTPHeaderLineBytes)
				}
				continue
			}
			return err
		}
		if len(line) == 1 && line[0] == '\n' ||
			len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			return nil
		}
	}
}

// RFC 9110 section 9.3.6: the tunnel starts at the end of the 2xx headers,
// even if the proxy sent Content-Length or Transfer-Encoding.
func readConnectResponse(r *bufio.Reader) error {
	for interim := 0; ; {
		line, err := readHTTPLine(r)
		if err != nil {
			return err
		}
		version, status, _ := strings.Cut(line, " ")
		status = strings.TrimLeft(status, " ")
		code, _, _ := strings.Cut(status, " ")
		n, err := strconv.Atoi(code)
		if _, _, ok := http.ParseHTTPVersion(version); !ok || len(code) != 3 || err != nil || n < 100 {
			return fmt.Errorf("malformed HTTP proxy status line: %q", line)
		}
		if err := skipHTTPHeaders(r); err != nil {
			return err
		}
		// A 101 switches protocols, which this CONNECT request did not request.
		if n < 200 && n != http.StatusSwitchingProtocols {
			interim++
			if interim > maxHTTPInterimResponses {
				return fmt.Errorf("too many interim HTTP proxy responses (%d)", interim)
			}
			continue
		}
		if n/100 != 2 {
			return fmt.Errorf("connect proxy error: %s", status)
		}
		return nil
	}
}

func newHTTPProxy(u *url.URL, forward proxy.Dialer) (proxy.Dialer, error) {
	if forward == nil {
		forward = proxy.Direct
	}
	httpProxy := &httpDialer{
		host:    u.Host,
		forward: forward,
	}
	if u.User != nil {
		password, _ := u.User.Password()
		credentials := u.User.Username() + ":" + password
		httpProxy.authHeader = "Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(credentials)) + "\r\n"
	}
	return httpProxy, nil
}

func init() {
	proxy.RegisterDialerType("http", newHTTPProxy)
}
