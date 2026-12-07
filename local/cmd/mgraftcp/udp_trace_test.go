package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hmgle/graftcp/local"
)

func TestRejectedUDPConnectDoesNotPinRoute(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "udp-connect-failure")
	buildTracerProbe(t, probe, filepath.Join("testdata", "udp-connect-failure.c"))

	for _, shared := range []bool{false, true} {
		name := "unused"
		if shared {
			name = "shared"
		}
		t.Run(name, func(t *testing.T) {
			registry := local.NewDatagramRouteRegistry()
			tokenIP := net.IPv4(127, 0, 0, 1)
			if shared {
				if _, err := registry.Register(syscall.AF_INET6, "::1", 9999); err != nil {
					t.Fatal(err)
				}
			}

			code := traceUDPProbe(t, registry, "45678", probe)
			if code == 77 {
				t.Skip("IPv6 is unavailable")
			}
			if code != 0 {
				t.Fatalf("tracee exit status = %d", code)
			}
			// Exposed tokens stay transiently routable until idle GC.
			got, ok := registry.Lookup(tokenIP)
			if !ok || got != "[::1]:9999" {
				t.Fatalf("route after rejected connect = %q, %v (shared = %v)", got, ok, shared)
			}
			registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
			if _, ok := registry.Lookup(tokenIP); ok {
				t.Fatalf("rejected connect pinned route (shared = %v)", shared)
			}
		})
	}
}

// The tracer owns ptrace and the registry for the duration of this call.
// Keep these tests serial since the C tracer and callbacks use globals.
func traceUDPProbe(t *testing.T, registry *local.DatagramRouteRegistry, port string, probe string, args ...string) int {
	t.Helper()
	return traceProbe(t, registry, append([]string{"--udp-port", port, "--", probe}, args...)...)
}

func startDirectUDPProxy(t *testing.T) (*local.DatagramRouteRegistry, int) {
	t.Helper()
	l, err := local.NewLocal(":0", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSelectMode("direct"); err != nil {
		t.Fatal(err)
	}
	proxy, port, err := l.StartUDPProxy()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	return l.UDPRegistry(), port
}

func traceProbe(t *testing.T, registry *local.DatagramRouteRegistry, args ...string) int {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	activeUDPRegistry = registry
	defer func() { activeUDPRegistry = nil }()
	command := append([]string{"graftcp", "--not-ignore-local"}, args...)
	if code := clientPrepare(command); code != 0 {
		t.Fatalf("clientPrepare() = %d", code)
	}
	return clientTrace()
}

func TestCorkedUDPSurvivesIdleSweep(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "udp-cork")
	buildTracerProbe(t, probe, "-pthread", filepath.Join("testdata", "udp-cork.c"))

	for _, mode := range []string{"sendto", "sendmsg", "sendmmsg", "sendmmsg-cork", "sendmmsg-fault", "setsockopt", "thread", "fork", "native-fork"} {
		t.Run(mode, func(t *testing.T) {
			registry, port := startDirectUDPProxy(t)
			upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()

			controlDir, err := os.MkdirTemp("", "graftcp-cork-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(controlDir)
			controlName := filepath.Join(controlDir, "control")
			control, err := net.ListenUnix("unix", &net.UnixAddr{Name: controlName, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()

			upstreamAddr := upstream.LocalAddr().String()
			swept := make(chan error, 1)
			go func() {
				swept <- sweepBeforeFlush(control, registry, upstreamAddr)
			}()
			targetPort := strconv.Itoa(upstream.LocalAddr().(*net.UDPAddr).Port)
			code := traceUDPProbe(t, registry, strconv.Itoa(port), probe, mode, targetPort, controlName)
			if mode == "native-fork" && code == 77 {
				t.Skip("architecture has no native fork syscall")
			}
			if code != 0 {
				t.Errorf("tracee exit status = %d", code)
			}
			if err := <-swept; err != nil {
				t.Fatalf("synchronize idle sweep: %v", err)
			}

			if err := upstream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var data [64]byte
			n, _, err := upstream.ReadFromUDP(data[:])
			if err != nil || string(data[:n]) != "firstsecond" {
				t.Fatalf("upstream datagram = %q, %v, want firstsecond", data[:n], err)
			}
		})
	}
}

func sweepBeforeFlush(control *net.UnixListener, registry *local.DatagramRouteRegistry, upstreamAddr string) error {
	deadline := time.Now().Add(5 * time.Second)
	if err := control.SetDeadline(deadline); err != nil {
		return err
	}
	conn, err := control.AcceptUnix()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var ready [1]byte
	if _, err := io.ReadFull(conn, ready[:]); err != nil {
		return err
	}
	if ready[0] != 'R' {
		return errors.New("unexpected readiness signal")
	}
	registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
	// Each probe uses a fresh registry and rewrites one destination.
	if got, ok := registry.Lookup(net.IPv4(127, 0, 0, 1)); !ok || got != upstreamAddr {
		return fmt.Errorf("route after idle sweep = %q, %v, want %s", got, ok, upstreamAddr)
	}
	_, err = conn.Write([]byte("F"))
	return err
}

func TestSendmmsgUDP(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "udp-sendmmsg")
	buildTracerProbe(t, probe, filepath.Join("testdata", "udp-sendmmsg.c"))

	t.Run("page-end-ipv6", func(t *testing.T) {
		registry, port := startDirectUDPProxy(t)
		code := traceUDPProbe(t, registry, strconv.Itoa(port), probe, "page-end-ipv6")
		if code == 77 {
			t.Skip("IPv6 is unavailable")
		}
		if code != 0 {
			t.Fatalf("probe failed at step %d", code)
		}
	})

	t.Run("generic", func(t *testing.T) {
		registry := local.NewDatagramRouteRegistry()
		if code := traceUDPProbe(t, registry, "45678", probe); code != 0 {
			t.Fatalf("probe failed at step %d", code)
		}
		// Tokens follow rewrite order. A message beyond vlen must not get
		// one (so 1002 is token 2, not 1003). A rejected MSG_MORE batch
		// leaves its exposed token transient (reclaimed by SweepIdle) rather
		// than pinning it. A short batch on a socket that may be corked pins
		// the route of the message it stopped at: 1004 after a cleared cork,
		// 1006 under MSG_MORE.
		if got, ok := registry.Lookup(net.IPv4(127, 0, 0, 4)); !ok || got != "127.0.0.1:1003" {
			t.Fatalf("rejected MSG_MORE exposed route before sweep = %q, %v, want 127.0.0.1:1003", got, ok)
		}
		registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
		routes := []string{"127.0.0.1:1001", "127.0.0.1:1002", "127.0.0.1:1004", "", "127.0.0.1:1005", "127.0.0.1:1006"}
		for i, want := range routes {
			if got, _ := registry.Lookup(net.IPv4(127, 0, 0, byte(i+1))); got != want {
				t.Fatalf("route %d = %q, want %q", i+1, got, want)
			}
		}
	})

	t.Run("shared-dest", func(t *testing.T) {
		registry, port := startDirectUDPProxy(t)
		upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer upstream.Close()

		received := make(chan int, 1)
		go func() {
			var b [16]byte
			got := 0
			_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
			for got < 16 {
				n, _, err := upstream.ReadFromUDP(b[:])
				if err != nil {
					break
				}
				if n == 1 {
					got++
				}
			}
			received <- got
		}()

		targetPort := strconv.Itoa(upstream.LocalAddr().(*net.UDPAddr).Port)
		if code := traceUDPProbe(t, registry, strconv.Itoa(port), probe, "shared-dest", targetPort); code != 0 {
			t.Fatalf("probe failed at step %d", code)
		}
		if got := <-received; got != 16 {
			t.Fatalf("upstream received %d packets, want 16", got)
		}
	})

	t.Run("dns", func(t *testing.T) {
		dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer dns.Close()
		go func() {
			var query [1]byte
			if n, from, err := dns.ReadFromUDP(query[:]); err == nil {
				dns.WriteToUDP(query[:n], from)
			}
		}()
		port := strconv.Itoa(dns.LocalAddr().(*net.UDPAddr).Port)
		if code := traceProbe(t, nil, "--dns-port", port, "--", probe, "dns"); code != 0 {
			t.Fatalf("probe failed at step %d", code)
		}
	})

	t.Run("dns6-fallback-and-separate-port", func(t *testing.T) {
		dns4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer dns4.Close()
		port4 := dns4.LocalAddr().(*net.UDPAddr).Port

		// Bind the decoy on [::1]:port4 before binding dns6 on [::1]:0 so
		// port6 is guaranteed distinct from port4 and IPv6 queries never
		// hit [::1]:port4 when --dns6-port is absent.
		var decoyHit atomic.Bool
		if decoy, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: port4}); err == nil {
			defer decoy.Close()
			go func() {
				var b [1]byte
				if _, _, err := decoy.ReadFromUDP(b[:]); err == nil {
					decoyHit.Store(true)
				}
			}()
		}

		dns6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("IPv6 loopback is unavailable: %v", err)
		}
		defer dns6.Close()
		port6 := dns6.LocalAddr().(*net.UDPAddr).Port

		go func() {
			var q [1]byte
			for {
				n, from, err := dns4.ReadFromUDP(q[:])
				if err != nil {
					return
				}
				if n == 1 {
					_, _ = dns4.WriteToUDP([]byte{'4'}, from)
				}
			}
		}()
		go func() {
			var q [1]byte
			for {
				n, from, err := dns6.ReadFromUDP(q[:])
				if err != nil {
					return
				}
				if n == 1 {
					_, _ = dns6.WriteToUDP([]byte{'6'}, from)
				}
			}
		}()

		// 1. Without --dns6-port, dual-stack AF_INET6 DNS falls back to ::ffff:127.0.0.1:port4.
		code := traceProbe(t, nil, "--dns-port", strconv.Itoa(port4), "--", probe, "dns6-fallback")
		if code == 77 {
			t.Skip("IPv6 is unavailable")
		}
		if code != 0 {
			t.Fatalf("dns6-fallback probe failed at step %d", code)
		}
		// 2. Without --dns6-port, IPV6_V6ONLY=1 fails closed without touching [::1]:port4.
		if code := traceProbe(t, nil, "--dns-port", strconv.Itoa(port4), "--", probe, "dns6-v6only-fail"); code != 0 {
			t.Fatalf("dns6-v6only-fail probe failed at step %d", code)
		}
		// 3. With --dns6-port, IPV6_V6ONLY=1 routes to [::1]:port6.
		if code := traceProbe(t, nil, "--dns-port", strconv.Itoa(port4), "--dns6-port", strconv.Itoa(port6), "--", probe, "dns6-v6only"); code != 0 {
			t.Fatalf("dns6-v6only probe failed at step %d", code)
		}
		// 4. Batch sendmmsg routes native IPv6 to [::1]:port6 and v4-mapped IPv6 to ::ffff:127.0.0.1:port4.
		if code := traceProbe(t, nil, "--dns-port", strconv.Itoa(port4), "--dns6-port", strconv.Itoa(port6), "--", probe, "dns6-batch-mapped"); code != 0 {
			t.Fatalf("dns6-batch-mapped probe failed at step %d", code)
		}
		if decoyHit.Load() {
			t.Fatal("IPv6 DNS query unexpectedly hit unrelated listener on [::1]:port4")
		}
	})
}

func TestSendmmsgRouting(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "udp-batch")
	buildTracerProbe(t, probe, "-pthread", filepath.Join("testdata", "udp-batch.c"))

	for _, mode := range []string{"ipv4", "ipv6", "partial", "limit", "cork-off"} {
		t.Run(mode, func(t *testing.T) {
			// Bind each token separately so receiving a payload verifies its route.
			first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			port := first.LocalAddr().(*net.UDPAddr).Port
			second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()

			dns4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer dns4.Close()
			dnsPort4 := strconv.Itoa(dns4.LocalAddr().(*net.UDPAddr).Port)

			host := "127.0.0.1"
			dns := dns4
			dnsArgPort := dnsPort4
			options := []string{"--udp-port", strconv.Itoa(port), "--dns-port", dnsPort4}
			if mode == "ipv6" {
				host = "::1"
				dns6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
				if err != nil {
					if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
						t.Skipf("IPv6 loopback unavailable: %v", err)
					}
					t.Fatal(err)
				}
				defer dns6.Close()
				dns = dns6
				dnsArgPort = strconv.Itoa(dns6.LocalAddr().(*net.UDPAddr).Port)
				options = append(options, "--dns6-port", dnsArgPort)
			}

			registry := local.NewDatagramRouteRegistry()
			code := traceProbe(t, registry, append(options, "--", probe, mode, dnsArgPort)...)
			if code == 77 {
				t.Skip("IPv6 is unavailable")
			}
			if code != 0 {
				t.Fatalf("tracee exit status = %d", code)
			}

			checkBatchPayload(t, first, "a")
			if got, ok := registry.Lookup(first.LocalAddr().(*net.UDPAddr).IP); !ok || got != net.JoinHostPort(host, "7001") {
				t.Fatalf("first route = %q, %v", got, ok)
			}
			secondIP := second.LocalAddr().(*net.UDPAddr).IP
			if mode == "limit" {
				// Port 7002 is beyond UIO_MAXIOV and must never be rewritten.
				for token := byte(2); token <= 3; token++ {
					if route, ok := registry.Lookup(net.IPv4(127, 0, 0, token)); ok {
						t.Errorf("unexpected route beyond batch limit: %s", route)
					}
				}
				return
			}
			if mode == "partial" {
				// Exposed uncorked (7002) and rejected MSG_MORE (7003) routes
				// stay transiently routable for concurrent senders until idle GC.
				if got, ok := registry.Lookup(secondIP); !ok || got != net.JoinHostPort(host, "7002") {
					t.Fatalf("exposed partial-batch route = %q, %v, want %s", got, ok, net.JoinHostPort(host, "7002"))
				}
				thirdIP := net.IPv4(127, 0, 0, 3)
				if got, ok := registry.Lookup(thirdIP); !ok || got != net.JoinHostPort(host, "7003") {
					t.Fatalf("exposed rejected MSG_MORE route = %q, %v, want %s", got, ok, net.JoinHostPort(host, "7003"))
				}
				registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
				for _, ip := range []net.IP{secondIP, thirdIP} {
					if route, ok := registry.Lookup(ip); ok {
						t.Errorf("exposed transient route %s survived idle sweep: %s", ip, route)
					}
				}
				return
			}
			checkBatchPayload(t, second, "bb")
			checkBatchPayload(t, second, "ccc")
			checkBatchPayload(t, dns, "dddd")
			if got, ok := registry.Lookup(secondIP); !ok || got != net.JoinHostPort(host, "7002") {
				t.Fatalf("second route = %q, %v", got, ok)
			}
			registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
			// A socket that has ever enabled UDP_CORK remains marked across
			// toggles, even though the kernel now delivers separate datagrams.
			wantPinned := mode == "cork-off"
			if _, pinned := registry.Lookup(secondIP); pinned != wantPinned {
				t.Errorf("batch route after sweep: pinned = %v, want %v", pinned, wantPinned)
			}
		})
	}
	for _, mode := range []string{"concurrent", "concurrent-more"} {
		t.Run(mode, func(t *testing.T) {
			proxyListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
			if err != nil {
				t.Fatal(err)
			}
			defer proxyListener.Close()
			port := strconv.Itoa(proxyListener.LocalAddr().(*net.UDPAddr).Port)
			registry := local.NewDatagramRouteRegistry()

			if code := traceUDPProbe(t, registry, port, probe, mode, port); code != 0 {
				t.Fatalf("tracee exit status = %d", code)
			}
			if err := proxyListener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var tokenBytes [4]byte
			n, _, err := proxyListener.ReadFromUDP(tokenBytes[:])
			if err != nil || n != len(tokenBytes) {
				t.Fatalf("proxy listener read = %d, %v, want 4-byte token IP", n, err)
			}
			tokenIP := net.IPv4(tokenBytes[0], tokenBytes[1], tokenBytes[2], tokenBytes[3])
			if got, ok := registry.Lookup(tokenIP); !ok || got != "127.0.0.9:7002" {
				t.Fatalf("exposed route for %s after failed %s sendmmsg = %q, %v, want 127.0.0.9:7002", tokenIP, mode, got, ok)
			}
			registry.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
			if _, ok := registry.Lookup(tokenIP); ok {
				t.Errorf("exposed failed %s sendmmsg route survived idle sweep", mode)
			}
		})
	}

	for _, tc := range []struct {
		mode string
		want string
	}{
		{mode: "concurrent-connect", want: "hello"},
		{mode: "concurrent-cork-batch", want: "first"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			registry, port := startDirectUDPProxy(t)
			upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()

			controlDir, err := os.MkdirTemp("", "graftcp-exposed-retain-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(controlDir)
			controlName := filepath.Join(controlDir, "control")
			control, err := net.ListenUnix("unix", &net.UnixAddr{Name: controlName, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()

			upstreamAddr := upstream.LocalAddr().String()
			swept := make(chan error, 1)
			go func() {
				swept <- sweepBeforeFlush(control, registry, upstreamAddr)
			}()
			proxyPort := strconv.Itoa(port)
			upstreamPort := strconv.Itoa(upstream.LocalAddr().(*net.UDPAddr).Port)
			if code := traceUDPProbe(t, registry, proxyPort, probe, tc.mode, proxyPort, upstreamPort, controlName); code != 0 {
				t.Errorf("tracee exit status = %d", code)
			}
			if err := <-swept; err != nil {
				t.Fatalf("synchronize idle sweep: %v", err)
			}
			checkBatchPayload(t, upstream, tc.want)
		})
	}

	t.Run("concurrent-dns", func(t *testing.T) {
		dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer dns.Close()
		go func() {
			var q [1]byte
			if n, from, err := dns.ReadFromUDP(q[:]); err == nil && n == 1 && q[0] == 'Q' {
				_, _ = dns.WriteToUDP([]byte{'R'}, from)
			}
		}()
		port := strconv.Itoa(dns.LocalAddr().(*net.UDPAddr).Port)
		if code := traceProbe(t, nil, "--dns-port", port, "--", probe, "concurrent-dns", port); code != 0 {
			t.Fatalf("tracee exit status = %d (concurrent DNS source validation failed)", code)
		}
	})
}

func checkBatchPayload(t *testing.T, conn *net.UDPConn, want string) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [64]byte
	n, _, err := conn.ReadFromUDP(data[:])
	if err != nil || string(data[:n]) != want {
		t.Fatalf("datagram at %s = %q, %v, want %q", conn.LocalAddr(), data[:n], err, want)
	}
}
