package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hmgle/graftcp/local"
)

func buildCompatI386Probe(t *testing.T, out, src string) {
	t.Helper()
	if zig, err := exec.LookPath("zig"); err == nil {
		cmd := exec.Command(zig, "cc", "-target", "x86-linux-musl", "-static", "-O2", "-Wall", "-Wextra", src, "-o", out)
		if output, err := cmd.CombinedOutput(); err == nil {
			return
		} else {
			t.Logf("zig cc x86-linux-musl failed (%v): %s", err, output)
		}
	}
	if gcc, err := exec.LookPath("gcc"); err == nil {
		cmd := exec.Command(gcc, "-m32", "-O2", "-Wall", "-Wextra", src, "-o", out)
		if output, err := cmd.CombinedOutput(); err == nil {
			return
		} else {
			t.Skipf("no usable 32-bit i386 C compiler available: %v (%s)", err, output)
		}
	}
	t.Skip("no 32-bit i386 compiler (zig or gcc -m32) available")
}

func TestCompatI386DirectAndSocketcall(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		t.Skipf("i386 probe only runs on amd64/386, got %s", runtime.GOARCH)
	}
	probe := filepath.Join(t.TempDir(), "compat32-probe")
	buildCompatI386Probe(t, probe, filepath.Join("testdata", "compat32-probe.c"))
	if err := exec.Command(probe, "--check").Run(); err != nil {
		if errors.Is(err, syscall.ENOEXEC) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("running kernel cannot execute i386 binaries: %v", err)
		}
		t.Fatalf("compat32 probe self-check failed: %v", err)
	}

	udpTags := [5]string{"u1", "u2", "b0", "b1", "b2"}

	for _, mode := range []string{"direct", "socketcall"} {
		t.Run(mode, func(t *testing.T) {
			deadline := time.Now().Add(10 * time.Second)

			// Start local TCP echo server.
			tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer tcpLn.Close()
			if err := tcpLn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			var tcpAccepted atomic.Int32
			go func() {
				for {
					conn, err := tcpLn.AcceptTCP()
					if err != nil {
						return
					}
					tcpAccepted.Add(1)
					go func(c *net.TCPConn) {
						defer c.Close()
						_ = c.SetDeadline(deadline)
						buf := make([]byte, 64)
						n, err := c.Read(buf)
						if err == nil && n > 0 {
							_, _ = c.Write(buf[:n])
						}
					}(conn)
				}
			}()

			// Start 5 independent UDP echo servers (sendto, sendmsg, and 3
			// sendmmsg batch entries). Each server verifies the exact tag and
			// confirms the datagram arrived from the proxy's ephemeral port
			// rather than directly from the probe's bound UDP socket.
			var udpServers [5]*net.UDPConn
			var udpPorts [5]int
			var udpServerErrs [5]error
			var udpWG sync.WaitGroup
			for i, wantTag := range udpTags {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				udpServers[i] = conn
				udpPorts[i] = conn.LocalAddr().(*net.UDPAddr).Port
				udpWG.Add(1)
				go func(idx int, c *net.UDPConn, tag string) {
					defer udpWG.Done()
					buf := make([]byte, 64)
					n, peer, err := c.ReadFromUDP(buf)
					if err != nil {
						udpServerErrs[idx] = fmt.Errorf("udp[%s] read: %w", tag, err)
						return
					}
					msg := string(buf[:n])
					gotTag, portStr, ok := strings.Cut(msg, ":")
					if !ok || gotTag != tag {
						udpServerErrs[idx] = fmt.Errorf("udp[%s] unexpected payload %q", tag, msg)
						return
					}
					clientPort, err := strconv.Atoi(portStr)
					if err != nil || clientPort <= 0 {
						udpServerErrs[idx] = fmt.Errorf("udp[%s] invalid client port in %q", tag, msg)
						return
					}
					if peer.Port == clientPort {
						udpServerErrs[idx] = fmt.Errorf("udp[%s] bypassed proxy (peer port %d == client port)", tag, peer.Port)
						return
					}
					if _, err := c.WriteToUDP(buf[:n], peer); err != nil {
						udpServerErrs[idx] = fmt.Errorf("udp[%s] echo write: %w", tag, err)
					}
				}(i, conn, wantTag)
			}

			// Start embedded graftcp direct TCP + UDP proxy listeners.
			l, err := local.NewLocalListener(":0")
			if err != nil {
				t.Fatal(err)
			}
			if err := l.SetSelectMode("direct"); err != nil {
				t.Fatal(err)
			}
			ln, err := l.StartListen()
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			udpProxy, udpPort, err := l.ListenUDPProxy()
			if err != nil {
				t.Fatal(err)
			}
			defer udpProxy.Close()

			_, faddr := l.GetFAddr()
			activeRegistry = l.Registry()
			activeUDPRegistry = l.UDPRegistry()
			defer func() {
				activeRegistry = nil
				activeUDPRegistry = nil
			}()

			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tc := tracerConfig{
				localPort:   faddr.Port,
				udpPort:     udpPort,
				ignoreLocal: false,
			}
			tcpPort := tcpLn.Addr().(*net.TCPAddr).Port
			args := []string{
				probe, mode,
				strconv.Itoa(tcpPort),
				strconv.Itoa(faddr.Port),
				strconv.Itoa(udpPorts[0]),
				strconv.Itoa(udpPorts[1]),
				strconv.Itoa(udpPorts[2]),
				strconv.Itoa(udpPorts[3]),
				strconv.Itoa(udpPorts[4]),
			}
			if code := clientPrepare(tc, args); code != 0 {
				t.Fatalf("clientPrepare() = %d", code)
			}
			go l.StartService(ln)
			udpProxy.Start()

			code := clientTrace()
			// Close UDP listeners before waiting if the probe exited early so
			// goroutines cannot wait out the deadline.
			if code != 0 {
				for _, c := range udpServers {
					_ = c.Close()
				}
			}
			udpWG.Wait()
			if code != 0 {
				t.Fatalf("compat32 probe (%s) exited with %d", mode, code)
			}
			for i, err := range udpServerErrs {
				if err != nil {
					t.Fatalf("compat32 %s %s: %v", mode, udpTags[i], err)
				}
			}

			// Verify TCP traffic actually traversed the proxy route registry
			// (127.0.0.1 was allocated and consumed, so the next token is 127.0.0.2).
			nextTok, err := l.Registry().Register(syscall.AF_INET, "127.0.0.1", 1)
			if err != nil {
				t.Fatal(err)
			}
			if nextTok != 0x7f000002 {
				t.Fatalf("next TCP token = %#x, want 0x7f000002 (TCP did not traverse proxy)", nextTok)
			}
			if _, ok := l.Registry().Consume(net.IPv4(127, 0, 0, 1)); ok {
				t.Fatalf("TCP token 127.0.0.1 was not consumed by local proxy")
			}
			if tcpAccepted.Load() != 1 {
				t.Fatalf("tcpAccepted = %d, want 1", tcpAccepted.Load())
			}

			// Verify every UDP send variant (sendto, sendmsg, and all 3
			// sendmmsg batch entries) registered its distinct target in the
			// proxy UDP registry.
			seenDests := make(map[string]bool, 5)
			for octet := byte(1); octet <= 5; octet++ {
				if dest, ok := l.UDPRegistry().Lookup(net.IPv4(127, 0, 0, octet)); ok {
					seenDests[dest] = true
				}
			}
			for i, port := range udpPorts {
				wantDest := fmt.Sprintf("127.0.0.1:%d", port)
				if !seenDests[wantDest] {
					t.Fatalf("compat32 %s %s target %s missing from UDP registry (got %v)",
						mode, udpTags[i], wantDest, seenDests)
				}
			}
		})
	}
}
