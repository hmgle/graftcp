package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"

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

	for _, mode := range []string{"direct", "socketcall"} {
		t.Run(mode, func(t *testing.T) {
			// Start local TCP echo server.
			tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcpLn.Close()
			var tcpAccepted atomic.Int32
			go func() {
				for {
					conn, err := tcpLn.Accept()
					if err != nil {
						return
					}
					tcpAccepted.Add(1)
					go func(c net.Conn) {
						defer c.Close()
						buf := make([]byte, 64)
						n, err := c.Read(buf)
						if err == nil && n > 0 {
							_, _ = c.Write(buf[:n])
						}
					}(conn)
				}
			}()

			// Start local UDP echo server.
			udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			var udpPackets atomic.Int32
			go func() {
				buf := make([]byte, 64)
				for {
					n, peer, err := udpConn.ReadFromUDP(buf)
					if err != nil {
						return
					}
					udpPackets.Add(1)
					_, _ = udpConn.WriteToUDP(buf[:n], peer)
				}
			}()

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
			echoUDPPort := udpConn.LocalAddr().(*net.UDPAddr).Port
			args := []string{probe, mode, strconv.Itoa(tcpPort), strconv.Itoa(echoUDPPort), strconv.Itoa(faddr.Port)}
			if code := clientPrepare(tc, args); code != 0 {
				t.Fatalf("clientPrepare() = %d", code)
			}
			go l.StartService(ln)
			udpProxy.Start()

			code := clientTrace()
			if code != 0 {
				t.Fatalf("compat32 probe (%s) exited with %d", mode, code)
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
			if udpPackets.Load() != 5 {
				t.Fatalf("udpPackets = %d, want 5", udpPackets.Load())
			}
			// Verify UDP traffic actually traversed the proxy registry.
			expectedDest := fmt.Sprintf("127.0.0.1:%d", echoUDPPort)
			if got, ok := l.UDPRegistry().Lookup(net.IPv4(127, 0, 0, 1)); !ok || got != expectedDest {
				t.Fatalf("UDP registry lookup(127.0.0.1) = %q, %v; want %q", got, ok, expectedDest)
			}
		})
	}
}
