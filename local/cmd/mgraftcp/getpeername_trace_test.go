package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/hmgle/graftcp/local"
)

func TestGetpeernameRestoration(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "getpeername-probe")
	buildTracerProbe(t, probe, filepath.Join("testdata", "getpeername-probe.c"))

	// Proxied target listener on 127.0.0.10, direct (blacklisted) listener on 127.0.0.20.
	proxiedTCP, err := net.Listen("tcp4", "127.0.0.10:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxiedTCP.Close()
	go func() {
		for {
			c, err := proxiedTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				buf := make([]byte, 16)
				_, _ = conn.Read(buf)
				conn.Close()
			}(c)
		}
	}()

	directTCP, err := net.Listen("tcp4", "127.0.0.20:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directTCP.Close()
	go func() {
		for {
			c, err := directTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				buf := make([]byte, 16)
				_, _ = conn.Read(buf)
				conn.Close()
			}(c)
		}
	}()

	proxiedUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 10)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxiedUDP.Close()

	directUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 20)})
	if err != nil {
		t.Fatal(err)
	}
	defer directUDP.Close()

	// Blacklist 127.0.0.20/32 so it always goes direct while 127.0.0.10 is proxied.
	blackFile := filepath.Join(t.TempDir(), "blacklist.txt")
	if err := os.WriteFile(blackFile, []byte("127.0.0.20/32\n"), 0600); err != nil {
		t.Fatal(err)
	}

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
	dnsProxy, dnsPort, err := l.ListenDNSProxy("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsProxy.Close()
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
		dnsPort:     dnsPort,
		dnsPort6:    dnsProxy.IPv6Port(),
		udpPort:     udpPort,
		ignoreLocal: false,
		blackIPFile: blackFile,
	}
	args := []string{
		probe,
		strconv.Itoa(proxiedTCP.Addr().(*net.TCPAddr).Port),
		strconv.Itoa(directTCP.Addr().(*net.TCPAddr).Port),
		strconv.Itoa(proxiedUDP.LocalAddr().(*net.UDPAddr).Port),
		strconv.Itoa(directUDP.LocalAddr().(*net.UDPAddr).Port),
	}
	if code := clientPrepare(tc, args); code != 0 {
		t.Fatalf("clientPrepare() = %d", code)
	}
	go l.StartService(ln)
	dnsProxy.Start()
	udpProxy.Start()

	if code := clientTrace(); code != 0 {
		t.Fatalf("getpeername probe exited with %d", code)
	}
}
