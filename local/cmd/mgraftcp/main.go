package main

// #cgo CPPFLAGS: -I${SRCDIR}/../../..
// #cgo LDFLAGS: -L${SRCDIR}/../../.. -lgraftcp
//
// #include <stdlib.h>
// #include "graftcp.h"
//
// static char **alloc_string_slice(int len) {
//              return calloc(len, sizeof(char*));
// }
import "C"

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/hmgle/graftcp/local"
	"github.com/pborman/getopt/v2"
)

func progName() string {
	name := filepath.Base(os.Args[0])
	if name == "" {
		return "graftcp"
	}
	return name
}

func appErrorf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, progName()+": "+format, a...)
}

func validatePort(name string, port int) (C.uint16_t, bool) {
	if port < 0 || port > 65535 {
		appErrorf("%s invalid port %d\n", name, port)
		return 0, false
	}
	return C.uint16_t(port), true
}

func clientPrepare(tc tracerConfig, args []string) int {
	if len(args) == 0 {
		appErrorf("missing target command\n")
		return 1
	}
	localPort, ok := validatePort("local-port", tc.localPort)
	if !ok {
		return 1
	}
	dnsPort, ok := validatePort("dns-port", tc.dnsPort)
	if !ok {
		return 1
	}
	dnsPort6, ok := validatePort("dns6-port", tc.dnsPort6)
	if !ok {
		return 1
	}
	udpPort, ok := validatePort("udp-port", tc.udpPort)
	if !ok {
		return 1
	}

	cCfg := C.struct_graftcp_config{
		local_port:   localPort,
		dns_port:     dnsPort,
		dns6_port:    dnsPort6,
		udp_port:     udpPort,
		ignore_local: C.bool(tc.ignoreLocal),
	}
	if tc.blackIPFile != "" {
		cCfg.blackip_file = C.CString(tc.blackIPFile)
		defer C.free(unsafe.Pointer(cCfg.blackip_file))
	}
	if tc.whiteIPFile != "" {
		cCfg.whiteip_file = C.CString(tc.whiteIPFile)
		defer C.free(unsafe.Pointer(cCfg.whiteip_file))
	}
	if tc.userName != "" {
		cCfg.username = C.CString(tc.userName)
		defer C.free(unsafe.Pointer(cCfg.username))
	}

	argc := C.int(len(args))
	argv := (**C.char)(C.alloc_string_slice(argc + 1))
	if argv == nil {
		appErrorf("failed to allocate argv\n")
		return 1
	}
	defer C.free(unsafe.Pointer(argv))

	argvSlice := unsafe.Slice(argv, len(args)+1)
	for i, arg := range args {
		argvSlice[i] = C.CString(arg)
		defer C.free(unsafe.Pointer(argvSlice[i]))
	}

	return int(C.client_prepare(&cCfg, argc, argv))
}

func clientTrace() int {
	return int(C.client_trace())
}

var (
	version   = "v0.11.0"
	appLogger = local.NewStderrLogger()
	cfg       = defaultConfig()
)

func init() {
	cfg.registerFlags()
}

func main() {
	getopt.Parse()
	if cfg.showVersion {
		fmt.Printf("%s version %s\n", progName(), version)
		return
	}
	if cfg.help {
		getopt.Usage()
		return
	}
	args := getopt.Args()
	if len(args) == 0 {
		getopt.Usage()
		os.Exit(1)
	}
	if cfg.enableDebugLog {
		local.SetLogger(appLogger)
	}

	retCode := 0
	defer func() { os.Exit(retCode) }()

	if err := cfg.parseConfigFile(cfg.configFile); err != nil {
		appErrorf("%v\n", err)
		retCode = 1
		return
	}
	if cfg.enableDebugLog {
		local.SetLogger(appLogger)
	}
	if err := cfg.resolve(); err != nil {
		appErrorf("%v\n", err)
		retCode = 1
		return
	}

	l, err := local.NewLocalListener(":0")
	if err != nil {
		appErrorf("%v\n", err)
		retCode = 1
		return
	}
	if err := l.SetSelectMode(cfg.selectProxyMode); err != nil {
		appErrorf("%v\n", err)
		retCode = 1
		return
	}
	if cfg.selectProxyMode != "direct" {
		if err := l.ConfigureProxy(cfg.socks5Addr, cfg.socks5User, cfg.socks5Pwd, cfg.httpProxyAddr); err != nil {
			appErrorf("%v\n", err)
			retCode = 1
			return
		}
	}
	activeRegistry = l.Registry()
	activeUDPRegistry = l.UDPRegistry()

	ln, err := l.StartListen()
	if err != nil {
		appErrorf("l.StartListen err: %s\n", err.Error())
		retCode = 1
		return
	}
	defer ln.Close()

	dnsPort := 0
	dnsPort6 := 0
	var dnsProxy *local.DNSProxy
	if cfg.dnsProxy {
		var port int
		dnsProxy, port, err = l.ListenDNSProxy(cfg.dnsServer)
		if err != nil {
			appErrorf("%v\n", err)
			retCode = 1
			return
		}
		defer dnsProxy.Close()
		dnsPort = port
		dnsPort6 = dnsProxy.IPv6Port()
	}
	udpPort := 0
	var udpProxy *local.UDPProxy
	if cfg.udpProxy {
		var port int
		udpProxy, port, err = l.ListenUDPProxy()
		if err != nil {
			appErrorf("%v\n", err)
			retCode = 1
			return
		}
		defer udpProxy.Close()
		udpPort = port
	}

	_, faddr := l.GetFAddr()

	// Linux ties ptrace ownership to the thread that forks the tracee.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	retCode = clientPrepare(cfg.tracerConfig(faddr.Port, dnsPort, dnsPort6, udpPort), args)
	if retCode != 0 {
		return
	}

	go l.StartService(ln)
	if dnsProxy != nil {
		dnsProxy.Start()
	}
	if udpProxy != nil {
		udpProxy.Start()
	}

	// Let interactive tracees (e.g. shells) handle foreground Ctrl+C instead
	// of killing the tracer and SIGKILLing the tracee via PTRACE_O_EXITKILL.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	defer signal.Stop(sigCh)

	retCode = clientTrace()
	if retCode < 0 {
		retCode = 1
	}
}
