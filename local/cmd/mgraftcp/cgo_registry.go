package main

/*
#include <stdint.h>
*/
import "C"

import (
	"net/netip"
	"syscall"
	"unsafe"

	"github.com/hmgle/graftcp/local"
)

var activeRegistry *local.RouteRegistry
var activeUDPRegistry *local.DatagramRouteRegistry

func rawAddrPort(family C.int, addr unsafe.Pointer, port C.uint16_t) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch int(family) {
	case syscall.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4(*(*[4]byte)(addr)), uint16(port)), true
	case syscall.AF_INET6:
		return netip.AddrPortFrom(netip.AddrFrom16(*(*[16]byte)(addr)).Unmap(), uint16(port)), true
	default:
		return netip.AddrPort{}, false
	}
}

//export mgraftcp_register_connect
func mgraftcp_register_connect(family C.int, addr unsafe.Pointer, port C.uint16_t) C.uint32_t {
	if activeRegistry == nil {
		return 0
	}
	dest, ok := rawAddrPort(family, addr, port)
	if !ok {
		return 0
	}
	token, err := activeRegistry.RegisterAddrPort(dest)
	if err != nil {
		return 0
	}
	return C.uint32_t(token)
}

const (
	udpReserveNoFinish uint64 = 1 << 32
	udpReservePinned   uint64 = 1 << 33
)

//export mgraftcp_reserve_udp
func mgraftcp_reserve_udp(family C.int, addr unsafe.Pointer, port C.uint16_t, mayRetain C.int) C.uint64_t {
	if activeUDPRegistry == nil {
		return 0
	}
	dest, ok := rawAddrPort(family, addr, port)
	if !ok {
		return 0
	}
	token, alreadyActive, pinned, err := activeUDPRegistry.ReserveAddrPortFast(dest, mayRetain != 0)
	if err != nil {
		return 0
	}
	res := uint64(token)
	if alreadyActive {
		res |= udpReserveNoFinish
	}
	if pinned {
		res |= udpReservePinned
	}
	return C.uint64_t(res)
}

//export mgraftcp_forget_connect
func mgraftcp_forget_connect(token C.uint32_t) {
	if activeRegistry == nil || token == 0 {
		return
	}
	activeRegistry.Forget(uint32(token))
}

//export mgraftcp_finish_udp_rewrite
func mgraftcp_finish_udp_rewrite(token C.uint32_t, rewritten C.int) {
	if activeUDPRegistry == nil || token == 0 {
		return
	}
	activeUDPRegistry.FinishRewrite(uint32(token), rewritten != 0)
}

//export mgraftcp_start_udp_use
func mgraftcp_start_udp_use(token C.uint32_t) {
	if activeUDPRegistry == nil || token == 0 {
		return
	}
	activeUDPRegistry.StartUse(uint32(token))
}

//export mgraftcp_start_exposed_udp_use
func mgraftcp_start_exposed_udp_use(token C.uint32_t) C.int {
	if activeUDPRegistry == nil || token == 0 {
		return 0
	}
	if activeUDPRegistry.StartExposedUse(uint32(token)) {
		return 1
	}
	return 0
}

//export mgraftcp_finish_udp_use
func mgraftcp_finish_udp_use(token C.uint32_t, accepted C.int) {
	if activeUDPRegistry == nil || token == 0 {
		return
	}
	activeUDPRegistry.FinishUse(uint32(token), accepted != 0)
}
