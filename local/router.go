package local

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	loopbackStartToken uint32 = 0x7f000001 // 127.0.0.1
	loopbackEndToken   uint32 = 0x7ffffffe // 127.255.255.254
)

// monotonicEpoch anchors monotonic nanosecond timestamps stored in atomic.Int64
// so idle sweeps are unaffected by wall-clock adjustments (NTP/suspend).
var monotonicEpoch = time.Now()

func monotonicNano(t time.Time) int64 {
	return t.Sub(monotonicEpoch).Nanoseconds()
}

func canonicalAddrPort(ap netip.AddrPort) netip.AddrPort {
	if ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}

// LoopbackGen returns loopback token IPs from the 127.0.0.0/8 range.
//
// The generator cycles through the entire range. The pool is large enough that
// by the time a token wraps around, we assume any previous mapping is no longer
// in use.
type LoopbackGen struct {
	counter   atomic.Uint64
	start     uint32
	rangeSize uint32
}

func newLoopbackGen(start, end uint32) *LoopbackGen {
	return &LoopbackGen{
		start:     start,
		rangeSize: end - start + 1,
	}
}

func (g *LoopbackGen) nextToken() uint32 {
	offset := g.counter.Add(1) - 1
	return g.start + uint32(offset%uint64(g.rangeSize))
}

// RouteRegistry stores the original destination for each pending loopback token.
type RouteRegistry struct {
	mu        sync.Mutex
	routes    map[uint32]routeEntry
	allocator *LoopbackGen
}

type routeEntry struct {
	dest     netip.AddrPort
	lastSeen time.Time
}

// NewRouteRegistry creates a registry backed by the 127.0.0.0/8 loopback range.
func NewRouteRegistry() *RouteRegistry {
	return &RouteRegistry{
		routes:    make(map[uint32]routeEntry),
		allocator: newLoopbackGen(loopbackStartToken, loopbackEndToken),
	}
}

func parseDestAddrPort(family int, host string, port uint16) (netip.AddrPort, error) {
	if host == "" {
		return netip.AddrPort{}, fmt.Errorf("empty destination host")
	}
	switch family {
	case syscall.AF_INET, syscall.AF_INET6:
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported address family %d", family)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid destination host %q: %w", host, err)
	}
	return netip.AddrPortFrom(ip, port), nil
}

// RegisterAddrPort assigns the next loopback token IP for a connect target
// without string formatting or heap allocations.
func (r *RouteRegistry) RegisterAddrPort(dest netip.AddrPort) (uint32, error) {
	if r == nil || r.allocator == nil {
		return 0, fmt.Errorf("route registry is not initialized")
	}
	if !dest.IsValid() {
		return 0, fmt.Errorf("invalid destination address")
	}
	dest = canonicalAddrPort(dest)

	token := r.allocator.nextToken()
	now := time.Now()
	r.mu.Lock()
	if r.routes == nil {
		r.routes = make(map[uint32]routeEntry)
	}
	if existing, ok := r.routes[token]; ok && logEnabled() {
		log.Warnf("route registry token %s wrapped around; dropping pending dest %s",
			tokenToIP(token).String(), existing.dest.String())
	}
	r.routes[token] = routeEntry{dest: dest, lastSeen: now}
	r.mu.Unlock()
	return token, nil
}

// Register assigns the next loopback token IP for a connect target.
func (r *RouteRegistry) Register(family int, host string, port uint16) (uint32, error) {
	dest, err := parseDestAddrPort(family, host, port)
	if err != nil {
		return 0, err
	}
	return r.RegisterAddrPort(dest)
}

// ConsumeAddrPort resolves and removes the destination registered for the
// accepted local loopback IP.
func (r *RouteRegistry) ConsumeAddrPort(localIP net.IP) (netip.AddrPort, bool) {
	if r == nil {
		return netip.AddrPort{}, false
	}
	token, ok := ipToToken(localIP)
	if !ok {
		return netip.AddrPort{}, false
	}

	r.mu.Lock()
	route, ok := r.routes[token]
	if !ok {
		r.mu.Unlock()
		return netip.AddrPort{}, false
	}
	delete(r.routes, token)
	r.mu.Unlock()
	return route.dest, true
}

// Consume resolves and removes the destination registered for the accepted
// local loopback IP.
func (r *RouteRegistry) Consume(localIP net.IP) (string, bool) {
	dest, ok := r.ConsumeAddrPort(localIP)
	if !ok {
		return "", false
	}
	return dest.String(), true
}

// Forget releases the entry for token without consuming it. Callers that
// allocate a token but never end up using it (e.g. the C-side rewrite failed)
// should call Forget so the slot does not linger until wrap-around.
func (r *RouteRegistry) Forget(token uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.routes, token)
	r.mu.Unlock()
}

func (r *RouteRegistry) SweepIdle(now time.Time, maxIdle time.Duration) {
	if r == nil || maxIdle <= 0 {
		return
	}

	r.mu.Lock()
	for token, route := range r.routes {
		if now.Sub(route.lastSeen) > maxIdle {
			delete(r.routes, token)
		}
	}
	r.mu.Unlock()
}

func ipToToken(ip net.IP) (uint32, bool) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip4), true
}

func tokenToIP(token uint32) net.IP {
	return net.IP{
		byte(token >> 24),
		byte(token >> 16),
		byte(token >> 8),
		byte(token),
	}
}

// DatagramRouteRegistry stores UDP destination mappings. Tokens that the
// kernel may retain after connect or a corked send live until the tracer exits.
// Routes used only for individual datagrams expire when idle.
//
// Each transient route tracks two disjoint reservation counts:
//   - rewriting: reserved before a rewrite completes (or before StartUse)
//   - inFlight:  exposed to the kernel during a syscall that may retain the dest
//
// and an explicit committed flag indicating whether the route is active for
// transient datagram lookups until idle expiry.
type DatagramRouteRegistry struct {
	mu        sync.RWMutex
	transient map[uint32]*datagramRoute
	pinned    map[uint32]netip.AddrPort // Permanent mappings need only their destination.
	tokens    map[netip.AddrPort]uint32
	allocator *LoopbackGen
}

type datagramRoute struct {
	dest         netip.AddrPort
	rewriting    uint64
	inFlight     uint64
	committed    bool
	lastSeenNano atomic.Int64
}

func NewDatagramRouteRegistry() *DatagramRouteRegistry {
	return &DatagramRouteRegistry{
		transient: make(map[uint32]*datagramRoute),
		tokens:    make(map[netip.AddrPort]uint32),
		allocator: newLoopbackGen(loopbackStartToken, loopbackEndToken),
	}
}

// Register immediately makes a UDP route available to the listener.
func (r *DatagramRouteRegistry) Register(family int, host string, port uint16) (uint32, error) {
	dest, err := parseDestAddrPort(family, host, port)
	if err != nil {
		return 0, err
	}
	return r.register(dest, false)
}

// Reserve obtains a token for a rewrite that must be reported to FinishRewrite.
func (r *DatagramRouteRegistry) Reserve(family int, host string, port uint16) (uint32, error) {
	dest, err := parseDestAddrPort(family, host, port)
	if err != nil {
		return 0, err
	}
	return r.register(dest, true)
}

// ReserveAddrPort obtains a token for a rewrite without string allocations.
func (r *DatagramRouteRegistry) ReserveAddrPort(dest netip.AddrPort) (uint32, error) {
	if !dest.IsValid() {
		return 0, fmt.Errorf("invalid UDP destination address")
	}
	return r.register(dest, true)
}

const routeRefreshInterval = int64(time.Second)

func (route *datagramRoute) touchIfStale(nowNano int64) {
	if prev := route.lastSeenNano.Load(); nowNano < prev || nowNano-prev >= routeRefreshInterval {
		route.lastSeenNano.Store(nowNano)
	}
}

func (r *DatagramRouteRegistry) ensureMapsLocked() {
	if r.transient == nil {
		r.transient = make(map[uint32]*datagramRoute)
	}
	if r.tokens == nil {
		r.tokens = make(map[netip.AddrPort]uint32)
	}
}

func (r *DatagramRouteRegistry) allocTokenLocked(dest netip.AddrPort) (uint32, error) {
	if len(r.tokens) >= int(r.allocator.rangeSize) {
		return 0, fmt.Errorf("datagram route registry token range is exhausted")
	}
	var tok uint32
	for {
		tok = r.allocator.nextToken()
		if _, occupied := r.transient[tok]; occupied {
			continue
		}
		if _, occupied := r.pinned[tok]; !occupied {
			break
		}
	}
	r.tokens[dest] = tok
	return tok, nil
}

// ReserveAddrPortFast obtains a token for a UDP rewrite. When alreadyActive is
// true, the route is already pinned or committed (and refreshed), so the caller
// does not need to call FinishRewrite (or StartUse/FinishUse when pinned).
func (r *DatagramRouteRegistry) ReserveAddrPortFast(dest netip.AddrPort, mayRetain bool) (token uint32, alreadyActive bool, pinned bool, err error) {
	if r == nil || r.allocator == nil {
		return 0, false, false, fmt.Errorf("datagram route registry is not initialized")
	}
	if !dest.IsValid() {
		return 0, false, false, fmt.Errorf("invalid UDP destination address")
	}
	dest = canonicalAddrPort(dest)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()

	tok, ok := r.tokens[dest]
	if ok {
		if _, isPinned := r.pinned[tok]; isPinned {
			return tok, true, true, nil
		}
		route := r.transient[tok]
		if !mayRetain && route != nil && route.committed {
			route.touchIfStale(monotonicNano(time.Now()))
			return tok, true, false, nil
		}
	} else {
		tok, err = r.allocTokenLocked(dest)
		if err != nil {
			return 0, false, false, err
		}
	}

	route := r.transient[tok]
	if route == nil {
		route = &datagramRoute{dest: dest}
		r.transient[tok] = route
	}
	route.rewriting++
	return tok, false, false, nil
}

func (r *DatagramRouteRegistry) register(dest netip.AddrPort, reserve bool) (uint32, error) {
	if r == nil || r.allocator == nil {
		return 0, fmt.Errorf("datagram route registry is not initialized")
	}
	dest = canonicalAddrPort(dest)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()

	token, ok := r.tokens[dest]
	if ok {
		if _, pinned := r.pinned[token]; pinned {
			return token, nil
		}
	} else {
		var err error
		token, err = r.allocTokenLocked(dest)
		if err != nil {
			return 0, err
		}
	}

	route := r.transient[token]
	if route == nil {
		route = &datagramRoute{dest: dest}
		r.transient[token] = route
	}
	if reserve {
		route.rewriting++
	} else {
		route.committed = true
		route.lastSeenNano.Store(monotonicNano(time.Now()))
	}
	return token, nil
}

// StartUse exposes a reserved route just before the kernel receives its
// rewritten address. Another thread may send to it before the syscall exits.
func (r *DatagramRouteRegistry) StartUse(token uint32) {
	if r == nil || token == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if route, ok := r.transient[token]; ok && route.rewriting > 0 {
		route.rewriting--
		route.inFlight++
	}
}

// StartExposedUse tracks a retaining syscall targeting an already-exposed
// transient UDP token (for example, a sibling thread reading a rewritten
// sockaddr buffer). It returns true when the caller must report the syscall
// outcome to FinishUse; pinned, uncommitted, or unknown tokens return false.
func (r *DatagramRouteRegistry) StartExposedUse(token uint32) bool {
	if r == nil || token == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	route, ok := r.transient[token]
	if !ok || (!route.committed && route.inFlight == 0) {
		return false
	}
	route.inFlight++
	return true
}

// FinishUse pins a route when the kernel accepts a syscall that can retain the
// rewritten address. A rejected syscall leaves the exposed route transient and
// refreshes its idle timestamp so concurrent sends that observed the rewritten
// sockaddr remain routable until idle expiry.
func (r *DatagramRouteRegistry) FinishUse(token uint32, accepted bool) {
	if r == nil || token == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	route, ok := r.transient[token]
	if !ok || route.inFlight == 0 {
		return
	}
	// Pinning is permanent. Remaining reservations for this token may
	// finish in any order without changing its lifetime or visibility.
	if accepted {
		if r.pinned == nil {
			r.pinned = make(map[uint32]netip.AddrPort)
		}
		r.pinned[token] = route.dest
		delete(r.transient, token)
		return
	}
	route.inFlight--
	route.committed = true
	route.lastSeenNano.Store(monotonicNano(time.Now()))
}

// FinishRewrite completes a rewrite for an individual datagram.
func (r *DatagramRouteRegistry) FinishRewrite(token uint32, rewritten bool) {
	if r == nil || token == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	route, ok := r.transient[token]
	if !ok || route.rewriting == 0 {
		return
	}
	route.rewriting--
	if rewritten {
		route.committed = true
		route.lastSeenNano.Store(monotonicNano(time.Now()))
	}
	if route.rewriting == 0 && route.inFlight == 0 && !route.committed {
		delete(r.transient, token)
		delete(r.tokens, route.dest)
	}
}

// LookupToken resolves a loopback token without acquiring an exclusive lock
// or allocating a string.
func (r *DatagramRouteRegistry) LookupToken(token uint32) (netip.AddrPort, bool) {
	if r == nil || token == 0 {
		return netip.AddrPort{}, false
	}

	r.mu.RLock()
	if dest, ok := r.pinned[token]; ok {
		r.mu.RUnlock()
		return dest, true
	}
	route, ok := r.transient[token]
	if !ok || (!route.committed && route.inFlight == 0) {
		r.mu.RUnlock()
		return netip.AddrPort{}, false
	}
	if route.committed {
		route.touchIfStale(monotonicNano(time.Now()))
	}
	dest := route.dest
	r.mu.RUnlock()
	return dest, true
}

func (r *DatagramRouteRegistry) Lookup(localIP net.IP) (string, bool) {
	if r == nil {
		return "", false
	}
	token, ok := ipToToken(localIP)
	if !ok {
		return "", false
	}
	dest, ok := r.LookupToken(token)
	if !ok {
		return "", false
	}
	return dest.String(), true
}

// SweepIdle reclaims routes whose token is not pinned or reserved.
func (r *DatagramRouteRegistry) SweepIdle(now time.Time, maxIdle time.Duration) {
	if r == nil || maxIdle <= 0 {
		return
	}
	nowNano := monotonicNano(now)
	maxIdleNano := maxIdle.Nanoseconds()

	r.mu.Lock()
	defer r.mu.Unlock()
	for token, route := range r.transient {
		if route.rewriting == 0 && route.inFlight == 0 && route.committed &&
			nowNano-route.lastSeenNano.Load() > maxIdleNano {
			delete(r.transient, token)
			delete(r.tokens, route.dest)
		}
	}
}
