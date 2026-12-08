package local

import (
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRouteRegistryRegisterConsumeIPv4(t *testing.T) {
	registry := NewRouteRegistry()

	token, err := registry.Register(syscall.AF_INET, "1.2.3.4", 443)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	destAddr, ok := registry.Consume(tokenToIP(token))
	if !ok {
		t.Fatal("Consume() did not find registered token")
	}
	if destAddr != "1.2.3.4:443" {
		t.Fatalf("Consume() destAddr = %q, want %q", destAddr, "1.2.3.4:443")
	}

	if _, ok := registry.Consume(tokenToIP(token)); ok {
		t.Fatal("Consume() succeeded after the token was already consumed")
	}
}

func TestRouteRegistryRegisterConsumeIPv6(t *testing.T) {
	registry := NewRouteRegistry()

	token, err := registry.Register(syscall.AF_INET6, "2001:db8::1", 8443)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	destAddr, ok := registry.Consume(tokenToIP(token))
	if !ok {
		t.Fatal("Consume() did not find registered IPv6 token")
	}
	if destAddr != "[2001:db8::1]:8443" {
		t.Fatalf("Consume() destAddr = %q, want %q", destAddr, "[2001:db8::1]:8443")
	}
}

func TestRouteRegistryWrapAroundReusesTokens(t *testing.T) {
	registry := &RouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken+1),
	}

	firstToken, err := registry.Register(syscall.AF_INET, "1.1.1.1", 80)
	if err != nil {
		t.Fatalf("Register() first error = %v", err)
	}
	secondToken, err := registry.Register(syscall.AF_INET, "2.2.2.2", 80)
	if err != nil {
		t.Fatalf("Register() second error = %v", err)
	}
	thirdToken, err := registry.Register(syscall.AF_INET, "3.3.3.3", 80)
	if err != nil {
		t.Fatalf("Register() third error = %v", err)
	}

	if firstToken != thirdToken {
		t.Fatalf("expected wrap-around to reuse the first token, got %v and %v", firstToken, thirdToken)
	}
	if firstToken == secondToken {
		t.Fatalf("expected the second token to differ before wrap-around, got %v", secondToken)
	}

	destAddr, ok := registry.Consume(tokenToIP(firstToken))
	if !ok {
		t.Fatal("Consume() did not find the wrapped token")
	}
	if destAddr != "3.3.3.3:80" {
		t.Fatalf("Consume() destAddr after wrap = %q, want %q", destAddr, "3.3.3.3:80")
	}
}

func TestDatagramRouteRegistryRollbackKeepsSharedToken(t *testing.T) {
	registry := NewDatagramRouteRegistry()

	firstToken, err := registry.Reserve(syscall.AF_INET, "198.51.100.1", 5353)
	if err != nil {
		t.Fatalf("Reserve() first error = %v", err)
	}
	registry.StartUse(firstToken)
	registry.FinishUse(firstToken, true)
	secondToken, err := registry.Reserve(syscall.AF_INET, "198.51.100.1", 5353)
	if err != nil {
		t.Fatalf("Reserve() second error = %v", err)
	}
	if firstToken != secondToken {
		t.Fatalf("Reserve() returned different tokens for the same UDP destination: %v and %v", firstToken, secondToken)
	}

	registry.FinishRewrite(secondToken, false)
	destAddr, ok := registry.Lookup(tokenToIP(firstToken))
	if !ok {
		t.Fatal("Lookup() did not find reused token")
	}
	if destAddr != "198.51.100.1:5353" {
		t.Fatalf("Lookup() destAddr = %q, want %q", destAddr, "198.51.100.1:5353")
	}
}

func TestRouteRegistryForgetReleasesToken(t *testing.T) {
	registry := NewRouteRegistry()

	token, err := registry.Register(syscall.AF_INET, "203.0.113.1", 80)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	registry.Forget(token)

	if _, ok := registry.Consume(tokenToIP(token)); ok {
		t.Fatal("Consume() found route after Forget()")
	}
}

func TestRouteRegistrySweepIdle(t *testing.T) {
	registry := NewRouteRegistry()

	token, err := registry.Register(syscall.AF_INET, "203.0.113.3", 443)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	registry.SweepIdle(time.Now().Add(time.Minute), time.Second)
	if _, ok := registry.Consume(tokenToIP(token)); ok {
		t.Fatal("Consume() found route after idle sweep")
	}
}

func TestDatagramRouteRegistryRollbackReleasesUnusedToken(t *testing.T) {
	registry := &DatagramRouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken),
	}

	token, err := registry.Reserve(syscall.AF_INET, "203.0.113.2", 9999)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := registry.Reserve(syscall.AF_INET, "203.0.113.2", 9999)
	if err != nil || shared != token {
		t.Fatalf("second Reserve() = %v, %v, want token %v", shared, err, token)
	}
	registry.FinishRewrite(token, false)

	if _, ok := registry.Lookup(tokenToIP(token)); ok {
		t.Fatal("Lookup() found an uncommitted route")
	}
	if _, err := registry.Register(syscall.AF_INET, "203.0.113.3", 9999); err == nil {
		t.Fatal("Register() overwrote a pending route")
	}

	registry.FinishRewrite(shared, false)
	if _, err := registry.Register(syscall.AF_INET, "203.0.113.3", 9999); err != nil {
		t.Fatalf("Register() after rollback: %v", err)
	}
	if _, err := registry.Register(syscall.AF_INET, "203.0.113.2", 9999); err == nil {
		t.Fatal("Register() overwrote a committed route")
	}
	if got, ok := registry.Lookup(tokenToIP(token)); !ok || got != "203.0.113.3:9999" {
		t.Fatalf("Lookup() = %q, %v, want 203.0.113.3:9999", got, ok)
	}
}

func TestDatagramRouteRegistryReclaimsIdleSendTokens(t *testing.T) {
	registry := &DatagramRouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken+1),
	}
	const idle = 2 * time.Minute
	sendToken, err := registry.Reserve(syscall.AF_INET, "203.0.113.2", 9999)
	if err != nil {
		t.Fatal(err)
	}
	registry.FinishRewrite(sendToken, true)

	connectedToken, err := registry.Reserve(syscall.AF_INET, "203.0.113.3", 9999)
	if err != nil {
		t.Fatal(err)
	}
	registry.FinishRewrite(connectedToken, true)
	connectToken, err := registry.Reserve(syscall.AF_INET, "203.0.113.3", 9999)
	if err != nil || connectToken != connectedToken {
		t.Fatalf("connect Reserve() = %v, %v, want token %v", connectToken, err, connectedToken)
	}
	registry.StartUse(connectToken)
	registry.FinishUse(connectToken, true)

	// A failed connect rewrite must not pin the transient route.
	failedToken, err := registry.Reserve(syscall.AF_INET, "203.0.113.2", 9999)
	if err != nil || failedToken != sendToken {
		t.Fatalf("failed connect Reserve() = %v, %v, want token %v", failedToken, err, sendToken)
	}
	now := time.Now().Add(idle + time.Second)
	registry.SweepIdle(now, idle)
	if _, err := registry.Register(syscall.AF_INET, "203.0.113.4", 9999); err == nil {
		t.Fatal("sweep reclaimed an in-progress rewrite")
	}
	registry.StartUse(failedToken)
	registry.FinishUse(failedToken, false)

	registry.SweepIdle(time.Now().Add(idle+time.Second), idle)
	if _, ok := registry.Lookup(tokenToIP(sendToken)); ok {
		t.Fatal("Lookup() found the expired send route")
	}
	if got, ok := registry.Lookup(tokenToIP(connectedToken)); !ok || got != "203.0.113.3:9999" {
		t.Fatalf("Lookup() after connect promotion = %q, %v", got, ok)
	}
	next, err := registry.Register(syscall.AF_INET, "203.0.113.4", 9999)
	if err != nil || next != sendToken {
		t.Fatalf("Register() after sweep = %v, %v, want token %v", next, err, sendToken)
	}
	if _, err := registry.Register(syscall.AF_INET, "203.0.113.2", 9999); err == nil {
		t.Fatal("Register() found a stale destination entry for the reclaimed token")
	}
}

func TestDatagramRouteRegistryLookupRefreshesIdleTime(t *testing.T) {
	registry := NewDatagramRouteRegistry()
	token, err := registry.Register(syscall.AF_INET, "203.0.113.2", 9999)
	if err != nil {
		t.Fatal(err)
	}
	const idle = 2 * time.Minute
	now := time.Now()
	route := registry.transient[token]
	route.lastSeenNano.Store(monotonicNano(now.Add(-idle - time.Second)))
	if _, ok := registry.Lookup(tokenToIP(token)); !ok {
		t.Fatal("Lookup() missed the route before the sweep")
	}
	registry.SweepIdle(now, idle)
	if _, ok := registry.Lookup(tokenToIP(token)); !ok {
		t.Fatal("sweep reclaimed a route refreshed by Lookup()")
	}
}

func TestDatagramRouteRegistryPinWithOutstandingReservations(t *testing.T) {
	registry := &DatagramRouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken+1),
	}
	const host = "203.0.113.9"
	token, err := registry.Reserve(syscall.AF_INET, host, 53)
	if err != nil {
		t.Fatal(err)
	}
	// One connect succeeds while another connect and a send are pending.
	for range 2 {
		got, err := registry.Reserve(syscall.AF_INET, host, 53)
		if err != nil || got != token {
			t.Fatalf("Reserve() = %v, %v, want %v", got, err, token)
		}
	}
	registry.StartUse(token)
	registry.StartUse(token)
	registry.FinishUse(token, true)
	registry.FinishRewrite(token, false)
	registry.FinishUse(token, false)
	if _, ok := registry.transient[token]; ok {
		t.Fatal("pinned token remains in the idle sweep")
	}

	// Wrap the allocator with the pinned slot first and the other slot free.
	for _, port := range []uint16{54, 55} {
		other, err := registry.Register(syscall.AF_INET, host, port)
		if err != nil || other == token {
			t.Fatalf("Register(port %d) = %v, %v, reused pinned slot %v", port, other, err, token)
		}
		registry.SweepIdle(time.Now().Add(time.Hour), time.Minute)
	}
	if got, ok := registry.Lookup(tokenToIP(token)); !ok || got != host+":53" {
		t.Fatalf("Lookup() after token wrap = %q, %v", got, ok)
	}
}

func TestRouteRegistryAddrPortAndConcurrentDatagramLookup(t *testing.T) {
	tcpReg := NewRouteRegistry()
	wantTCP := netip.MustParseAddrPort("[2001:db8::42]:443")
	tok, err := tcpReg.RegisterAddrPort(wantTCP)
	if err != nil {
		t.Fatalf("RegisterAddrPort() error = %v", err)
	}
	gotTCP, ok := tcpReg.ConsumeAddrPort(tokenToIP(tok))
	if !ok || gotTCP != wantTCP {
		t.Fatalf("ConsumeAddrPort() = %v, %v; want %v", gotTCP, ok, wantTCP)
	}

	udpReg := NewDatagramRouteRegistry()
	wantUDP := netip.MustParseAddrPort("198.51.100.7:5353")
	uTok, err := udpReg.ReserveAddrPort(wantUDP)
	if err != nil {
		t.Fatalf("ReserveAddrPort() error = %v", err)
	}
	udpReg.FinishRewrite(uTok, true)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				got, ok := udpReg.LookupToken(uTok)
				if !ok || got != wantUDP {
					t.Errorf("LookupToken() = %v, %v; want %v", got, ok, wantUDP)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestDatagramRouteRegistryReserveAddrPortFast(t *testing.T) {
	reg := NewDatagramRouteRegistry()
	dest := netip.MustParseAddrPort("198.51.100.42:9000")

	// First reservation is uncommitted: caller must report FinishRewrite.
	tok1, already, pinned, err := reg.ReserveAddrPortFast(dest, false)
	if err != nil || already || pinned {
		t.Fatalf("first ReserveAddrPortFast() = (%v, %v, %v, %v), want uncommitted", tok1, already, pinned, err)
	}
	reg.FinishRewrite(tok1, true)

	// Committed non-retaining reservation skips FinishRewrite.
	tok2, already, pinned, err := reg.ReserveAddrPortFast(dest, false)
	if err != nil || tok2 != tok1 || !already || pinned {
		t.Fatalf("committed ReserveAddrPortFast(false) = (%v, %v, %v, %v)", tok2, already, pinned, err)
	}

	// Retaining reservation on a non-pinned route still requires StartUse/FinishUse.
	tok3, already, pinned, err := reg.ReserveAddrPortFast(dest, true)
	if err != nil || tok3 != tok1 || already || pinned {
		t.Fatalf("committed ReserveAddrPortFast(true) = (%v, %v, %v, %v)", tok3, already, pinned, err)
	}
	reg.StartUse(tok3)
	reg.FinishUse(tok3, true)

	// Once pinned, both retaining and non-retaining report alreadyActive && pinned.
	for _, retain := range []bool{false, true} {
		tok, already, pinned, err := reg.ReserveAddrPortFast(dest, retain)
		if err != nil || tok != tok1 || !already || !pinned {
			t.Fatalf("pinned ReserveAddrPortFast(%v) = (%v, %v, %v, %v)", retain, tok, already, pinned, err)
		}
	}
}

func TestDatagramRouteRegistryRejectedUseExpiresOnIdleSweep(t *testing.T) {
	reg := &DatagramRouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken),
	}
	dest := netip.MustParseAddrPort("198.51.100.77:7001")

	tok, already, pinned, err := reg.ReserveAddrPortFast(dest, true)
	if err != nil || already || pinned {
		t.Fatalf("ReserveAddrPortFast() = (%v, %v, %v, %v)", tok, already, pinned, err)
	}
	reg.StartUse(tok)
	reg.FinishUse(tok, false)

	// Exposed route stays transiently routable for concurrent senders.
	if got, ok := reg.LookupToken(tok); !ok || got != dest {
		t.Fatalf("LookupToken() after rejected FinishUse = (%v, %v), want %v", got, ok, dest)
	}
	// Rejected route must not be pinned and is reclaimed by idle sweep.
	reg.SweepIdle(time.Now().Add(3*time.Minute), 2*time.Minute)
	if _, ok := reg.LookupToken(tok); ok {
		t.Fatal("rejected FinishUse route survived idle sweep")
	}
	dest2 := netip.MustParseAddrPort("198.51.100.78:7002")
	tok2, _, _, err := reg.ReserveAddrPortFast(dest2, false)
	if err != nil || tok2 != tok {
		t.Fatalf("reused ReserveAddrPortFast() = (%v, %v), want token %v", tok2, err, tok)
	}
}

func TestDatagramRouteRegistryRejectedUseRefreshesExistingRoute(t *testing.T) {
	reg := &DatagramRouteRegistry{
		allocator: newLoopbackGen(loopbackStartToken, loopbackStartToken),
	}
	const idle = 2 * time.Minute
	dest := netip.MustParseAddrPort("198.51.100.79:7003")

	tok, already, pinned, err := reg.ReserveAddrPortFast(dest, false)
	if err != nil || already || pinned {
		t.Fatalf("initial ReserveAddrPortFast() = (%v, %v, %v, %v)", tok, already, pinned, err)
	}
	reg.FinishRewrite(tok, true)
	reg.transient[tok].lastSeenNano.Store(monotonicNano(time.Now().Add(-idle - time.Second)))

	// Re-exposing an about-to-expire route in a retaining syscall that fails
	// must refresh lastSeenNano so SweepIdle cannot reclaim it before LookupToken.
	reused, already, pinned, err := reg.ReserveAddrPortFast(dest, true)
	if err != nil || reused != tok || already || pinned {
		t.Fatalf("reused ReserveAddrPortFast(true) = (%v, %v, %v, %v), want token %v", reused, already, pinned, err, tok)
	}
	reg.StartUse(reused)
	reg.FinishUse(reused, false)

	reg.SweepIdle(time.Now(), idle)
	if got, ok := reg.LookupToken(tok); !ok || got != dest {
		t.Fatalf("LookupToken() after immediate SweepIdle = (%v, %v), want %v", got, ok, dest)
	}

	reg.SweepIdle(time.Now().Add(idle+time.Second), idle)
	if _, ok := reg.LookupToken(tok); ok {
		t.Fatal("rejected re-exposure pinned existing route")
	}
	dest2 := netip.MustParseAddrPort("198.51.100.80:7004")
	tok2, _, _, err := reg.ReserveAddrPortFast(dest2, false)
	if err != nil || tok2 != tok {
		t.Fatalf("ReserveAddrPortFast() after reclaim = (%v, %v), want token %v", tok2, err, tok)
	}
}

func TestDatagramRouteRegistryStartExposedUse(t *testing.T) {
	const idle = 2 * time.Minute

	t.Run("rejects-unknown-uncommitted-and-pinned", func(t *testing.T) {
		reg := NewDatagramRouteRegistry()
		if reg.StartExposedUse(0) || reg.StartExposedUse(loopbackStartToken) {
			t.Fatal("StartExposedUse() accepted zero or unknown token")
		}

		dest := netip.MustParseAddrPort("198.51.100.81:7001")
		tok, err := reg.ReserveAddrPort(dest)
		if err != nil {
			t.Fatal(err)
		}
		if reg.StartExposedUse(tok) {
			t.Fatal("StartExposedUse() accepted an uncommitted rewriting token")
		}

		// Once in flight, another thread's retaining syscall can track and pin it.
		reg.StartUse(tok)
		if !reg.StartExposedUse(tok) {
			t.Fatal("StartExposedUse() rejected an in-flight token")
		}
		// Original caller fails; the second caller keeps it alive until it finishes.
		reg.FinishUse(tok, false)
		reg.SweepIdle(time.Now().Add(idle+time.Second), idle)
		if got, ok := reg.LookupToken(tok); !ok || got != dest {
			t.Fatalf("LookupToken() while exposed use in flight = (%v, %v), want %v", got, ok, dest)
		}
		reg.FinishUse(tok, true)
		reg.SweepIdle(time.Now().Add(idle+time.Second), idle)
		if got, ok := reg.LookupToken(tok); !ok || got != dest {
			t.Fatalf("LookupToken() after exposed use pinned = (%v, %v), want %v", got, ok, dest)
		}
		if reg.StartExposedUse(tok) {
			t.Fatal("StartExposedUse() returned true for an already-pinned token")
		}
	})

	t.Run("committed-accept-pins-and-reject-refreshes", func(t *testing.T) {
		reg := NewDatagramRouteRegistry()
		destAccept := netip.MustParseAddrPort("198.51.100.82:7002")
		tokAccept, err := reg.ReserveAddrPort(destAccept)
		if err != nil {
			t.Fatal(err)
		}
		reg.FinishRewrite(tokAccept, true)
		if !reg.StartExposedUse(tokAccept) {
			t.Fatal("StartExposedUse() rejected a committed transient token")
		}
		reg.FinishUse(tokAccept, true)
		reg.SweepIdle(time.Now().Add(idle+time.Second), idle)
		if got, ok := reg.LookupToken(tokAccept); !ok || got != destAccept {
			t.Fatalf("pinned exposed token = (%v, %v), want %v", got, ok, destAccept)
		}

		destReject := netip.MustParseAddrPort("198.51.100.83:7003")
		tokReject, err := reg.ReserveAddrPort(destReject)
		if err != nil {
			t.Fatal(err)
		}
		reg.FinishRewrite(tokReject, true)
		reg.transient[tokReject].lastSeenNano.Store(monotonicNano(time.Now().Add(-idle - time.Second)))
		if !reg.StartExposedUse(tokReject) {
			t.Fatal("StartExposedUse() rejected a committed stale token")
		}
		reg.FinishUse(tokReject, false)
		reg.SweepIdle(time.Now(), idle)
		if got, ok := reg.LookupToken(tokReject); !ok || got != destReject {
			t.Fatalf("LookupToken() after rejected exposed use = (%v, %v), want %v", got, ok, destReject)
		}
		reg.SweepIdle(time.Now().Add(idle+time.Second), idle)
		if _, ok := reg.LookupToken(tokReject); ok {
			t.Fatal("rejected exposed use pinned transient token")
		}
	})
}

func TestRouteRegistriesUnmapIPv4MappedIPv6(t *testing.T) {
	mapped := netip.MustParseAddrPort("[::ffff:203.0.113.5]:443")
	v4 := netip.MustParseAddrPort("203.0.113.5:443")

	tcpReg := NewRouteRegistry()
	tcpTok, err := tcpReg.RegisterAddrPort(mapped)
	if err != nil {
		t.Fatalf("RegisterAddrPort(mapped) error = %v", err)
	}
	gotTCP, ok := tcpReg.ConsumeAddrPort(tokenToIP(tcpTok))
	if !ok || gotTCP != v4 || gotTCP.String() != "203.0.113.5:443" {
		t.Fatalf("ConsumeAddrPort() = (%v, %v), want %v", gotTCP, ok, v4)
	}

	udpReg := NewDatagramRouteRegistry()
	tok1, _, _, err := udpReg.ReserveAddrPortFast(mapped, false)
	if err != nil {
		t.Fatalf("ReserveAddrPortFast(mapped) error = %v", err)
	}
	udpReg.FinishRewrite(tok1, true)
	tok2, already, _, err := udpReg.ReserveAddrPortFast(v4, false)
	if err != nil || tok2 != tok1 || !already {
		t.Fatalf("ReserveAddrPortFast(v4) = (%v, %v, %v), want shared active token %v", tok2, already, err, tok1)
	}
	if got, ok := udpReg.LookupToken(tok1); !ok || got != v4 {
		t.Fatalf("LookupToken() = (%v, %v), want %v", got, ok, v4)
	}
}
