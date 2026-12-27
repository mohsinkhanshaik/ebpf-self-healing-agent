package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/metrics"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func unitEvent(unit string) signals.Event {
	return signals.Event{Kind: signals.OOMKill, Unit: unit, Cgroup: "/system.slice/" + unit}
}

func perUnitRule() config.Rule {
	r := baseRule("svc")
	r.Per = config.PerUnit
	r.Action.Unit = "${UNIT}"
	return r
}

func newOptHarness(opts Options, rules ...config.Rule) *harness {
	h := &harness{clk: &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, act: &fakeActuator{}, esc: &fakeEscalator{}, m: metrics.New()}
	opts.Actuator, opts.Escalator, opts.Now, opts.Logger, opts.Metrics = h.act, h.esc, h.clk.now, quietLogger(), h.m
	h.eng = New(rules, opts)
	return h
}

func TestPerTargetsAreIsolated(t *testing.T) {
	h := newOptHarness(Options{}, perUnitRule())
	h.act.err = errors.New("broken")
	h.send(unitEvent("bad.service")) // MaxFailures 1: its breaker opens
	h.act.err = nil
	h.send(unitEvent("good.service")) // same instant: neither breaker nor cooldown may leak over
	if h.act.n() != 2 {
		t.Fatalf("got %d actions, want 2", h.act.n())
	}
	h.clk.advance(time.Minute)
	h.send(unitEvent("bad.service"))
	h.send(unitEvent("good.service"))
	if h.act.n() != 3 {
		t.Fatalf("got %d actions, want 3 (bad.service must stay off)", h.act.n())
	}
	st := h.eng.Status()[0]
	if !st.CircuitOpen || len(st.Targets) != 2 || !st.Targets[0].CircuitOpen || st.Targets[1].CircuitOpen || st.Targets[1].Target != "good.service" {
		t.Fatalf("status = %+v", st)
	}
	if h.m.Value("healer_circuit_open", "rule", "svc") != 1 {
		t.Fatal("gauge must show the open target")
	}
	if h.eng.ResetTarget("svc", "nope.service") {
		t.Fatal("reset of an unknown target succeeded")
	}
	if !h.eng.ResetTarget("svc", "bad.service") || h.eng.Status()[0].CircuitOpen {
		t.Fatal("target reset did not close the breaker")
	}
}

func TestPerTargetStateSurvivesRestartAndRuleEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	h := newOptHarness(Options{StatePath: path}, perUnitRule())
	h.act.err = errors.New("broken")
	h.send(unitEvent("bad.service"))

	again := newOptHarness(Options{StatePath: path}, perUnitRule())
	st := again.eng.Status()[0]
	if len(st.Targets) != 1 || !st.Targets[0].CircuitOpen || st.Targets[0].CircuitReason != "consecutive_failures" {
		t.Fatalf("restored = %+v", st)
	}

	// Removing "per", live or across a restart, must not re-arm the rule...
	flat := perUnitRule()
	flat.Per = ""
	if !newOptHarness(Options{StatePath: path}, flat).eng.Status()[0].CircuitOpen {
		t.Fatal("restart without per re-armed the rule")
	}
	again.eng.Reload([]config.Rule{flat})
	if !again.eng.Status()[0].CircuitOpen {
		t.Fatal("reload without per re-armed the rule")
	}
	// ...and neither must adding it again.
	again.eng.Reload([]config.Rule{perUnitRule()})
	again.send(unitEvent("other.service"))
	if again.act.n() != 0 {
		t.Fatal("a rule with an open breaker acted after per was added")
	}
	again.eng.Reset("svc")
	again.send(unitEvent("other.service"))
	if again.act.n() != 1 {
		t.Fatal("reset must re-arm every target")
	}
}

func TestTargetsAreBounded(t *testing.T) {
	r := perUnitRule()
	r.Threshold = 2 // nothing fires: every target is evictable
	h := newOptHarness(Options{}, r)
	for i := 0; i < 3*maxTargets; i++ {
		h.clk.advance(time.Millisecond)
		h.eng.Handle(context.Background(), unitEvent(fmt.Sprintf("u%d.service", i)))
	}
	if n := len(h.eng.rules[0].targets); n > maxTargets+1 {
		t.Fatalf("%d targets kept", n)
	}

	// Targets with an open breaker are never forgotten to make room.
	r.Threshold = 1
	h = newOptHarness(Options{}, r)
	h.act.err = errors.New("broken")
	for i := 0; i < maxTargets+50; i++ {
		h.send(unitEvent(fmt.Sprintf("u%d.service", i)))
	}
	n := h.act.n()
	h.send(unitEvent("u0.service"))
	if h.act.n() != n {
		t.Fatal("an open breaker was evicted")
	}
}

func TestAgentWideBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	h := newOptHarness(Options{MaxActionsPerHour: 3, StatePath: path}, perUnitRule())
	for i := 0; i < 10; i++ {
		h.send(unitEvent(fmt.Sprintf("u%d.service", i)))
	}
	if h.act.n() != 3 {
		t.Fatalf("%d actions, want 3", h.act.n())
	}
	if h.m.Value("healer_suppressed_total", "rule", "svc", "reason", "agent_budget_exhausted") != 7 {
		t.Fatal("suppressions not counted")
	}
	if h.eng.Status()[0].CircuitOpen {
		t.Fatal("the agent-wide budget must not open a rule's breaker")
	}
	// A restart does not refill it; time does.
	again := newOptHarness(Options{MaxActionsPerHour: 3, StatePath: path}, perUnitRule())
	again.send(unitEvent("x.service"))
	if again.act.n() != 0 {
		t.Fatal("restart refilled the agent-wide budget")
	}
	again.clk.advance(61 * time.Minute)
	again.send(unitEvent("x.service"))
	if again.act.n() != 1 {
		t.Fatal("budget did not refill after an hour")
	}
}

func TestWindowStaysSmallAndExactUnderFlood(t *testing.T) {
	r := baseRule("flood")
	r.Threshold = 1 << 40
	h := newOptHarness(Options{}, r)
	const n = 50_000
	for i := 0; i < n; i++ {
		h.clk.advance(400 * time.Microsecond) // 20s in total, inside the 1m window
		h.eng.Handle(context.Background(), oom)
	}
	tg := h.eng.rules[0].targets[""]
	if len(tg.window) > windowSlots+1 {
		t.Fatalf("window holds %d samples", len(tg.window))
	}
	if got := h.eng.Status()[0].WindowCount; got != n {
		t.Fatalf("window count = %d, want %d", got, n)
	}
	h.clk.advance(2 * time.Minute)
	if got := h.eng.Status()[0].WindowCount; got != 0 {
		t.Fatalf("window count after expiry = %d", got)
	}
}

func TestFloodDoesNotEvictHistory(t *testing.T) {
	a, b := baseRule("a"), baseRule("b")
	a.Cooldown, b.Cooldown = time.Hour, time.Hour
	h := newOptHarness(Options{HistorySize: 10}, a, b)
	for i := 0; i < 500; i++ {
		h.send(oom) // both rules: one action each, then suppressions, alternating
	}
	got := map[string]int{}
	for _, inc := range h.eng.Incidents(0) {
		got[inc.Rule+"/"+inc.Outcome] += max(inc.Count, 1)
	}
	if len(h.eng.Incidents(0)) != 4 || got["a/success"] != 1 || got["b/success"] != 1 || got["a/suppressed"] != 499 {
		t.Fatalf("history = %v", got)
	}
}

type blockingActuator struct{ started chan struct{} }

func (b blockingActuator) Execute(ctx context.Context, _ config.Rule, _ signals.Event) error {
	b.started <- struct{}{}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(300 * time.Millisecond):
		return nil
	}
}

func TestShutdownLetsRemediationsFinish(t *testing.T) {
	act := blockingActuator{make(chan struct{}, 1)}
	e := New([]config.Rule{baseRule("x")}, Options{Actuator: act, Logger: quietLogger(), Metrics: metrics.New()})
	ctx, cancel := context.WithCancel(context.Background())
	e.Handle(ctx, oom)
	<-act.started
	cancel() // SIGTERM: must not kill the running action
	if !e.Shutdown(5 * time.Second) {
		t.Fatal("shutdown timed out")
	}
	if inc := e.Incidents(1)[0]; inc.Outcome != OutcomeSuccess {
		t.Fatalf("incident = %+v", inc)
	}
	e.Handle(context.Background(), oom)
	if n := len(e.Incidents(0)); n != 1 {
		t.Fatalf("acted after shutdown: %d incidents", n)
	}
}

func TestInterruptedRemediationIsNotAFailure(t *testing.T) {
	act := blockingActuator{make(chan struct{}, 1)}
	path := filepath.Join(t.TempDir(), "state.json")
	esc := &fakeEscalator{}
	opts := Options{Actuator: act, Escalator: esc, Logger: quietLogger(), Metrics: metrics.New(), StatePath: path}
	e := New([]config.Rule{baseRule("x")}, opts) // MaxFailures 1
	e.Handle(context.Background(), oom)
	<-act.started
	if e.Shutdown(10 * time.Millisecond) {
		t.Fatal("shutdown should have cut the action short")
	}
	if inc := e.Incidents(1)[0]; inc.Outcome != OutcomeInterrupted {
		t.Fatalf("incident = %+v", inc)
	}
	if New([]config.Rule{baseRule("x")}, opts).Status()[0].CircuitOpen || esc.n() != 0 {
		t.Fatal("a restart of the agent opened the breaker")
	}
}

func BenchmarkHandleSuppressed(b *testing.B) {
	r := baseRule("x")
	r.Cooldown = 24 * time.Hour
	h := newOptHarness(Options{}, r)
	h.send(oom)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.clk.advance(time.Microsecond)
		h.eng.Handle(context.Background(), oom)
	}
}
