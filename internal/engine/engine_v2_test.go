package engine

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/metrics"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func baseRule(name string) config.Rule {
	return config.Rule{
		Name: name, Signal: signals.OOMKill, Threshold: 1, Window: time.Minute,
		Cooldown: time.Second, MaxPerHour: 100, MaxFailures: 1,
		Action:   config.Action{Type: config.ActionExec},
		Escalate: &config.Escalate{Webhook: "http://example.invalid"},
	}
}

func TestCgroupAndUnitMatching(t *testing.T) {
	r := config.Rule{Signal: signals.CrashSignal, Match: config.Match{Cgroup: "/system.slice/*.service", Unit: "api*.service"}}
	ok := signals.Event{Kind: signals.CrashSignal, Cgroup: "/system.slice/api-server.service", Unit: "api-server.service"}
	if !matches(r, ok) {
		t.Fatal("should match")
	}
	for _, ev := range []signals.Event{
		{Kind: signals.CrashSignal}, // no attribution: a rule scoped to a cgroup must not fire
		{Kind: signals.CrashSignal, Cgroup: "/user.slice/api.service", Unit: "api.service"},
		{Kind: signals.CrashSignal, Cgroup: "/system.slice/db.service", Unit: "db.service"},
	} {
		if matches(r, ev) {
			t.Errorf("should not match %+v", ev)
		}
	}
}

func TestStatePersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	clk := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	act := &fakeActuator{err: errors.New("broken")}
	esc := &fakeEscalator{}
	newEng := func() *Engine {
		return New([]config.Rule{baseRule("api")}, Options{
			Actuator: act, Escalator: esc, Now: clk.now, Logger: quietLogger(),
			Metrics: metrics.New(), StatePath: path,
		})
	}

	e1 := newEng()
	h := &harness{eng: e1, clk: clk, act: act, esc: esc}
	h.send(oom) // fails once, MaxFailures 1: circuit opens
	if !e1.Status()[0].CircuitOpen {
		t.Fatal("circuit should be open")
	}

	// "Restart" the agent: the circuit must stay open and nothing must run.
	e2 := newEng()
	st := e2.Status()[0]
	if !st.CircuitOpen || st.CircuitReason != "consecutive_failures" || st.ActionsLastHour != 1 {
		t.Fatalf("restored status = %+v", st)
	}
	h.eng = e2
	clk.advance(time.Minute)
	h.send(oom)
	if act.n() != 1 {
		t.Fatalf("acted after restart with open circuit: %d actions", act.n())
	}

	// A reset is persisted too.
	e2.Reset("api")
	e3 := newEng()
	if e3.Status()[0].CircuitOpen {
		t.Fatal("reset not persisted")
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestCorruptStateIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := New([]config.Rule{baseRule("api")}, Options{Logger: quietLogger(), StatePath: path})
	if e.Status()[0].CircuitOpen {
		t.Fatal("unexpected state")
	}
}

func TestDryRunDoesNotPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{t: time.Now()}
	e := New([]config.Rule{baseRule("api")}, Options{
		Actuator: &fakeActuator{}, Now: clk.now, Logger: quietLogger(), StatePath: path, DryRun: true,
	})
	h := &harness{eng: e, clk: clk}
	h.send(oom)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote state: %v", err)
	}
}

func TestReloadKeepsStateAndAddsRules(t *testing.T) {
	h := newHarness(t, config.Rule{Name: "api", Signal: signals.OOMKill, MaxFailures: 1, Cooldown: time.Second}, false, nil)
	h.act.err = errors.New("broken")
	h.send(oom)
	if !h.eng.Status()[0].CircuitOpen {
		t.Fatal("circuit should be open")
	}

	changed := baseRule("api")
	changed.Cooldown = time.Hour
	h.eng.Reload([]config.Rule{changed, baseRule("new-rule")})

	st := h.eng.Status()
	if len(st) != 2 || st[0].Name != "api" || !st[0].CircuitOpen || st[1].Name != "new-rule" || st[1].CircuitOpen {
		t.Fatalf("status after reload = %+v", st)
	}
	if v := h.m.Value("healer_circuit_open", "rule", "api"); v != 1 {
		t.Fatalf("circuit gauge = %v", v)
	}

	h.eng.Reload([]config.Rule{baseRule("new-rule")})
	if len(h.eng.Status()) != 1 {
		t.Fatal("removed rule still present")
	}
	if v := h.m.Value("healer_circuit_open", "rule", "api"); v != 0 {
		t.Fatalf("gauge for removed rule should be gone, got %v", v)
	}
}

func TestReloadResetsWindowWhenTriggerChanges(t *testing.T) {
	h := newHarness(t, config.Rule{Name: "api", Signal: signals.OOMKill, Threshold: 2}, false, nil)
	h.send(oom)
	r := h.eng.rules[0].cfg
	h.eng.Reload([]config.Rule{r}) // unchanged trigger keeps the window
	h.send(oom)
	if h.act.n() != 1 {
		t.Fatalf("window lost on no-op reload: %d actions", h.act.n())
	}

	h.clk.advance(2 * time.Minute)
	h.send(oom)
	r.Threshold = 3
	h.eng.Reload([]config.Rule{r})
	if got := h.eng.Status()[0].WindowCount; got != 0 {
		t.Fatalf("window = %d after trigger change, want 0", got)
	}
}

func TestSetDryRun(t *testing.T) {
	h := newHarness(t, config.Rule{Signal: signals.OOMKill, Cooldown: time.Second}, false, nil)
	h.eng.SetDryRun(true)
	h.send(oom)
	if h.act.n() != 0 {
		t.Fatal("acted in dry run")
	}
	h.eng.SetDryRun(false)
	h.clk.advance(2 * time.Second)
	h.send(oom)
	if h.act.n() != 1 {
		t.Fatal("did not act after leaving dry run")
	}
}

func TestIncidentHistory(t *testing.T) {
	h := newHarness(t, config.Rule{Signal: signals.OOMKill, Cooldown: time.Hour}, false, nil)
	h.send(oom) // success
	for i := 0; i < 5; i++ {
		h.send(oom) // cooldown suppressions collapse into one entry
	}
	inc := h.eng.Incidents(0)
	if len(inc) != 2 {
		t.Fatalf("incidents = %+v", inc)
	}
	if inc[0].Outcome != OutcomeSuppressed || inc[0].Reason != "cooldown" || inc[0].Count != 5 {
		t.Fatalf("newest = %+v", inc[0])
	}
	if inc[1].Outcome != OutcomeSuccess || inc[1].Event.PID != 42 {
		t.Fatalf("oldest = %+v", inc[1])
	}
	if got := h.eng.Incidents(1); len(got) != 1 || got[0].Outcome != OutcomeSuppressed {
		t.Fatalf("limit 1 = %+v", got)
	}
}

func TestIncidentHistoryIsBounded(t *testing.T) {
	clk := &clock{t: time.Now()}
	r := baseRule("api")
	r.MaxFailures = 1000
	e := New([]config.Rule{r}, Options{Actuator: &fakeActuator{}, Now: clk.now, Logger: quietLogger(), HistorySize: 3})
	h := &harness{eng: e, clk: clk}
	for i := 1; i <= 5; i++ {
		h.send(signals.Event{Kind: signals.OOMKill, PID: uint32(i)})
		clk.advance(2 * time.Second)
	}
	inc := e.Incidents(0)
	if len(inc) != 3 || inc[0].Event.PID != 5 || inc[2].Event.PID != 3 {
		t.Fatalf("incidents = %+v", inc)
	}
}

func TestEscalationIsRecorded(t *testing.T) {
	h := newHarness(t, config.Rule{Signal: signals.OOMKill, MaxFailures: 1}, false, nil)
	h.act.err = errors.New("nope")
	h.send(oom)
	inc := h.eng.Incidents(0)
	if len(inc) != 2 || inc[0].Outcome != OutcomeEscalated || inc[1].Outcome != OutcomeFailure || inc[1].Error == "" {
		t.Fatalf("incidents = %+v", inc)
	}
	if v := h.m.Value("healer_circuit_open", "rule", "test"); v != 1 {
		t.Fatalf("circuit gauge = %v", v)
	}
}
