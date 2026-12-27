// Package engine decides when to remediate and enforces the safety rails that
// keep a self-healing loop from making an incident worse:
//
//   - thresholds over a sliding window (one blip is not an incident)
//   - a cooldown after every action
//   - an hourly action budget per rule
//   - a circuit breaker that stops acting and pages a human after repeated
//     failed remediations or an exhausted budget
//   - one in-flight remediation per rule
//   - an action budget for the whole agent
//   - global dry-run mode
//
// With "per", a rule keeps all of this separately for every unit, pod,
// cgroup, process name or destination.
//
// Breaker state, budgets and cooldowns can be persisted to disk, so an agent
// restart (crash, upgrade, node reboot) never silently re-arms a rule that a
// human has not reset. Rules can be reloaded at runtime without losing state.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/cgroups"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/metrics"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// Actuator performs a remediation.
type Actuator interface {
	Execute(ctx context.Context, rule config.Rule, ev signals.Event) error
}

// Verifier checks that a remediation fixed the problem.
type Verifier interface {
	Verify(ctx context.Context, v config.Verify) error
}

// Escalator pages a human.
type Escalator interface {
	Escalate(ctx context.Context, rule config.Rule, reason string, ev signals.Event) error
}

// Options wires the engine's dependencies.
type Options struct {
	Actuator      Actuator
	Verifier      Verifier
	Escalator     Escalator
	DryRun        bool
	ActionTimeout time.Duration // for actions that do not set their own
	// MaxActionsPerHour caps remediations across all rules; 0 = no cap.
	MaxActionsPerHour int
	Now               func() time.Time
	Logger            *slog.Logger
	Metrics           *metrics.Registry

	// StatePath, if set, is where breaker state is loaded from at start and
	// saved to after every change. Nothing is persisted in dry-run mode.
	StatePath string
	// HistorySize is how many recent decisions Incidents keeps (default 200).
	HistorySize int
}

// Engine evaluates events against rules.
type Engine struct {
	opts    Options
	mu      sync.Mutex
	rules   []*ruleState
	dryRun  bool
	history []Incident // oldest first, at most opts.HistorySize
	wg      sync.WaitGroup
	saveMu  sync.Mutex

	maxPerHour int         // agent-wide budget
	actions    []time.Time // remediations in the last hour, all rules
	stopping   bool

	// base outlives the caller's context: a shutdown lets running
	// remediations finish instead of killing them half way.
	base   context.Context
	cancel context.CancelFunc
}

// RuleStatus is a point-in-time view of a rule, served on /status.
type RuleStatus struct {
	Name                string    `json:"name"`
	Signal              string    `json:"signal"`
	WindowCount         uint64    `json:"window_count"`
	Threshold           uint64    `json:"threshold"`
	ActionsLastHour     int       `json:"actions_last_hour"`
	MaxPerHour          int       `json:"max_per_hour"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	CircuitOpen         bool      `json:"circuit_open"`
	CircuitReason       string    `json:"circuit_reason,omitempty"`
	InFlight            bool      `json:"in_flight"`
	LastAction          time.Time `json:"last_action,omitempty"`

	// For rules with "per": what the targets are, and the state of each. The
	// fields above then sum up all of them.
	Per     string         `json:"per,omitempty"`
	Targets []TargetStatus `json:"targets,omitempty"`
}

// TargetStatus is the state of one target of a rule with "per".
type TargetStatus struct {
	Target              string    `json:"target"`
	WindowCount         uint64    `json:"window_count"`
	ActionsLastHour     int       `json:"actions_last_hour"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	CircuitOpen         bool      `json:"circuit_open"`
	CircuitReason       string    `json:"circuit_reason,omitempty"`
	InFlight            bool      `json:"in_flight"`
	LastAction          time.Time `json:"last_action,omitempty"`
}

// Incident outcomes.
const (
	OutcomeSuccess    = "success"
	OutcomeFailure    = "failure"
	OutcomeDryRun     = "dry_run"
	OutcomeSuppressed = "suppressed"
	OutcomeEscalated  = "escalated"
	// OutcomeInterrupted is a remediation cut short by the agent's shutdown.
	OutcomeInterrupted = "interrupted"
)

// Incident is one decision the engine made, served on /incidents.
type Incident struct {
	Time       time.Time     `json:"time"`
	Rule       string        `json:"rule"`
	Target     string        `json:"target,omitempty"` // for rules with "per"
	Action     string        `json:"action,omitempty"`
	Outcome    string        `json:"outcome"`
	Reason     string        `json:"reason,omitempty"`
	Error      string        `json:"error,omitempty"`
	DurationMS int64         `json:"duration_ms,omitempty"`
	Count      int           `json:"count,omitempty"` // repeated identical suppressions, collapsed
	Event      signals.Event `json:"event"`
}

// New builds an engine for the given rules.
func New(rules []config.Rule, opts Options) *Engine {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ActionTimeout == 0 {
		opts.ActionTimeout = 30 * time.Second
	}
	if opts.HistorySize == 0 {
		opts.HistorySize = 200
	}
	e := &Engine{opts: opts, dryRun: opts.DryRun, maxPerHour: opts.MaxActionsPerHour}
	e.base, e.cancel = context.WithCancel(context.Background())
	for _, r := range rules {
		e.rules = append(e.rules, newRuleState(r))
	}
	m := opts.Metrics
	m.Describe("healer_events_total", "Signals observed, by kind.")
	m.Describe("healer_rule_triggers_total", "Times a rule crossed its threshold.")
	m.Describe("healer_suppressed_total", "Triggers that a safety rail blocked, by reason.")
	m.Describe("healer_remediations_total", "Remediations attempted, by result.")
	m.Describe("healer_escalations_total", "Times the agent gave up and paged a human.")
	m.Describe("healer_circuit_open", "1 while a rule's circuit breaker is open and automatic remediation is off.")
	m.Describe("healer_state_save_errors_total", "Failed writes of the persisted breaker state.")

	if opts.StatePath != "" {
		if err := e.load(); err != nil {
			opts.Logger.Warn("could not restore persisted state; starting fresh", "path", opts.StatePath, "err", err)
		}
	}
	e.mu.Lock()
	for _, rs := range e.rules {
		e.setCircuitGauge(rs)
	}
	e.mu.Unlock()
	return e
}

// job is one unit of asynchronous work. It carries a copy of the rule taken
// under the lock, so a concurrent Reload never races with a running action.
type job struct {
	rs       *ruleState
	t        *target
	key      string
	cfg      config.Rule
	dryRun   bool
	escalate string
}

// Handle feeds one event through every rule. Remediations run asynchronously
// and are not tied to ctx; use Shutdown to stop them.
func (e *Engine) Handle(ctx context.Context, ev signals.Event) {
	e.opts.Metrics.Add("healer_events_total", float64(ev.Weight()), "signal", string(ev.Kind))
	if ctx.Err() != nil {
		return
	}

	var jobs []job
	changed := false

	e.mu.Lock()
	if e.stopping {
		e.mu.Unlock()
		return
	}
	now := e.opts.Now()
	for _, rs := range e.rules {
		if !matches(rs.cfg, ev) {
			continue
		}
		key := targetKey(rs.cfg.Per, ev)
		t := rs.target(key, now)
		t.add(now, ev.Weight(), rs.cfg.Window)
		if t.sum(now, rs.cfg.Window) < rs.cfg.Threshold {
			continue
		}
		e.opts.Metrics.Inc("healer_rule_triggers_total", "rule", rs.cfg.Name)

		reason := t.blocked(now, rs.cfg)
		if reason == "" && rs.ruleOpen() {
			reason = "circuit_open"
		}
		if reason == "" && e.maxPerHour > 0 {
			if e.actions = pruneHour(e.actions, now); len(e.actions) >= e.maxPerHour {
				reason = "agent_budget_exhausted"
			}
		}
		if reason != "" {
			e.opts.Metrics.Inc("healer_suppressed_total", "rule", rs.cfg.Name, "reason", reason)
			if ok, skipped := t.logSuppressed(now, reason); ok {
				attrs := []any{"rule", rs.cfg.Name, "reason", reason}
				if key != "" {
					attrs = append(attrs, "target", key)
				}
				if skipped > 0 {
					attrs = append(attrs, "not_logged", skipped)
				}
				e.opts.Logger.Warn("remediation suppressed", attrs...)
			}
			e.record(Incident{Time: now, Rule: rs.cfg.Name, Target: key, Action: rs.cfg.Action.Type, Outcome: OutcomeSuppressed, Reason: reason, Event: ev})
			if reason == "budget_exhausted" {
				t.open, t.openReason = true, reason
				e.setCircuitGauge(rs)
				changed = true
				jobs = append(jobs, job{rs: rs, t: t, key: key, cfg: rs.cfg, dryRun: e.dryRun, escalate: fmt.Sprintf(
					"rule fired more than %d times in an hour; automatic remediation is not fixing the problem", rs.cfg.MaxPerHour)})
			}
			continue
		}

		t.clearWindow()
		t.lastAction = now
		t.actions = append(t.actions, now)
		e.actions = append(e.actions, now)
		t.inFlight = true
		changed = true
		jobs = append(jobs, job{rs: rs, t: t, key: key, cfg: rs.cfg, dryRun: e.dryRun})
	}
	// Under the lock, so Shutdown never waits on a group that still grows.
	e.wg.Add(len(jobs))
	e.mu.Unlock()

	if changed {
		e.save()
	}
	for _, j := range jobs {
		go func(j job) {
			defer e.wg.Done()
			if j.escalate != "" {
				e.escalate(e.base, j, j.escalate, ev)
				return
			}
			e.remediate(e.base, j, ev)
		}(j)
	}
}

func (e *Engine) remediate(ctx context.Context, j job, ev signals.Event) {
	r := j.cfg
	log := e.opts.Logger.With("rule", r.Name, "action", r.Action.Type, "signal", ev.Kind, "pid", ev.PID, "comm", ev.Comm, "dest", ev.Dest)
	if j.key != "" {
		log = log.With("target", j.key)
	}
	if ev.Cgroup != "" {
		log = log.With("cgroup", ev.Cgroup)
	}
	if ev.PodUID != "" {
		log = log.With("pod_uid", ev.PodUID)
	}

	start := e.opts.Now()
	result := OutcomeSuccess
	var err error
	if j.dryRun {
		result = OutcomeDryRun
		log.Info("dry run: would remediate")
	} else {
		log.Info("remediating")
		timeout := e.opts.ActionTimeout
		if r.Action.Timeout > 0 {
			timeout = r.Action.Timeout
		}
		actx, cancel := context.WithTimeout(ctx, timeout)
		err = e.opts.Actuator.Execute(actx, r, ev)
		cancel()
		if err != nil {
			err = fmt.Errorf("action: %w", err)
		} else if r.Verify != nil && e.opts.Verifier != nil {
			if verr := e.opts.Verifier.Verify(ctx, *r.Verify); verr != nil {
				err = fmt.Errorf("verify: %w", verr)
			}
		}
		if err != nil {
			result = OutcomeFailure
			if ctx.Err() != nil {
				// The agent stopped it; that says nothing about the action.
				result = OutcomeInterrupted
			}
		}
	}

	var giveUp string
	e.mu.Lock()
	j.t.inFlight = false
	switch result {
	case OutcomeFailure:
		j.t.failures++
		if j.t.failures >= r.MaxFailures && !j.t.open {
			j.t.open, j.t.openReason = true, "consecutive_failures"
			e.setCircuitGauge(j.rs)
			giveUp = fmt.Sprintf("%d consecutive remediations failed, last error: %v", j.t.failures, err)
		}
	case OutcomeInterrupted:
	default:
		j.t.failures = 0
	}
	inc := Incident{Time: start, Rule: r.Name, Target: j.key, Action: r.Action.Type, Outcome: result,
		DurationMS: e.opts.Now().Sub(start).Milliseconds(), Event: ev}
	if err != nil {
		inc.Error = err.Error()
	}
	e.record(inc)
	e.mu.Unlock()
	e.save()

	e.opts.Metrics.Inc("healer_remediations_total", "rule", r.Name, "action", r.Action.Type, "result", result)
	if err != nil {
		log.Error("remediation failed", "err", err)
	} else if result == OutcomeSuccess {
		log.Info("remediation succeeded")
	}
	if giveUp != "" {
		e.escalate(ctx, j, giveUp, ev)
	}
}

func (e *Engine) escalate(ctx context.Context, j job, reason string, ev signals.Event) {
	r := j.cfg
	if j.key != "" {
		reason = j.key + ": " + reason
	}
	e.opts.Metrics.Inc("healer_escalations_total", "rule", r.Name)
	e.opts.Logger.Error("ESCALATION: circuit open, automatic remediation disabled for rule", "rule", r.Name, "reason", reason)
	e.mu.Lock()
	e.record(Incident{Time: e.opts.Now(), Rule: r.Name, Target: j.key, Outcome: OutcomeEscalated, Reason: reason, Event: ev})
	e.mu.Unlock()
	if j.dryRun || r.Escalate == nil || e.opts.Escalator == nil {
		return
	}
	ectx, cancel := context.WithTimeout(ctx, e.opts.ActionTimeout)
	defer cancel()
	if err := e.opts.Escalator.Escalate(ectx, r, reason, ev); err != nil {
		e.opts.Logger.Error("escalation failed", "rule", r.Name, "err", err)
	}
}

// Reset closes a rule's circuit breaker, for all of its targets, after a
// human has looked at it.
func (e *Engine) Reset(name string) bool { return e.reset(name, nil) }

// ResetTarget closes the breaker of one target of a rule with "per".
func (e *Engine) ResetTarget(name, key string) bool { return e.reset(name, &key) }

func (e *Engine) reset(name string, only *string) bool {
	e.mu.Lock()
	found := false
	for _, rs := range e.rules {
		if rs.cfg.Name != name {
			continue
		}
		found = only == nil
		for k, t := range rs.targets {
			if only != nil && k != *only {
				continue
			}
			t.open, t.openReason = false, ""
			t.failures = 0
			t.actions = nil
			t.clearWindow()
			found = true
		}
		e.setCircuitGauge(rs)
		break
	}
	e.mu.Unlock()
	if found {
		attrs := []any{"rule", name}
		if only != nil {
			attrs = append(attrs, "target", *only)
		}
		e.opts.Logger.Info("circuit reset by operator", attrs...)
		e.save()
	}
	return found
}

// Reload swaps in a new rule set. Rules that keep their name keep their
// breaker, budget and cooldown state, so a reload can never be used to
// silently re-arm a rule whose circuit is open. A rule whose trigger
// (signal, match, threshold or window) changed starts with an empty window.
// Changing "per" folds the old targets into one rule-wide state, so a breaker
// that was open for any of them keeps the rule off until it is reset.
func (e *Engine) Reload(rules []config.Rule) {
	e.mu.Lock()
	old := make(map[string]*ruleState, len(e.rules))
	for _, rs := range e.rules {
		old[rs.cfg.Name] = rs
	}
	next := make([]*ruleState, 0, len(rules))
	for _, r := range rules {
		if rs, ok := old[r.Name]; ok {
			if rs.cfg.Per != r.Per {
				rs.collapse()
			}
			if !sameTrigger(rs.cfg, r) {
				for _, t := range rs.targets {
					t.clearWindow()
				}
			}
			rs.cfg = r
			next = append(next, rs)
			delete(old, r.Name)
			continue
		}
		next = append(next, newRuleState(r))
	}
	e.rules = next
	for name := range old {
		e.opts.Metrics.Delete("healer_circuit_open", "rule", name)
	}
	for _, rs := range e.rules {
		e.setCircuitGauge(rs)
	}
	e.mu.Unlock()
	e.save()
}

// SetDryRun switches dry-run mode for decisions made from now on.
func (e *Engine) SetDryRun(on bool) {
	e.mu.Lock()
	e.dryRun = on
	e.mu.Unlock()
}

// SetMaxActionsPerHour changes the agent-wide action budget; 0 = no cap.
func (e *Engine) SetMaxActionsPerHour(n int) {
	e.mu.Lock()
	e.maxPerHour = n
	e.mu.Unlock()
}

func sameTrigger(a, b config.Rule) bool {
	return a.Signal == b.Signal && a.Threshold == b.Threshold && a.Window == b.Window && a.Per == b.Per && reflect.DeepEqual(a.Match, b.Match)
}

// Status reports the state of every rule.
func (e *Engine) Status() []RuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opts.Now()
	out := make([]RuleStatus, 0, len(e.rules))
	for _, rs := range e.rules {
		st := RuleStatus{
			Name:       rs.cfg.Name,
			Signal:     string(rs.cfg.Signal),
			Threshold:  rs.cfg.Threshold,
			MaxPerHour: rs.cfg.MaxPerHour,
			Per:        rs.cfg.Per,
		}
		for _, k := range rs.keys() {
			t := rs.targets[k]
			t.pruneActions(now)
			ts := TargetStatus{
				Target:              k,
				WindowCount:         t.sum(now, rs.cfg.Window),
				ActionsLastHour:     len(t.actions),
				ConsecutiveFailures: t.failures,
				CircuitOpen:         t.open,
				CircuitReason:       t.openReason,
				InFlight:            t.inFlight,
				LastAction:          t.lastAction,
			}
			st.WindowCount += ts.WindowCount
			st.ActionsLastHour += ts.ActionsLastHour
			st.ConsecutiveFailures = max(st.ConsecutiveFailures, ts.ConsecutiveFailures)
			if ts.CircuitOpen && !st.CircuitOpen {
				st.CircuitOpen, st.CircuitReason = true, ts.CircuitReason
			}
			st.InFlight = st.InFlight || ts.InFlight
			if ts.LastAction.After(st.LastAction) {
				st.LastAction = ts.LastAction
			}
			if rs.cfg.Per != "" {
				st.Targets = append(st.Targets, ts)
			}
		}
		out = append(out, st)
	}
	return out
}

// Incidents returns up to limit recent decisions, newest first. limit <= 0
// returns everything kept.
func (e *Engine) Incidents(limit int) []Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := len(e.history)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Incident, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, e.history[i])
	}
	return out
}

// recordLookback is how far back record looks for an entry to collapse into.
const recordLookback = 16

// record appends to the bounded history. Repeated identical suppressions
// (a flood during a cooldown) collapse into one entry with a count, also when
// a few rules or targets alternate, so a flood cannot push the decisions that
// matter out of the history. Callers hold e.mu.
func (e *Engine) record(inc Incident) {
	if e.opts.HistorySize < 0 {
		return
	}
	n := len(e.history)
	if inc.Outcome == OutcomeSuppressed {
		for i := n - 1; i >= 0 && i >= n-recordLookback; i-- {
			h := e.history[i]
			if h.Rule != inc.Rule || h.Target != inc.Target {
				continue
			}
			if h.Outcome != OutcomeSuppressed || h.Reason != inc.Reason {
				break // something else happened to it since
			}
			inc.Count = max(h.Count, 1) + 1
			copy(e.history[i:], e.history[i+1:])
			e.history[n-1] = inc
			return
		}
	}
	if n < e.opts.HistorySize {
		e.history = append(e.history, inc)
		return
	}
	copy(e.history, e.history[1:])
	e.history[n-1] = inc
}

// setCircuitGauge exports a rule's breaker state. Callers hold e.mu.
func (e *Engine) setCircuitGauge(rs *ruleState) {
	v := 0.0
	if rs.anyOpen() {
		v = 1
	}
	e.opts.Metrics.Set("healer_circuit_open", v, "rule", rs.cfg.Name)
}

// Wait blocks until in-flight remediations finish.
func (e *Engine) Wait() { e.wg.Wait() }

// Shutdown stops taking events and lets running remediations finish for up
// to grace. After that they are cancelled, which does not count as a failure
// of the rule. It reports whether everything finished in time.
func (e *Engine) Shutdown(grace time.Duration) bool {
	e.mu.Lock()
	e.stopping = true
	e.mu.Unlock()
	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-done:
		e.cancel()
		return true
	case <-t.C:
	}
	e.cancel()
	<-done
	return false
}

func matches(r config.Rule, ev signals.Event) bool {
	if r.Signal != ev.Kind {
		return false
	}
	if r.Match.Comm != "" && ev.Comm != r.Match.Comm {
		return false
	}
	if r.Match.Dest != "" && ev.Dest != r.Match.Dest {
		return false
	}
	if len(r.Match.Signals) > 0 {
		found := false
		for _, s := range r.Match.Signals {
			if s == ev.Signal {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if r.Match.OnlyFailures && !ev.Failed() {
		return false
	}
	if r.Match.Cgroup != "" && (ev.Cgroup == "" || !cgroups.Match(r.Match.Cgroup, ev.Cgroup)) {
		return false
	}
	if r.Match.Unit != "" && (ev.Unit == "" || !cgroups.Match(r.Match.Unit, ev.Unit)) {
		return false
	}
	return true
}

// ---- persistence ----

const stateVersion = 1

type persistedRule struct {
	LastAction    time.Time   `json:"last_action,omitempty"`
	Actions       []time.Time `json:"actions,omitempty"`
	Failures      int         `json:"consecutive_failures,omitempty"`
	CircuitOpen   bool        `json:"circuit_open,omitempty"`
	CircuitReason string      `json:"circuit_reason,omitempty"`

	// Targets holds the state of a rule with "per".
	Targets map[string]persistedRule `json:"targets,omitempty"`
}

type persistedState struct {
	Version int                      `json:"version"`
	SavedAt time.Time                `json:"saved_at"`
	Rules   map[string]persistedRule `json:"rules"`
	Actions []time.Time              `json:"actions,omitempty"` // all rules, last hour
}

func (e *Engine) load() error {
	b, err := os.ReadFile(e.opts.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st persistedState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if st.Version != stateVersion {
		return fmt.Errorf("unsupported state version %d", st.Version)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opts.Now()
	restored := 0
	for _, rs := range e.rules {
		p, ok := st.Rules[rs.cfg.Name]
		if !ok {
			continue
		}
		restored++
		if p.used() {
			rs.targets[""] = p.target(now)
		}
		for k, pt := range p.Targets {
			rs.targets[k] = pt.target(now)
		}
		if rs.cfg.Per == "" && len(p.Targets) > 0 {
			rs.collapse() // "per" was removed while the agent was down
		}
		for _, k := range rs.keys() {
			if t := rs.targets[k]; t.open {
				attrs := []any{"rule", rs.cfg.Name, "reason", t.openReason}
				if k != "" {
					attrs = append(attrs, "target", k)
				}
				e.opts.Logger.Warn("restored rule with open circuit; remediation stays disabled until reset", attrs...)
			}
		}
	}
	e.actions = pruneHour(st.Actions, now)
	e.opts.Logger.Info("restored persisted state", "path", e.opts.StatePath, "rules", restored, "saved_at", st.SavedAt)
	return nil
}

func (p persistedRule) used() bool {
	return p.CircuitOpen || p.Failures > 0 || len(p.Actions) > 0 || !p.LastAction.IsZero()
}

func (p persistedRule) target(now time.Time) *target {
	t := &target{lastAction: p.LastAction, lastEvent: p.LastAction, actions: p.Actions,
		failures: p.Failures, open: p.CircuitOpen, openReason: p.CircuitReason}
	t.pruneActions(now)
	return t
}

func persist(t *target) persistedRule {
	return persistedRule{
		LastAction:    t.lastAction,
		Actions:       append([]time.Time(nil), t.actions...),
		Failures:      t.failures,
		CircuitOpen:   t.open,
		CircuitReason: t.openReason,
	}
}

// save writes the breaker state atomically. It is a no-op without a state
// path or in dry-run mode, so experiments never touch production state.
func (e *Engine) save() {
	if e.opts.StatePath == "" {
		return
	}
	// Snapshot and write under saveMu so a newer snapshot is never
	// overwritten by an older one. Lock order: saveMu, then mu.
	e.saveMu.Lock()
	defer e.saveMu.Unlock()
	e.mu.Lock()
	if e.dryRun {
		e.mu.Unlock()
		return
	}
	now := e.opts.Now()
	e.actions = pruneHour(e.actions, now)
	st := persistedState{Version: stateVersion, SavedAt: now.UTC(), Rules: make(map[string]persistedRule, len(e.rules)),
		Actions: append([]time.Time(nil), e.actions...)}
	for _, rs := range e.rules {
		var p persistedRule
		for k, t := range rs.targets {
			if k == "" {
				targets := p.Targets
				p = persist(t)
				p.Targets = targets
				continue
			}
			if pt := persist(t); pt.used() {
				if p.Targets == nil {
					p.Targets = map[string]persistedRule{}
				}
				p.Targets[k] = pt
			}
		}
		st.Rules[rs.cfg.Name] = p
	}
	e.mu.Unlock()

	if err := writeFileAtomic(e.opts.StatePath, st); err != nil {
		e.opts.Metrics.Inc("healer_state_save_errors_total")
		e.opts.Logger.Error("could not persist state", "path", e.opts.StatePath, "err", err)
	}
}

func writeFileAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".healerd-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
