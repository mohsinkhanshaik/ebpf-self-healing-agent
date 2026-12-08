// Package engine decides when to remediate and enforces the safety rails that
// keep a self-healing loop from making an incident worse:
//
//   - thresholds over a sliding window (one blip is not an incident)
//   - a cooldown after every action
//   - an hourly action budget per rule
//   - a circuit breaker that stops acting and pages a human after repeated
//     failed remediations or an exhausted budget
//   - one in-flight remediation per rule
//   - global dry-run mode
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
	ActionTimeout time.Duration
	Now           func() time.Time
	Logger        *slog.Logger
	Metrics       *metrics.Registry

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
}

type sample struct {
	at time.Time
	n  uint64
}

type ruleState struct {
	cfg        config.Rule
	window     []sample
	lastAction time.Time
	actions    []time.Time
	failures   int
	open       bool
	openReason string
	inFlight   bool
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
}

// Incident outcomes.
const (
	OutcomeSuccess    = "success"
	OutcomeFailure    = "failure"
	OutcomeDryRun     = "dry_run"
	OutcomeSuppressed = "suppressed"
	OutcomeEscalated  = "escalated"
)

// Incident is one decision the engine made, served on /incidents.
type Incident struct {
	Time       time.Time     `json:"time"`
	Rule       string        `json:"rule"`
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
	e := &Engine{opts: opts, dryRun: opts.DryRun}
	for _, r := range rules {
		e.rules = append(e.rules, &ruleState{cfg: r})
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
	cfg      config.Rule
	dryRun   bool
	escalate string
}

// Handle feeds one event through every rule. Remediations run asynchronously.
func (e *Engine) Handle(ctx context.Context, ev signals.Event) {
	e.opts.Metrics.Add("healer_events_total", float64(ev.Weight()), "signal", string(ev.Kind))

	var jobs []job
	changed := false

	e.mu.Lock()
	now := e.opts.Now()
	for _, rs := range e.rules {
		if !matches(rs.cfg, ev) {
			continue
		}
		rs.add(now, ev.Weight())
		if rs.sum(now) < rs.cfg.Threshold {
			continue
		}
		e.opts.Metrics.Inc("healer_rule_triggers_total", "rule", rs.cfg.Name)

		reason := rs.blocked(now)
		if reason != "" {
			e.opts.Metrics.Inc("healer_suppressed_total", "rule", rs.cfg.Name, "reason", reason)
			e.opts.Logger.Warn("remediation suppressed", "rule", rs.cfg.Name, "reason", reason)
			e.record(Incident{Time: now, Rule: rs.cfg.Name, Action: rs.cfg.Action.Type, Outcome: OutcomeSuppressed, Reason: reason, Event: ev})
			if reason == "budget_exhausted" {
				rs.open, rs.openReason = true, reason
				e.setCircuitGauge(rs)
				changed = true
				jobs = append(jobs, job{rs: rs, cfg: rs.cfg, dryRun: e.dryRun, escalate: fmt.Sprintf(
					"rule fired more than %d times in an hour; automatic remediation is not fixing the problem", rs.cfg.MaxPerHour)})
			}
			continue
		}

		rs.window = nil
		rs.lastAction = now
		rs.actions = append(rs.actions, now)
		rs.inFlight = true
		changed = true
		jobs = append(jobs, job{rs: rs, cfg: rs.cfg, dryRun: e.dryRun})
	}
	e.mu.Unlock()

	if changed {
		e.save()
	}
	for _, j := range jobs {
		e.wg.Add(1)
		go func(j job) {
			defer e.wg.Done()
			if j.escalate != "" {
				e.escalate(ctx, j.cfg, j.dryRun, j.escalate, ev)
				return
			}
			e.remediate(ctx, j, ev)
		}(j)
	}
}

func (e *Engine) remediate(ctx context.Context, j job, ev signals.Event) {
	r := j.cfg
	log := e.opts.Logger.With("rule", r.Name, "action", r.Action.Type, "signal", ev.Kind, "pid", ev.PID, "comm", ev.Comm, "dest", ev.Dest)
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
		actx, cancel := context.WithTimeout(ctx, e.opts.ActionTimeout)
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
		}
	}

	var giveUp string
	e.mu.Lock()
	j.rs.inFlight = false
	if err != nil {
		j.rs.failures++
		if j.rs.failures >= r.MaxFailures && !j.rs.open {
			j.rs.open, j.rs.openReason = true, "consecutive_failures"
			e.setCircuitGauge(j.rs)
			giveUp = fmt.Sprintf("%d consecutive remediations failed, last error: %v", j.rs.failures, err)
		}
	} else {
		j.rs.failures = 0
	}
	inc := Incident{Time: start, Rule: r.Name, Action: r.Action.Type, Outcome: result,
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
		e.escalate(ctx, r, j.dryRun, giveUp, ev)
	}
}

func (e *Engine) escalate(ctx context.Context, r config.Rule, dryRun bool, reason string, ev signals.Event) {
	e.opts.Metrics.Inc("healer_escalations_total", "rule", r.Name)
	e.opts.Logger.Error("ESCALATION: circuit open, automatic remediation disabled for rule", "rule", r.Name, "reason", reason)
	e.mu.Lock()
	e.record(Incident{Time: e.opts.Now(), Rule: r.Name, Outcome: OutcomeEscalated, Reason: reason, Event: ev})
	e.mu.Unlock()
	if dryRun || r.Escalate == nil || e.opts.Escalator == nil {
		return
	}
	ectx, cancel := context.WithTimeout(ctx, e.opts.ActionTimeout)
	defer cancel()
	if err := e.opts.Escalator.Escalate(ectx, r, reason, ev); err != nil {
		e.opts.Logger.Error("escalation failed", "rule", r.Name, "err", err)
	}
}

// Reset closes a rule's circuit breaker after a human has looked at it.
func (e *Engine) Reset(name string) bool {
	e.mu.Lock()
	found := false
	for _, rs := range e.rules {
		if rs.cfg.Name == name {
			rs.open, rs.openReason = false, ""
			rs.failures = 0
			rs.actions = nil
			rs.window = nil
			e.setCircuitGauge(rs)
			found = true
			break
		}
	}
	e.mu.Unlock()
	if found {
		e.opts.Logger.Info("circuit reset by operator", "rule", name)
		e.save()
	}
	return found
}

// Reload swaps in a new rule set. Rules that keep their name keep their
// breaker, budget and cooldown state, so a reload can never be used to
// silently re-arm a rule whose circuit is open. A rule whose trigger
// (signal, match, threshold or window) changed starts with an empty window.
func (e *Engine) Reload(rules []config.Rule) {
	e.mu.Lock()
	old := make(map[string]*ruleState, len(e.rules))
	for _, rs := range e.rules {
		old[rs.cfg.Name] = rs
	}
	next := make([]*ruleState, 0, len(rules))
	for _, r := range rules {
		if rs, ok := old[r.Name]; ok {
			if !sameTrigger(rs.cfg, r) {
				rs.window = nil
			}
			rs.cfg = r
			next = append(next, rs)
			delete(old, r.Name)
			continue
		}
		next = append(next, &ruleState{cfg: r})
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

func sameTrigger(a, b config.Rule) bool {
	return a.Signal == b.Signal && a.Threshold == b.Threshold && a.Window == b.Window && reflect.DeepEqual(a.Match, b.Match)
}

// Status reports the state of every rule.
func (e *Engine) Status() []RuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opts.Now()
	out := make([]RuleStatus, 0, len(e.rules))
	for _, rs := range e.rules {
		rs.pruneActions(now)
		out = append(out, RuleStatus{
			Name:                rs.cfg.Name,
			Signal:              string(rs.cfg.Signal),
			WindowCount:         rs.sum(now),
			Threshold:           rs.cfg.Threshold,
			ActionsLastHour:     len(rs.actions),
			MaxPerHour:          rs.cfg.MaxPerHour,
			ConsecutiveFailures: rs.failures,
			CircuitOpen:         rs.open,
			CircuitReason:       rs.openReason,
			InFlight:            rs.inFlight,
			LastAction:          rs.lastAction,
		})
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

// record appends to the bounded history. Repeated identical suppressions
// (a flood during a cooldown) collapse into one entry with a count. Callers
// hold e.mu.
func (e *Engine) record(inc Incident) {
	if e.opts.HistorySize < 0 {
		return
	}
	n := len(e.history)
	if n > 0 && inc.Outcome == OutcomeSuppressed {
		last := &e.history[n-1]
		if last.Outcome == OutcomeSuppressed && last.Rule == inc.Rule && last.Reason == inc.Reason {
			if last.Count == 0 {
				last.Count = 1
			}
			last.Count++
			last.Time, last.Event = inc.Time, inc.Event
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
	if rs.open {
		v = 1
	}
	e.opts.Metrics.Set("healer_circuit_open", v, "rule", rs.cfg.Name)
}

// Wait blocks until in-flight remediations finish.
func (e *Engine) Wait() { e.wg.Wait() }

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

func (rs *ruleState) add(now time.Time, n uint64) {
	rs.window = append(rs.window, sample{at: now, n: n})
}

func (rs *ruleState) sum(now time.Time) uint64 {
	cut := now.Add(-rs.cfg.Window)
	i := 0
	for i < len(rs.window) && !rs.window[i].at.After(cut) {
		i++
	}
	rs.window = rs.window[i:]
	var total uint64
	for _, s := range rs.window {
		total += s.n
	}
	return total
}

func (rs *ruleState) pruneActions(now time.Time) {
	cut := now.Add(-time.Hour)
	i := 0
	for i < len(rs.actions) && !rs.actions[i].After(cut) {
		i++
	}
	rs.actions = rs.actions[i:]
}

// blocked returns why a triggered rule may not act now, or "".
func (rs *ruleState) blocked(now time.Time) string {
	if rs.open {
		return "circuit_open"
	}
	if rs.inFlight {
		return "in_flight"
	}
	if !rs.lastAction.IsZero() && now.Sub(rs.lastAction) < rs.cfg.Cooldown {
		return "cooldown"
	}
	rs.pruneActions(now)
	if len(rs.actions) >= rs.cfg.MaxPerHour {
		return "budget_exhausted"
	}
	return ""
}

// ---- persistence ----

const stateVersion = 1

type persistedRule struct {
	LastAction    time.Time   `json:"last_action,omitempty"`
	Actions       []time.Time `json:"actions,omitempty"`
	Failures      int         `json:"consecutive_failures,omitempty"`
	CircuitOpen   bool        `json:"circuit_open,omitempty"`
	CircuitReason string      `json:"circuit_reason,omitempty"`
}

type persistedState struct {
	Version int                      `json:"version"`
	SavedAt time.Time                `json:"saved_at"`
	Rules   map[string]persistedRule `json:"rules"`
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
		rs.lastAction = p.LastAction
		rs.actions = p.Actions
		rs.pruneActions(now)
		rs.failures = p.Failures
		rs.open, rs.openReason = p.CircuitOpen, p.CircuitReason
		restored++
		if rs.open {
			e.opts.Logger.Warn("restored rule with open circuit; remediation stays disabled until reset",
				"rule", rs.cfg.Name, "reason", rs.openReason)
		}
	}
	e.opts.Logger.Info("restored persisted state", "path", e.opts.StatePath, "rules", restored, "saved_at", st.SavedAt)
	return nil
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
	st := persistedState{Version: stateVersion, SavedAt: e.opts.Now().UTC(), Rules: make(map[string]persistedRule, len(e.rules))}
	for _, rs := range e.rules {
		st.Rules[rs.cfg.Name] = persistedRule{
			LastAction:    rs.lastAction,
			Actions:       append([]time.Time(nil), rs.actions...),
			Failures:      rs.failures,
			CircuitOpen:   rs.open,
			CircuitReason: rs.openReason,
		}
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
