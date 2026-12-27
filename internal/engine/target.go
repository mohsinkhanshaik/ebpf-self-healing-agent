package engine

import (
	"sort"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// A rule keeps its window, cooldown, budget and breaker per target. Without
// "per" there is one target, "", for the whole rule. With "per: unit" (or
// cgroup, pod, ...) every unit has its own, so one broken service neither
// blocks healing for the others nor uses up their budget.

const (
	// unattributed is the target of events that lack the "per" attribute.
	unattributed = "(unattributed)"
	// overflow shares one state between targets past maxTargets.
	overflow   = "(other)"
	maxTargets = 1024

	// windowSlots bounds the samples a window holds, whatever the event
	// rate: samples closer together than window/windowSlots are merged.
	windowSlots = 256

	// suppressLogEvery limits "remediation suppressed" log lines per target.
	suppressLogEvery = 10 * time.Second
)

type sample struct {
	at time.Time
	n  uint64
}

type target struct {
	window     []sample
	total      uint64 // sum of window
	lastEvent  time.Time
	lastAction time.Time
	actions    []time.Time
	failures   int
	open       bool
	openReason string
	inFlight   bool

	logReason string // last suppression reason logged
	logAt     time.Time
	unlogged  uint64 // suppressions since then
}

type ruleState struct {
	cfg     config.Rule
	targets map[string]*target
}

func newRuleState(r config.Rule) *ruleState {
	return &ruleState{cfg: r, targets: map[string]*target{}}
}

// targetKey is the "per" attribute of ev.
func targetKey(per string, ev signals.Event) string {
	var k string
	switch per {
	case "":
		return ""
	case config.PerComm:
		k = ev.Comm
	case config.PerUnit:
		k = ev.Unit
	case config.PerCgroup:
		k = ev.Cgroup
	case config.PerPod:
		k = ev.PodUID
	case config.PerContainer:
		k = ev.ContainerID
	case config.PerDest:
		k = ev.Dest
	}
	if k == "" {
		return unattributed
	}
	return k
}

// target returns the state for key, creating it if needed. The number of
// targets is bounded: process names and destinations are not under the
// operator's control.
func (rs *ruleState) target(key string, now time.Time) *target {
	if t, ok := rs.targets[key]; ok {
		return t
	}
	if len(rs.targets) >= maxTargets && !rs.evict(now) {
		key = overflow
		if t, ok := rs.targets[key]; ok {
			return t
		}
	}
	t := &target{lastEvent: now}
	rs.targets[key] = t
	return t
}

// evictBatch targets are forgotten at a time, so a stream of new ones does not
// pay for a full scan each.
const evictBatch = 64

// evict forgets the targets that have been quiet the longest, among those
// with nothing worth remembering: no open breaker, failure, running action,
// cooldown or budget used.
func (rs *ruleState) evict(now time.Time) bool {
	var idle []string
	for k, t := range rs.targets {
		t.pruneActions(now)
		if k == "" || k == overflow || t.open || t.inFlight || t.failures > 0 || len(t.actions) > 0 ||
			now.Sub(t.lastAction) < rs.cfg.Cooldown {
			continue
		}
		idle = append(idle, k)
	}
	sort.Slice(idle, func(i, j int) bool { return rs.targets[idle[i]].lastEvent.Before(rs.targets[idle[j]].lastEvent) })
	for _, k := range idle[:min(len(idle), evictBatch)] {
		delete(rs.targets, k)
	}
	return len(idle) > 0
}

// ruleOpen reports whether the rule as a whole is off. That happens when its
// breaker opened before the rule got a "per" setting.
func (rs *ruleState) ruleOpen() bool {
	t, ok := rs.targets[""]
	return ok && t.open
}

func (rs *ruleState) anyOpen() bool {
	for _, t := range rs.targets {
		if t.open {
			return true
		}
	}
	return false
}

// keys returns the target names in order.
func (rs *ruleState) keys() []string {
	out := make([]string, 0, len(rs.targets))
	for k := range rs.targets {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// collapse folds every target into the rule-wide one, keeping the most
// restrictive state. It is used when "per" changes, so that editing a rule
// never re-arms a breaker.
func (rs *ruleState) collapse() {
	if len(rs.targets) == 0 {
		return
	}
	all := &target{}
	for _, k := range rs.keys() {
		t := rs.targets[k]
		all.actions = append(all.actions, t.actions...)
		all.failures = max(all.failures, t.failures)
		if t.lastAction.After(all.lastAction) {
			all.lastAction = t.lastAction
		}
		if t.lastEvent.After(all.lastEvent) {
			all.lastEvent = t.lastEvent
		}
		if t.open && !all.open {
			all.open, all.openReason = true, t.openReason
		}
	}
	sort.Slice(all.actions, func(i, j int) bool { return all.actions[i].Before(all.actions[j]) })
	rs.targets = map[string]*target{"": all}
}

func (t *target) add(now time.Time, n uint64, window time.Duration) {
	t.lastEvent = now
	t.total += n
	if last := len(t.window) - 1; last >= 0 {
		if d := now.Sub(t.window[last].at); d >= 0 && d < window/windowSlots {
			t.window[last].n += n
			return
		}
	}
	t.window = append(t.window, sample{at: now, n: n})
}

func (t *target) sum(now time.Time, window time.Duration) uint64 {
	cut := now.Add(-window)
	i := 0
	for i < len(t.window) && !t.window[i].at.After(cut) {
		t.total -= t.window[i].n
		i++
	}
	t.window = t.window[i:]
	return t.total
}

func (t *target) clearWindow() { t.window, t.total = nil, 0 }

func (t *target) pruneActions(now time.Time) { t.actions = pruneHour(t.actions, now) }

func pruneHour(ts []time.Time, now time.Time) []time.Time {
	cut := now.Add(-time.Hour)
	i := 0
	for i < len(ts) && !ts[i].After(cut) {
		i++
	}
	return ts[i:]
}

// blocked returns why a triggered rule may not act now, or "".
func (t *target) blocked(now time.Time, r config.Rule) string {
	if t.open {
		return "circuit_open"
	}
	if t.inFlight {
		return "in_flight"
	}
	if !t.lastAction.IsZero() && now.Sub(t.lastAction) < r.Cooldown {
		return "cooldown"
	}
	t.pruneActions(now)
	if len(t.actions) >= r.MaxPerHour {
		return "budget_exhausted"
	}
	return ""
}

// logSuppressed reports whether a suppression should be logged now, and how
// many were not logged since the last one that was.
func (t *target) logSuppressed(now time.Time, reason string) (bool, uint64) {
	if reason == t.logReason && now.Sub(t.logAt) < suppressLogEvery {
		t.unlogged++
		return false, 0
	}
	n := t.unlogged
	t.logReason, t.logAt, t.unlogged = reason, now, 0
	return true, n
}
