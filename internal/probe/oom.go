package probe

import (
	"sort"
	"sync"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// oomTracker pairs the OOM killer's choice of victim (mark_victim) with the
// victim's exit. The exit is reported by the kernel with the victim's name
// and cgroup read in its own context; if it never arrives (the exit hook did
// not attach, or the ring buffer dropped it), the mark is reported after a
// grace period with what /proc said at mark time, as healerd always did.
type oomTracker struct {
	mu      sync.Mutex
	grace   time.Duration
	pending map[uint32]oomMark
}

type oomMark struct {
	at time.Time
	ev signals.Event
}

func newOOMTracker(grace time.Duration) *oomTracker {
	return &oomTracker{grace: grace, pending: map[uint32]oomMark{}}
}

// mark records that thread tid was chosen; fallback is reported if its exit
// is not seen within the grace period.
func (t *oomTracker) mark(tid uint32, fallback signals.Event, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending[tid] = oomMark{at: now, ev: fallback}
}

// exited is called when the kernel reports the victim's exit; the mark is
// settled and must not be reported again.
func (t *oomTracker) exited(tid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, tid)
}

// expired returns (and forgets) the marks older than the grace period,
// oldest first.
func (t *oomTracker) expired(now time.Time) []signals.Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []oomMark
	for tid, m := range t.pending {
		if now.Sub(m.at) >= t.grace {
			out = append(out, m)
			delete(t.pending, tid)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	evs := make([]signals.Event, len(out))
	for i, m := range out {
		evs[i] = m.ev
	}
	return evs
}
