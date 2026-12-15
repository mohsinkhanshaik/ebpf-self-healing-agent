package probe

import (
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func TestOOMTrackerExitSettlesMark(t *testing.T) {
	tr := newOOMTracker(2 * time.Second)
	now := time.Unix(1000, 0)
	tr.mark(42, signals.Event{Kind: signals.OOMKill, PID: 42}, now)
	tr.exited(42)
	if got := tr.expired(now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("settled mark reported again: %+v", got)
	}
}

func TestOOMTrackerFallbackAfterGrace(t *testing.T) {
	tr := newOOMTracker(2 * time.Second)
	now := time.Unix(1000, 0)
	tr.mark(7, signals.Event{Kind: signals.OOMKill, PID: 7, Comm: "b"}, now.Add(time.Second))
	tr.mark(5, signals.Event{Kind: signals.OOMKill, PID: 5, Comm: "a"}, now)

	if got := tr.expired(now.Add(time.Second)); len(got) != 0 {
		t.Fatalf("reported before the grace period: %+v", got)
	}
	got := tr.expired(now.Add(3 * time.Second))
	if len(got) != 2 || got[0].PID != 5 || got[1].PID != 7 {
		t.Fatalf("want both marks, oldest first; got %+v", got)
	}
	if again := tr.expired(now.Add(time.Hour)); len(again) != 0 {
		t.Fatalf("fallback reported twice: %+v", again)
	}
}
