package actions

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// raiseMemory multiplies the memory.max of the event's cgroup by the rule's
// factor, capped at max_memory. It fails (so the engine counts a failure and
// eventually escalates) when there is no cgroup, no limit to raise, or the
// limit is already at the cap: an OOM loop at the cap needs a human.
func (r *Runner) raiseMemory(a config.Action, ev signals.Event) error {
	if ev.Cgroup == "" {
		return errors.New("event is not attributed to a cgroup")
	}
	limit, err := a.MaxMemoryBytes()
	if err != nil {
		return err
	}
	// The kernel rounds memory.max down to a page. An unaligned cap would
	// never be reached: every OOM would "raise" the limit to what it is.
	pageSize := uint64(os.Getpagesize())
	limit = limit / pageSize * pageSize
	factor := a.Factor
	if factor <= 1 {
		factor = config.DefaultMemoryFactor
	}
	root := r.CgroupRoot
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	// path.Clean on an absolute path cannot climb above "/".
	file := filepath.Join(root, filepath.FromSlash(path.Clean("/"+ev.Cgroup)), "memory.max")

	b, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("read memory limit: %w", err)
	}
	s := strings.TrimSpace(string(b))
	if s == "max" {
		return fmt.Errorf("%s has no memory limit to raise", ev.Cgroup)
	}
	cur, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fmt.Errorf("parse %s: %w", file, err)
	}
	if cur >= limit {
		return fmt.Errorf("%s memory.max is %d, already at or above max_memory (%d)", ev.Cgroup, cur, limit)
	}
	next := uint64(float64(cur) * factor)
	next = (next + pageSize - 1) / pageSize * pageSize
	if next > limit || next <= cur {
		next = limit
	}
	if err := os.WriteFile(file, []byte(strconv.FormatUint(next, 10)), 0); err != nil {
		return fmt.Errorf("raise memory limit: %w", err)
	}
	if b, err := os.ReadFile(file); err == nil && strings.TrimSpace(string(b)) == s {
		return fmt.Errorf("%s memory.max is still %d after raising it to %d", ev.Cgroup, cur, next)
	}
	return nil
}
