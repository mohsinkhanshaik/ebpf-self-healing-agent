package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func memRunner(t *testing.T, cgroup, limit string) (*Runner, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "cgroup")
	dir := filepath.Join(root, filepath.FromSlash(cgroup))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "memory.max")
	if err := os.WriteFile(file, []byte(limit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRunner("node-1")
	r.CgroupRoot = root
	return r, file
}

func raise(r *Runner, cgroup string, factor float64, max string) error {
	rule := config.Rule{Name: "grow", Action: config.Action{Type: config.ActionRaiseMemory, Factor: factor, MaxMemory: max}}
	return r.Execute(context.Background(), rule, signals.Event{Kind: signals.OOMKill, Cgroup: cgroup})
}

func readLimit(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestRaiseMemory(t *testing.T) {
	r, file := memRunner(t, "system.slice/api.service", "104857600") // 100M
	if err := raise(r, "/system.slice/api.service", 1.5, "1G"); err != nil {
		t.Fatal(err)
	}
	if got := readLimit(t, file); got != "157286400" { // 150M
		t.Fatalf("memory.max = %s, want 157286400", got)
	}
	// Capped at max_memory...
	if err := raise(r, "/system.slice/api.service", 2, "200M"); err != nil {
		t.Fatal(err)
	}
	if got := readLimit(t, file); got != "209715200" {
		t.Fatalf("memory.max = %s, want the 200M cap", got)
	}
	// ...and at the cap it fails, so the breaker trips and a human is paged.
	if err := raise(r, "/system.slice/api.service", 2, "200M"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("want an at-cap error, got %v", err)
	}
}

func TestRaiseMemoryRefusals(t *testing.T) {
	r, _ := memRunner(t, "a.service", "max")
	if err := raise(r, "/a.service", 1.5, "1G"); err == nil || !strings.Contains(err.Error(), "no memory limit") {
		t.Errorf("unlimited cgroup: %v", err)
	}
	if err := raise(r, "", 1.5, "1G"); err == nil {
		t.Error("event without a cgroup accepted")
	}
	// A crafted cgroup path cannot climb out of the cgroup root.
	outside := filepath.Join(filepath.Dir(r.CgroupRoot), "memory.max")
	_ = os.WriteFile(outside, []byte("1000\n"), 0o644)
	defer os.Remove(outside)
	if err := raise(r, "/../..", 2, "1G"); err == nil {
		t.Error("path escaping the cgroup root accepted")
	}
	if b, _ := os.ReadFile(outside); strings.TrimSpace(string(b)) != "1000" {
		t.Error("file outside the cgroup root was modified")
	}
}
