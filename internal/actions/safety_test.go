//go:build linux

package actions

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func execRule(command ...string) config.Rule {
	return config.Rule{Name: "r", Action: config.Action{Type: config.ActionExec, Command: command}}
}

// Values chosen by the process owner must not run as code.
func TestShellInjectionThroughNames(t *testing.T) {
	dir := t.TempDir()
	evil := []string{
		"$(touch pwn)", "`touch pwn`", ";touch pwn", "|touch pwn", "&touch pwn", "\ntouch pwn", "'touch pwn'", "\"touch pwn\"",
		"a\\", "x>pwn", "${IFS}touch",
	}
	for _, tmpl := range []string{"echo ${COMM} ${UNIT} ${CGROUP}", `echo "${COMM}" "${UNIT}" "${CGROUP}"`, "echo '${COMM}' '${UNIT}' '${CGROUP}'"} {
		for _, v := range evil {
			for _, cmd := range [][]string{{"sh", "-c", "cd " + dir + " && " + tmpl}, {"env", "sh", "-ec", "cd " + dir + " && " + tmpl}} {
				ev := signals.Event{Comm: v, Unit: v, Cgroup: "/user.slice/" + v}
				if err := NewRunner("n").Execute(context.Background(), execRule(cmd...), ev); err != nil {
					t.Errorf("%q with %q: %v", tmpl, v, err)
				}
				if left, _ := os.ReadDir(dir); len(left) > 0 {
					t.Fatalf("%q with %q ran as code: %v", tmpl, v, left)
				}
			}
		}
	}
}

func TestCommandValues(t *testing.T) {
	r := NewRunner("n")
	ev := signals.Event{Comm: "Web Content", Unit: "worker@1.service", Cgroup: `/system.slice/system-getty\x2dfoo.slice/a b`}
	// A program that takes plain arguments gets the values as they are.
	if got := r.expandCommand([]string{"/bin/diag", "--comm=${COMM}"}, config.Rule{}, ev); got[1] != "--comm=Web Content" {
		t.Errorf("plain argument = %q", got[1])
	}
	got := r.expandCommand([]string{"sh", "-c", "${COMM}|${UNIT}|${CGROUP}"}, config.Rule{}, ev)[2]
	if want := `Web_Content|worker@1.service|/system.slice/system-getty\x2dfoo.slice/a_b`; got != want {
		t.Errorf("shell argument = %q, want %q", got, want)
	}
	// The raw value is there for scripts that quote properly.
	out := filepath.Join(t.TempDir(), "out")
	if err := r.Execute(context.Background(), execRule("sh", "-c", `printf %s "$HEALERD_COMM" > `+out), signals.Event{Comm: "$(id) x"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "$(id) x" {
		t.Errorf("HEALERD_COMM = %q", b)
	}
	url := r.expandURL("https://h.example/${COMM}/x?u=${UNIT}&r=${RULE}", config.Rule{Name: "r1"}, signals.Event{Comm: "../a?b#c", Unit: "x&r=evil"})
	if want := "https://h.example/..%2Fa%3Fb%23c/x?u=x%26r%3Devil&r=r1"; url != want {
		t.Errorf("url = %q, want %q", url, want)
	}
}

func TestRestartRefusesForeignOrPatternUnits(t *testing.T) {
	var ran []string
	r := NewRunner("n")
	r.run = func(_ context.Context, _ []string, name string, args ...string) error {
		ran = append(ran, strings.Join(append([]string{name}, args...), " "))
		return nil
	}
	restart := func(tmpl string, ev signals.Event) error {
		return r.Execute(context.Background(), config.Rule{Action: config.Action{Type: config.ActionRestartSystemd, Unit: tmpl}}, ev)
	}
	for _, c := range []struct {
		tmpl string
		ev   signals.Event
	}{
		// A user made a cgroup called sshd.service in their own session.
		{"${UNIT}", signals.Event{Unit: "sshd.service", Cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service"}},
		{"${UNIT}", signals.Event{Unit: "sshd.service", Cgroup: "/docker/0123/system.slice/sshd.service"}},
		{"${COMM}.service", signals.Event{Comm: "*"}},
		{"${COMM}.service", signals.Event{Comm: "--now x"}},
		{"${COMM}.service", signals.Event{Comm: ""}},
	} {
		if err := restart(c.tmpl, c.ev); err == nil {
			t.Errorf("%q %+v: ran %v", c.tmpl, c.ev, ran)
		}
	}
	if len(ran) != 0 {
		t.Fatalf("ran %v", ran)
	}
	for _, ev := range []signals.Event{
		{Unit: "api.service", Cgroup: "/system.slice/api.service"},
		{Unit: "worker@1.service", Cgroup: `/system.slice/system-worker.slice/worker@1.service`},
		{Unit: "api.service", Cgroup: "/system.slice/api.service/sub"},
	} {
		if err := restart("${UNIT}", ev); err != nil {
			t.Error(err)
		}
	}
	if err := restart("app-*.service", signals.Event{}); err != nil { // the operator's own pattern
		t.Error(err)
	}
	if len(ran) != 4 {
		t.Fatalf("ran %v", ran)
	}
}

func TestKillChecksIdentity(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer cmd.Process.Kill()
	time.Sleep(50 * time.Millisecond) // let it exec

	if err := killPID(cmd.Process.Pid, 9, "api-server"); err == nil {
		t.Fatal("killed a process with another name (reused PID)")
	}
	select {
	case <-done:
		t.Fatal("the process is dead")
	case <-time.After(100 * time.Millisecond):
	}
	if err := killPID(cmd.Process.Pid, 9, "sleep"); err != nil {
		t.Fatal(err)
	}
	<-done
	if err := killPID(cmd.Process.Pid, 9, "sleep"); err != nil {
		t.Fatalf("a process that is gone is not an error: %v", err)
	}
	for _, pid := range []int{0, 1, -1, os.Getpid()} {
		if killPID(pid, 0, "") == nil {
			t.Errorf("signalled pid %d", pid)
		}
	}
}

// A command that leaves a child behind must not outlive its timeout, and
// must not keep the rule "in flight" for as long as the child lives.
func TestTimeoutKillsTheWholeCommand(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := runCommand(ctx, nil, "sh", "-c", "sleep 60 & echo $! > "+pidFile+"; wait")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
	b, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	for i := 0; i < 50; i++ {
		st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(st), ") Z ") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("child %d survived the timeout", pid)
}

func TestOutputIsBounded(t *testing.T) {
	err := runCommand(context.Background(), nil, "sh", "-c", "head -c 5000000 /dev/zero | tr '\\0' x; exit 3")
	if err == nil || len(err.Error()) > 2*maxOutput {
		t.Fatalf("error of %d bytes", len(err.Error()))
	}
}

func TestRaiseMemoryUnalignedCap(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "x.service")
	_ = os.Mkdir(dir, 0o755)
	page := os.Getpagesize()
	atCap := 100 * page
	file := filepath.Join(dir, "memory.max")
	_ = os.WriteFile(file, []byte(strconv.Itoa(atCap)+"\n"), 0o644)
	r := &Runner{CgroupRoot: root}
	a := config.Action{Type: config.ActionRaiseMemory, Factor: 2, MaxMemory: strconv.Itoa(atCap + page/2)}
	if err := r.raiseMemory(a, signals.Event{Cgroup: "/x.service"}); err == nil {
		t.Fatal("at the page-aligned cap this must fail, or an OOM loop never escalates")
	}
}
