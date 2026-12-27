package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseDefaults(t *testing.T) {
	c, err := Parse([]byte(`
node_name: node-a
rules:
  - name: api-oom
    signal: oom_kill
    match: {comm: api-server}
    action: {type: restart_systemd, unit: api.service}
    verify: {http_get: "http://127.0.0.1:8080/healthz"}
`))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Rules[0]
	if r.Threshold != 1 || r.Window != time.Minute || r.Cooldown != time.Minute || r.MaxPerHour != 6 || r.MaxFailures != 3 {
		t.Fatalf("defaults not applied: %+v", r)
	}
	if r.Verify.Timeout != 5*time.Second || r.Verify.Retries != 5 {
		t.Fatalf("verify defaults not applied: %+v", r.Verify)
	}
	if c.MetricsAddr != ":9464" || c.RetransmitPoll != time.Second {
		t.Fatalf("global defaults not applied: %+v", c)
	}
}

func TestValidateErrors(t *testing.T) {
	_, err := Parse([]byte(`
rules:
  - name: a
    signal: disk_full
    action: {type: restart_systemd}
  - name: a
    signal: process_exit
    action: {type: teleport}
  - name: c
    signal: tcp_retransmit
    match: {dest: "not-an-addr"}
    action: {type: kill_process}
`))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{
		`unknown signal "disk_full"`,
		"restart_systemd needs action.unit",
		"duplicate name",
		"process_exit rules need match.comm",
		`unknown action.type "teleport"`,
		"match.dest must be ip:port",
		"kill_process needs a PID",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error %q in:\n%v", want, err)
		}
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	_, err := Parse([]byte(`
rules:
  - name: a
    signal: oom_kill
    treshold: 3
    action: {type: cordon_node}
`))
	if err == nil || !strings.Contains(err.Error(), "treshold") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	b, err := os.ReadFile("../../examples/healerd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatalf("examples/healerd.yaml: %v", err)
	}
	if got := c.WatchedComms(); len(got) == 0 {
		t.Fatal("example should watch at least one process")
	}
}

func TestAttributionAndNewOptions(t *testing.T) {
	t.Setenv("HEALERD_CGROUP_ROOT", "")
	c, err := Parse([]byte(`
state_file: /var/lib/healerd/state.json
rules:
  - name: any-service-crash
    signal: crash_signal
    match: {cgroup: "/system.slice/*.service", signals: [11]}
    action: {type: restart_systemd, unit: "${UNIT}"}
  - name: pod-oom
    signal: oom_kill
    match: {cgroup: "/kubepods.slice/**"}
    action: {type: delete_pod}
  - name: db-v6
    signal: tcp_retransmit
    match: {dest: "[2001:db8::5]:5432"}
    threshold: 100
    action: {type: webhook, url: "http://hooks.example/${RULE}"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.CgroupRoot != "/sys/fs/cgroup" || c.HistorySize != 200 || c.StateFile == "" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestAttributionValidation(t *testing.T) {
	_, err := Parse([]byte(`
rules:
  - name: a
    signal: tcp_retransmit
    match: {unit: api.service}
    action: {type: delete_pod}
  - name: b
    signal: tcp_retransmit
    action: {type: exec, command: ["echo", "${POD_UID}"]}
  - name: c
    signal: oom_kill
    match: {cgroup: "/a/**"}
    action: {type: cordon_node}
`))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{
		"carry no process, so match.comm/cgroup/unit cannot apply",
		"delete_pod needs a pod",
		"${POD_UID} would be empty",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error %q in:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "rule 2") {
		t.Errorf("rule c is valid but was rejected:\n%v", err)
	}
}

func TestAPIToken(t *testing.T) {
	t.Setenv("HEALERD_API_TOKEN", " from-env \n")
	c := &Config{}
	if tok, err := c.APIToken(); err != nil || tok != "from-env" {
		t.Fatalf("env token = %q, %v", tok, err)
	}
	f := t.TempDir() + "/token"
	if err := os.WriteFile(f, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.APITokenFile = f
	if tok, err := c.APIToken(); err != nil || tok != "s3cret" {
		t.Fatalf("file token = %q, %v", tok, err)
	}
	if err := os.WriteFile(f, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.APIToken(); err == nil {
		t.Fatal("empty token file should be an error")
	}
}

func TestParseBytes(t *testing.T) {
	for in, want := range map[string]uint64{
		"1048576": 1 << 20, "512M": 512 << 20, "512Mi": 512 << 20, "2G": 2 << 30,
		"1.5G": 3 << 29, "64k": 64 << 10, "1GB": 1 << 30, " 3 M ": 3 << 20, "100B": 100,
	} {
		got, err := ParseBytes(in)
		if err != nil || got != want {
			t.Errorf("ParseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "M", "-1G", "0", "abc", "1X", "1e30T", "NaN"} {
		if _, err := ParseBytes(in); err == nil {
			t.Errorf("ParseBytes(%q) accepted", in)
		}
	}
}

func TestRaiseMemoryValidation(t *testing.T) {
	ok := `rules:
  - name: grow
    signal: oom_kill
    match: { unit: "api.service" }
    action: { type: raise_memory, max_memory: 2G }
`
	c, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if c.Rules[0].Action.Factor != DefaultMemoryFactor {
		t.Errorf("factor default = %g", c.Rules[0].Action.Factor)
	}

	for name, rule := range map[string]string{
		"no max":     `{ signal: oom_kill, action: { type: raise_memory } }`,
		"bad max":    `{ signal: oom_kill, action: { type: raise_memory, max_memory: lots } }`,
		"factor<=1":  `{ signal: oom_kill, action: { type: raise_memory, max_memory: 1G, factor: 0.5 } }`,
		"factor>10":  `{ signal: oom_kill, action: { type: raise_memory, max_memory: 1G, factor: 11 } }`,
		"retransmit": `{ signal: tcp_retransmit, action: { type: raise_memory, max_memory: 1G } }`,
	} {
		y := "rules:\n  - " + strings.Replace(rule, "{ ", "{ name: r, ", 1) + "\n"
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPerAndLimitsValidation(t *testing.T) {
	const head = "rules:\n  - {name: a, action: {type: exec, command: [x]}, "
	for _, good := range []string{
		head + "signal: process_crash, per: unit}",
		head + "signal: oom_kill, per: pod}\nmax_actions_per_hour: 20\nshutdown_grace: 5s",
		head + "signal: tcp_retransmit, per: dest}",
		"rules:\n  - {name: a, signal: oom_kill, action: {type: webhook, timeout: 5s, url: \"https://${NODE}:9000/${COMM}\"}}",
	} {
		if _, err := Parse([]byte(good)); err != nil {
			t.Errorf("%s\n%v", good, err)
		}
	}
	for _, bad := range []string{
		head + "signal: oom_kill, per: host}",
		head + "signal: oom_kill, per: dest}",
		head + "signal: tcp_retransmit, per: unit}",
		head + "signal: oom_kill, window: -1m}",
		head + "signal: oom_kill, cooldown: -1s}",
		head + "signal: oom_kill, max_per_hour: -1}",
		head + "signal: oom_kill}\nmax_actions_per_hour: -1",
		head + "signal: oom_kill, escalate: {webhook: hooks.slack.com/x}}",
		head + "signal: oom_kill, verify: {http_get: \"127.0.0.1:8080/healthz\"}}",
		head + "signal: oom_kill, verify: {http_get: \"http://h/\", retries: -1}}",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	// Webhook URLs are credentials; errors end up in logs.
	_, err := Parse([]byte(head + "signal: oom_kill, escalate: {webhook: \"htps://hooks/SECRET\"}}"))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("err = %v", err)
	}
	if n, err := ParseBytes("0.0001"); err == nil {
		t.Errorf("ParseBytes(0.0001) = %d", n)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("rules:\n  - {name: a, signal: oom_kill, per: unit, action: {type: raise_memory, max_memory: 1G}}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := Parse(b); err == nil {
			c.WatchedComms()
		}
	})
}

func FuzzParseBytes(f *testing.F) {
	f.Add("1.5Gi")
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := ParseBytes(s); err == nil && n == 0 {
			t.Fatalf("ParseBytes(%q) = 0", s)
		}
	})
}
