package actions

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

func recordingRunner() (*Runner, *[]string) {
	var got []string
	r := NewRunner("node-7")
	r.run = func(_ context.Context, _ []string, name string, args ...string) error {
		got = append(got, name+" "+strings.Join(args, " "))
		return nil
	}
	return r, &got
}

func TestCommandActions(t *testing.T) {
	r, got := recordingRunner()
	ev := signals.Event{Kind: signals.OOMKill, PID: 1234, Comm: "api"}
	ctx := context.Background()

	_ = r.Execute(ctx, config.Rule{Name: "a", Action: config.Action{Type: config.ActionRestartSystemd, Unit: "api.service"}}, ev)
	_ = r.Execute(ctx, config.Rule{Name: "b", Action: config.Action{Type: config.ActionExec,
		Command: []string{"/usr/local/bin/dump", "--pid=${PID}", "--comm=${COMM}", "--rule=${RULE}", "--node=${NODE}"}}}, ev)
	_ = r.Execute(ctx, config.Rule{Name: "c", Action: config.Action{Type: config.ActionCordonNode}}, ev)

	want := []string{
		"systemctl restart api.service",
		"/usr/local/bin/dump --pid=1234 --comm=api --rule=b --node=node-7",
		"kubectl cordon node-7",
	}
	if strings.Join(*got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(*got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyRetriesUntilHealthy(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	r := NewRunner("n")
	err := r.Verify(context.Background(), config.Verify{HTTPGet: srv.URL, Timeout: time.Second, Retries: 5, Interval: time.Millisecond})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
}

func TestVerifyGivesUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	r := NewRunner("n")
	err := r.Verify(context.Background(), config.Verify{HTTPGet: srv.URL, Timeout: time.Second, Retries: 2, Interval: time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "unhealthy after 2 checks") {
		t.Fatalf("err = %v", err)
	}
}

func TestEscalationPayload(t *testing.T) {
	var body payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewDecoder(req.Body).Decode(&body)
	}))
	defer srv.Close()

	r := NewRunner("node-7")
	rule := config.Rule{Name: "api-oom", Escalate: &config.Escalate{Webhook: srv.URL}}
	ev := signals.Event{Kind: signals.OOMKill, PID: 9, Comm: "api"}
	if err := r.Escalate(context.Background(), rule, "3 consecutive remediations failed", ev); err != nil {
		t.Fatal(err)
	}
	if body.Type != "escalation" || body.Node != "node-7" || body.Event.PID != 9 ||
		!strings.Contains(body.Text, "3 consecutive remediations failed") {
		t.Fatalf("payload = %+v", body)
	}
}

func TestAttributionVariablesAndUnitGuard(t *testing.T) {
	r, got := recordingRunner()
	ev := signals.Event{Kind: signals.CrashSignal, PID: 7, Cgroup: "/system.slice/api.service", Unit: "api.service",
		PodUID: "uid-1", ContainerID: "c1"}
	ctx := context.Background()
	if err := r.Execute(ctx, config.Rule{Name: "x", Action: config.Action{Type: config.ActionRestartSystemd, Unit: "${UNIT}"}}, ev); err != nil {
		t.Fatal(err)
	}
	_ = r.Execute(ctx, config.Rule{Name: "y", Action: config.Action{Type: config.ActionExec,
		Command: []string{"diag", "${CGROUP}", "${POD_UID}", "${CONTAINER_ID}"}}}, ev)
	want := "systemctl restart api.service\ndiag /system.slice/api.service uid-1 c1"
	if strings.Join(*got, "\n") != want {
		t.Fatalf("got:\n%s", strings.Join(*got, "\n"))
	}

	// An unattributed event must not run "systemctl restart ''" or ".service".
	for _, tmpl := range []string{"${UNIT}", "${UNIT}.service"} {
		err := r.Execute(ctx, config.Rule{Action: config.Action{Type: config.ActionRestartSystemd, Unit: tmpl}}, signals.Event{})
		if err == nil || !strings.Contains(err.Error(), "no systemd unit") {
			t.Fatalf("%s: err = %v", tmpl, err)
		}
	}
	if len(*got) != 2 {
		t.Fatalf("unexpected commands: %v", *got)
	}
}

func TestDeletePod(t *testing.T) {
	r, got := recordingRunner()
	var query string
	r.output = func(_ context.Context, name string, args ...string) ([]byte, error) {
		query = name + " " + strings.Join(args, " ")
		return []byte(`{"items":[
			{"metadata":{"name":"web-1","namespace":"shop","uid":"aaa"}},
			{"metadata":{"name":"api-7","namespace":"prod","uid":"bbb"}}]}`), nil
	}
	ctx := context.Background()
	rule := config.Rule{Name: "p", Action: config.Action{Type: config.ActionDeletePod}}
	if err := r.Execute(ctx, rule, signals.Event{PodUID: "bbb"}); err != nil {
		t.Fatal(err)
	}
	if query != "kubectl get pods --all-namespaces --field-selector spec.nodeName=node-7 -o json" {
		t.Fatalf("query = %q", query)
	}
	if strings.Join(*got, "\n") != "kubectl delete pod --namespace prod api-7 --wait=false" {
		t.Fatalf("got %v", *got)
	}
	if err := r.Execute(ctx, rule, signals.Event{PodUID: "zzz"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing pod: err = %v", err)
	}
	if err := r.Execute(ctx, rule, signals.Event{}); err == nil || !strings.Contains(err.Error(), "not attributed") {
		t.Fatalf("no pod: err = %v", err)
	}
}

func TestEscalationRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	r := NewRunner("n")
	r.EscalateBackoff = time.Millisecond
	rule := config.Rule{Name: "a", Escalate: &config.Escalate{Webhook: srv.URL}}
	if err := r.Escalate(context.Background(), rule, "why", signals.Event{}); err != nil {
		t.Fatalf("should succeed on the third attempt: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestEscalationDoesNotRetryClientErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	r := NewRunner("n")
	r.EscalateBackoff = time.Millisecond
	rule := config.Rule{Name: "a", Escalate: &config.Escalate{Webhook: srv.URL}}
	err := r.Escalate(context.Background(), rule, "why", signals.Event{})
	if err == nil || !strings.Contains(err.Error(), "404") || calls.Load() != 1 {
		t.Fatalf("err = %v, calls = %d", err, calls.Load())
	}
}
