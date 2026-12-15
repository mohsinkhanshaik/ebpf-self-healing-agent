// Package actions implements remediations, health verification and
// escalation for the engine.
package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// Runner executes actions on this node. It implements engine.Actuator,
// engine.Verifier and engine.Escalator.
type Runner struct {
	NodeName string
	HTTP     *http.Client
	// CgroupRoot is the cgroup v2 mount raise_memory writes to.
	CgroupRoot string

	// EscalateAttempts is how many times an escalation webhook is tried
	// before giving up; EscalateBackoff is the first retry delay (doubling).
	EscalateAttempts int
	EscalateBackoff  time.Duration

	// run executes a command; output executes one and returns its stdout.
	// Both are replaced in tests.
	run    func(ctx context.Context, name string, args ...string) error
	output func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NewRunner returns a Runner that shells out to real binaries.
func NewRunner(node string) *Runner {
	return &Runner{
		NodeName:         node,
		HTTP:             &http.Client{Timeout: 10 * time.Second},
		EscalateAttempts: 3,
		EscalateBackoff:  time.Second,
		run:              runCommand,
		output:           commandOutput,
	}
}

func commandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 512 {
			msg = msg[:512] + "..."
		}
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return out, nil
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 512 {
			msg = msg[:512] + "..."
		}
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return nil
}

// Execute runs the rule's action for ev.
func (r *Runner) Execute(ctx context.Context, rule config.Rule, ev signals.Event) error {
	a := rule.Action
	switch a.Type {
	case config.ActionRestartSystemd:
		unit := r.expand(a.Unit, rule, ev)
		if unit == "" || strings.HasPrefix(unit, ".") {
			return fmt.Errorf("no systemd unit to restart (the event was not attributed to one; unit template %q)", a.Unit)
		}
		return r.run(ctx, "systemctl", "restart", unit)
	case config.ActionKillProcess:
		if ev.PID == 0 {
			return errors.New("event has no PID")
		}
		return killPID(int(ev.PID), a.Signal)
	case config.ActionExec:
		args := make([]string, len(a.Command))
		for i, s := range a.Command {
			args[i] = r.expand(s, rule, ev)
		}
		return r.run(ctx, args[0], args[1:]...)
	case config.ActionCordonNode:
		return r.run(ctx, "kubectl", "cordon", r.NodeName)
	case config.ActionDeletePod:
		return r.deletePod(ctx, ev)
	case config.ActionRaiseMemory:
		return r.raiseMemory(a, ev)
	case config.ActionWebhook:
		return r.post(ctx, r.expand(a.URL, rule, ev), r.payload(rule, ev, "remediation", ""))
	}
	return fmt.Errorf("unknown action %q", a.Type)
}

// expand replaces ${PID}, ${COMM}, ${DEST}, ${SIGNAL}, ${NODE}, ${RULE},
// ${CGROUP}, ${UNIT}, ${POD_UID} and ${CONTAINER_ID}.
func (r *Runner) expand(s string, rule config.Rule, ev signals.Event) string {
	return strings.NewReplacer(
		"${PID}", strconv.FormatUint(uint64(ev.PID), 10),
		"${COMM}", ev.Comm,
		"${DEST}", ev.Dest,
		"${SIGNAL}", strconv.Itoa(ev.Signal),
		"${NODE}", r.NodeName,
		"${RULE}", rule.Name,
		"${CGROUP}", ev.Cgroup,
		"${UNIT}", ev.Unit,
		"${POD_UID}", ev.PodUID,
		"${CONTAINER_ID}", ev.ContainerID,
	).Replace(s)
}

// deletePod deletes the pod that owns the event's process, so its controller
// (Deployment, StatefulSet...) replaces it. The pod is found by UID among the
// pods scheduled on this node, which keeps the RBAC needs to list + delete.
func (r *Runner) deletePod(ctx context.Context, ev signals.Event) error {
	if ev.PodUID == "" {
		return errors.New("event is not attributed to a Kubernetes pod")
	}
	out, err := r.output(ctx, "kubectl", "get", "pods", "--all-namespaces",
		"--field-selector", "spec.nodeName="+r.NodeName, "-o", "json")
	if err != nil {
		return err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
				UID       string `json:"uid"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return fmt.Errorf("decode pod list: %w", err)
	}
	for _, p := range list.Items {
		if p.Metadata.UID == ev.PodUID {
			// --wait=false: the action timeout should cover the API call, not graceful shutdown.
			return r.run(ctx, "kubectl", "delete", "pod", "--namespace", p.Metadata.Namespace,
				p.Metadata.Name, "--wait=false")
		}
	}
	return fmt.Errorf("pod %s not found on node %s (already gone?)", ev.PodUID, r.NodeName)
}

// Verify polls an HTTP endpoint until it returns 2xx or retries run out.
func (r *Runner) Verify(ctx context.Context, v config.Verify) error {
	if err := sleep(ctx, v.InitialDelay); err != nil {
		return err
	}
	var last error
	for i := 0; i < v.Retries; i++ {
		if i > 0 {
			if err := sleep(ctx, v.Interval); err != nil {
				return err
			}
		}
		last = r.probe(ctx, v)
		if last == nil {
			return nil
		}
	}
	return fmt.Errorf("unhealthy after %d checks: %w", v.Retries, last)
}

func (r *Runner) probe(ctx context.Context, v config.Verify) error {
	ctx, cancel := context.WithTimeout(ctx, v.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.HTTPGet, nil)
	if err != nil {
		return err
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("GET %s: %s", v.HTTPGet, resp.Status)
	}
	return nil
}

// Escalate posts to the rule's escalation webhook. The payload includes a
// "text" field so Slack and similar incoming webhooks render it directly.
func (r *Runner) Escalate(ctx context.Context, rule config.Rule, reason string, ev signals.Event) error {
	if rule.Escalate == nil {
		return nil
	}
	// Paging is the last line of defence, so a transient network error, a
	// 5xx or a 429 from the webhook is retried with backoff. Other 4xx
	// responses are configuration errors and are not retried.
	body := r.payload(rule, ev, "escalation", reason)
	attempts := max(r.EscalateAttempts, 1)
	delay := r.EscalateBackoff
	var err error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			if serr := sleep(ctx, delay); serr != nil {
				return fmt.Errorf("%w (gave up: %v)", err, serr)
			}
			delay *= 2
		}
		err = r.post(ctx, rule.Escalate.Webhook, body)
		var he *httpError
		if err == nil || (errors.As(err, &he) && he.code < 500 && he.code != http.StatusTooManyRequests) {
			return err
		}
	}
	return fmt.Errorf("after %d attempts: %w", attempts, err)
}

type httpError struct {
	method, url, status string
	code                int
}

func (e *httpError) Error() string { return e.method + " " + e.url + ": " + e.status }

type payload struct {
	Type   string        `json:"type"`
	Text   string        `json:"text"`
	Rule   string        `json:"rule"`
	Node   string        `json:"node"`
	Reason string        `json:"reason,omitempty"`
	Event  signals.Event `json:"event"`
	Time   time.Time     `json:"time"`
}

func (r *Runner) payload(rule config.Rule, ev signals.Event, typ, reason string) payload {
	text := fmt.Sprintf("[healerd] %s on %s: rule %q (%s)", typ, r.NodeName, rule.Name, ev.Kind)
	if reason != "" {
		text += ": " + reason
	}
	return payload{Type: typ, Text: text, Rule: rule.Name, Node: r.NodeName, Reason: reason, Event: ev, Time: time.Now().UTC()}
}

func (r *Runner) post(ctx context.Context, url string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode > 299 {
		return &httpError{method: "POST", url: url, status: resp.Status, code: resp.StatusCode}
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
