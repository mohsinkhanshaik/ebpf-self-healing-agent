package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/engine"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/metrics"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

type failingActuator struct{}

func (failingActuator) Execute(context.Context, config.Rule, signals.Event) error {
	return errors.New("boom")
}

func newTestEngine(t *testing.T) *engine.Engine {
	t.Helper()
	return engine.New([]config.Rule{{
		Name: "api", Signal: signals.OOMKill, Threshold: 1, Window: time.Minute,
		Cooldown: time.Second, MaxPerHour: 10, MaxFailures: 1,
		Action: config.Action{Type: config.ActionExec, Command: []string{"true"}},
	}}, engine.Options{
		Actuator: failingActuator{},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:  metrics.New(),
	})
}

func do(t *testing.T, h http.Handler, method, path, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPIAuthAndEndpoints(t *testing.T) {
	eng := newTestEngine(t)
	eng.Handle(context.Background(), signals.Event{Kind: signals.OOMKill, PID: 1})
	eng.Wait()

	reloads := 0
	mux := newMux(metrics.New(), eng, func() string { return "s3cret" }, func() error { reloads++; return nil })

	if rec := do(t, mux, "GET", "/healthz", ""); rec.Code != 200 {
		t.Fatalf("healthz = %d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/rules/api/reset", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("reset without token = %d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/rules/api/reset", "Bearer wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("reset with wrong token = %d", rec.Code)
	}
	if !eng.Status()[0].CircuitOpen {
		t.Fatal("unauthorized request changed state")
	}
	if rec := do(t, mux, "POST", "/rules/api/reset", "Bearer s3cret"); rec.Code != 200 {
		t.Fatalf("reset = %d %s", rec.Code, rec.Body)
	}
	if eng.Status()[0].CircuitOpen {
		t.Fatal("reset did not close the circuit")
	}
	if rec := do(t, mux, "POST", "/rules/nope/reset", "Bearer s3cret"); rec.Code != 404 {
		t.Fatalf("unknown rule = %d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/reload", "Bearer s3cret"); rec.Code != 200 || reloads != 1 {
		t.Fatalf("reload = %d, reloads = %d", rec.Code, reloads)
	}

	rec := do(t, mux, "GET", "/incidents?limit=1", "")
	var inc []engine.Incident
	if err := json.Unmarshal(rec.Body.Bytes(), &inc); err != nil || len(inc) != 1 || inc[0].Outcome != engine.OutcomeEscalated {
		t.Fatalf("incidents = %s (%v)", rec.Body, err)
	}
	if rec := do(t, mux, "GET", "/incidents?limit=-1", ""); rec.Code != 400 {
		t.Fatalf("bad limit = %d", rec.Code)
	}
}

func TestAPIWithoutTokenStaysOpen(t *testing.T) {
	eng := newTestEngine(t)
	mux := newMux(metrics.New(), eng, func() string { return "" }, nil)
	if rec := do(t, mux, "POST", "/rules/api/reset", ""); rec.Code != 200 {
		t.Fatalf("reset = %d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/reload", ""); rec.Code == 200 {
		t.Fatal("reload should not exist without a reload function")
	}
}

func TestReloadErrorIsReported(t *testing.T) {
	mux := newMux(metrics.New(), newTestEngine(t), nil, func() error { return errors.New("bad yaml") })
	rec := do(t, mux, "POST", "/reload", "")
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "bad yaml") {
		t.Fatalf("reload = %d %s", rec.Code, rec.Body)
	}
}
