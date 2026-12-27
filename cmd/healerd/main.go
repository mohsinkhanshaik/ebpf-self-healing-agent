// Command healerd watches kernel signals with eBPF and runs guarded
// remediations.
//
//	sudo healerd -config /etc/healerd/healerd.yaml
//	healerd -config examples/healerd.yaml -replay examples/incident.jsonl -dry-run
//	healerd -config /etc/healerd/healerd.yaml -check
//
// Send SIGHUP (or POST /reload) to reload the policy without losing breaker
// state.
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/actions"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/cgroups"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/engine"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/metrics"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/probe"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	cfgPath := flag.String("config", "/etc/healerd/healerd.yaml", "path to the policy file")
	dryRun := flag.Bool("dry-run", false, "log decisions without acting (overrides the config)")
	replay := flag.String("replay", "", "feed events from a JSON-lines file instead of the kernel")
	check := flag.Bool("check", false, "validate the config and exit (0 = valid)")
	logLevel := flag.String("log-level", "info", "log level: debug, info, warn or error")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return 0
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "invalid -log-level %q\n", *logLevel)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("invalid config", "path", *cfgPath, "err", err)
		return 2
	}
	dryRunFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "dry-run" {
			dryRunFlagSet = true
			cfg.DryRun = *dryRun
		}
	})
	token, err := cfg.APIToken()
	if err != nil {
		log.Error("invalid config", "path", *cfgPath, "err", err)
		return 2
	}
	if *check {
		fmt.Printf("%s: OK (%d rules, watching %d process names)\n", *cfgPath, len(cfg.Rules), len(cfg.WatchedComms()))
		return 0
	}

	reg := metrics.New()
	reg.Describe("healer_build_info", "Build information; always 1.")
	reg.Set("healer_build_info", 1, "version", version, "goversion", runtime.Version())
	runner := actions.NewRunner(cfg.NodeName)
	runner.CgroupRoot = cfg.CgroupRoot
	stateFile := cfg.StateFile
	if *replay != "" {
		stateFile = "" // a replay must never touch the live agent's state
	}
	eng := engine.New(cfg.Rules, engine.Options{
		Actuator:    runner,
		Verifier:    runner,
		Escalator:   runner,
		DryRun:      cfg.DryRun,
		Logger:      log,
		Metrics:     reg,
		StatePath:   stateFile,
		HistorySize: cfg.HistorySize,

		MaxActionsPerHour: cfg.MaxActionsPerHour,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *replay != "" {
		err := replayFile(ctx, *replay, eng)
		eng.Wait()
		printStatus(eng)
		if err != nil {
			log.Error("replay failed", "err", err)
			return 1
		}
		return 0
	}

	p, err := probe.Load(cfg.WatchedComms(), cgroups.NewResolver(cfg.CgroupRoot), log)
	if err != nil {
		log.Error("cannot start eBPF probes", "err", err)
		return 1
	}
	defer p.Close()
	reg.Describe("healer_probe_hooks_attached", "eBPF hooks currently attached.")
	reg.Set("healer_probe_hooks_attached", float64(len(p.Attached())))

	var apiToken atomic.Value
	apiToken.Store(token)
	var reloadMu sync.Mutex
	reload := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		var nextToken string
		next, err := config.Load(*cfgPath)
		if err == nil {
			nextToken, err = next.APIToken()
		}
		if err != nil {
			reg.Inc("healer_config_reloads_total", "result", "failure")
			log.Error("config reload rejected; keeping the running policy", "path", *cfgPath, "err", err)
			return err
		}
		if err := p.SetWatched(next.WatchedComms()); err != nil {
			reg.Inc("healer_config_reloads_total", "result", "failure")
			log.Error("config reload: cannot update kernel watch list", "err", err)
			return err
		}
		if !dryRunFlagSet {
			eng.SetDryRun(next.DryRun)
		}
		eng.SetMaxActionsPerHour(next.MaxActionsPerHour)
		eng.Reload(next.Rules)
		apiToken.Store(nextToken)
		for _, d := range []struct{ name, old, new string }{
			{"metrics_addr", cfg.MetricsAddr, next.MetricsAddr},
			{"state_file", cfg.StateFile, next.StateFile},
			{"cgroup_root", cfg.CgroupRoot, next.CgroupRoot},
			{"node_name", cfg.NodeName, next.NodeName},
		} {
			if d.old != d.new {
				log.Warn("setting changed but only takes effect after a restart", "setting", d.name)
			}
		}
		reg.Inc("healer_config_reloads_total", "result", "success")
		log.Info("config reloaded", "rules", len(next.Rules), "watching", next.WatchedComms())
		return nil
	}
	reg.Describe("healer_config_reloads_total", "Policy reloads (SIGHUP or POST /reload), by result.")

	srv := &http.Server{Addr: cfg.MetricsAddr, Handler: newMux(reg, eng, func() string { return apiToken.Load().(string) }, reload),
		ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server", "err", err)
		}
	}()

	if token == "" && !loopbackOnly(cfg.MetricsAddr) {
		log.Warn("the HTTP API is reachable from the network without a token; anyone who can connect can reset breakers and read incidents. Set api_token_file, or bind metrics_addr to 127.0.0.1", "metrics_addr", cfg.MetricsAddr)
	}
	log.Info("healerd started", "version", version, "node", cfg.NodeName, "rules", len(cfg.Rules),
		"hooks", p.Attached(), "dry_run", cfg.DryRun, "metrics", cfg.MetricsAddr,
		"state_file", cfg.StateFile, "api_auth", token != "")

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	events := make(chan signals.Event, 4096)
	probeErr := make(chan error, 1)
	go func() { probeErr <- p.Run(ctx, events, cfg.RetransmitPoll) }()

	reg.Describe("healer_events_dropped_total", "Kernel events lost because the ring buffer was full.")
	reg.Add("healer_events_dropped_total", 0)
	var lost uint64
	countDrops := func() {
		n, err := p.Dropped()
		if err != nil || n <= lost {
			return
		}
		reg.Add("healer_events_dropped_total", float64(n-lost))
		log.Warn("kernel events lost: more signals than the agent could process", "count", n-lost)
		lost = n
	}
	dropTick := time.NewTicker(5 * time.Second)
	defer dropTick.Stop()

	code := 0
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err := <-probeErr:
			if err != nil {
				log.Error("probe stopped", "err", err)
				code = 1
			}
			break loop
		case <-hup:
			_ = reload()
		case <-dropTick.C:
			countDrops()
		case ev := <-events:
			eng.Handle(ctx, ev)
		}
	}

	stop() // a second signal ends the agent at once
	log.Info("shutting down; waiting for in-flight remediations", "grace", cfg.ShutdownGrace.String())
	if !eng.Shutdown(cfg.ShutdownGrace) {
		log.Warn("remediations still running after the grace period were cancelled")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return code
}

// newMux serves the HTTP API. token returns the bearer token required by
// mutating endpoints ("" = no auth, the historical behaviour). reload may be
// nil when there is nothing to reload (replay mode).
func newMux(reg *metrics.Registry, eng *engine.Engine, token func() string, reload func() error) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, eng.Status())
	})
	// Recent decisions, newest first: what fired, what was suppressed and why,
	// what failed, and when the agent gave up. ?limit=N (default 50).
	mux.HandleFunc("GET /incidents", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if s := r.URL.Query().Get("limit"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				http.Error(w, "limit must be a non-negative integer", http.StatusBadRequest)
				return
			}
			limit = n
		}
		writeJSON(w, eng.Incidents(limit))
	})
	// Close a rule's circuit breaker once a human has fixed the root cause.
	// ?target=api.service resets one target of a rule with "per".
	mux.HandleFunc("POST /rules/{name}/reset", authorized(token, func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		ok := false
		if q := r.URL.Query(); q.Has("target") {
			ok = eng.ResetTarget(name, q.Get("target"))
		} else {
			ok = eng.Reset(name)
		}
		if !ok {
			http.Error(w, "unknown rule or target", http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "reset")
	}))
	if reload != nil {
		mux.HandleFunc("POST /reload", authorized(token, func(w http.ResponseWriter, _ *http.Request) {
			if err := reload(); err != nil {
				http.Error(w, "reload rejected: "+err.Error(), http.StatusUnprocessableEntity)
				return
			}
			fmt.Fprintln(w, "reloaded")
		}))
	}
	return mux
}

// loopbackOnly reports whether a listen address is only reachable locally.
func loopbackOnly(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func authorized(token func() string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := ""
		if token != nil {
			want = token()
		}
		if want != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="healerd"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func replayFile(ctx context.Context, path string, eng *engine.Engine) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		b := sc.Bytes()
		if len(b) == 0 || b[0] == '#' {
			continue
		}
		var ev signals.Event
		if err := json.Unmarshal(b, &ev); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if !ev.Kind.Valid() {
			return fmt.Errorf("%s:%d: unknown kind %q", path, line, ev.Kind)
		}
		if ev.Time.IsZero() {
			ev.Time = time.Now()
		}
		eng.Handle(ctx, ev)
		eng.Wait() // keep replay output in order
	}
	return sc.Err()
}

func printStatus(eng *engine.Engine) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(eng.Status())
}
