# eBPF-Instrumented Self-Healing Agent

[![ci](https://github.com/mohsinkhanshaik/ebpf-self-healing-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/mohsinkhanshaik/ebpf-self-healing-agent/actions/workflows/ci.yml) ![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go) ![eBPF](https://img.shields.io/badge/eBPF-cilium%2Febpf-orange) ![License](https://img.shields.io/badge/license-MIT-blue)

`healerd` is a node agent that **watches the kernel with eBPF** for the signals that come before most 2am pages (OOM kills, crash signals, crash-looping processes, lossy network paths) and runs **guarded remediations**. The guardrails stop it from turning a small incident into a big one.

```text
kernel ──eBPF──▶ signals ──▶ rules (threshold / window) ──▶ safety rails ──▶ action ──▶ verify ──▶ escalate
```

## Why

Most auto-remediation is either a cron script that restarts things blindly, or a watchdog polling `/proc` every few seconds and missing what happened between polls. Both share the same failure mode: they keep "fixing" something that isn't getting fixed.

`healerd` takes a different approach:

1. **See it at the source.** Kernel tracepoints and kprobes report the OOM kill, the SIGSEGV or the retransmit at the moment it happens, with the PID, process name and destination. Nothing is sampled or scraped.
2. **Act like a careful SRE, not a cron job.** Every action has a threshold, cooldown, hourly budget, health check and circuit breaker.
3. **Know when to stop.** When remediation keeps failing, or keeps being needed, the agent stops acting, opens the circuit and pages a human with the context.
4. **Know who it happened to.** Every event is attributed to its cgroup, systemd unit, container and Kubernetes pod, so one rule can say "restart whichever service segfaulted" or "reschedule the pod that keeps OOMing".
5. **Remember across restarts.** Open circuits, budgets and cooldowns are persisted, so a crash, upgrade or reboot of the agent never silently re-arms a rule a human has not reset.

## Architecture

```mermaid
flowchart LR
    subgraph Kernel
      T1["tracepoint<br/>oom/mark_victim"]
      T2["tracepoint<br/>signal/signal_generate"]
      T3["tracepoint<br/>sched/sched_process_exit<br/>(filtered by watched comm)"]
      K1["kprobe<br/>tcp_retransmit_skb<br/>(CO-RE, IPv4 + IPv6)"]
      RB[(ring buffer)]
      LRU[(LRU hash<br/>retransmits per dest)]
      T1 & T2 & T3 --> RB
      K1 --> LRU
    end
    RB --> P["probe<br/>+ cgroup / unit / pod attribution"]
    LRU -- "poll deltas (1s)" --> P
    P --> E["engine<br/>window · cooldown · budget<br/>circuit breaker · in-flight lock"]
    E <--> S[("state file<br/>breakers survive restarts")]
    E --> A["actions<br/>systemd · kill · exec<br/>webhook · cordon · delete pod"]
    A --> V["verify<br/>HTTP health check"]
    V -- "N failures" --> X["escalate<br/>webhook / Slack (retried)"]
    E --> M["/metrics · /status · /incidents<br/>/rules/{name}/reset · /reload"]
```

### Kernel side (`bpf/agent.bpf.c`)

| Signal | Hook | Notes |
|---|---|---|
| `oom_kill` | `tracepoint/oom/mark_victim` + `sched_process_exit` | `mark_victim` runs in the task that hit the limit and only names the victim, so the kernel remembers the victim's thread ID and reports the kill **from the victim's own exit**, with its process name (the thread-group leader's, via CO-RE) and **cgroup ID read in the kernel**. Nothing races the reap. If the exit is never seen, the kill is still reported after 2 s with what `/proc` showed at mark time. |
| `crash_signal` | `tracepoint/signal/signal_generate` | Filtered **in the kernel** to SIGSEGV/ABRT/BUS/FPE/ILL/KILL, so SIGCHLD noise never reaches user space. Self-inflicted crashes (faults, `abort()`) record the victim's **cgroup ID in the kernel**. |
| `process_exit` | `tracepoint/sched/sched_process_exit` | Filtered in the kernel against a hash map of watched process names, whole processes only (no threads). Reads `task->exit_code` with **CO-RE** and the exiting task's cgroup ID. The watch map is updated live on reload. |
| `tcp_retransmit` | `kprobe/tcp_retransmit_skb` | **IPv4 and IPv6.** High volume, so it is **aggregated in an LRU hash** per destination. User space polls deltas instead of taking one event per packet. Reads `struct sock` fields with **CO-RE**, so one binary runs across kernel versions. IPv4-mapped addresses on dual-stack sockets are reported as IPv4. |

### Attribution (`internal/cgroups`)

Kernel cgroup IDs are mapped to cgroup v2 paths (the ID is the cgroup directory's inode), falling back to `/proc/<pid>/cgroup`. From the path the agent derives:

| Field | Example | Use it in |
|---|---|---|
| `cgroup` | `/system.slice/api.service` | `match.cgroup` (prefix or glob: `*` within a segment, `**` across), `${CGROUP}` |
| `unit` | `api.service` | `match.unit` (exact or glob), `${UNIT}` |
| `pod_uid` | `0b6e5c1a-2f3d-...` | `delete_pod`, `${POD_UID}` (systemd and cgroupfs drivers) |
| `container_id` | `4f1c2e0e...` | `${CONTAINER_ID}` (containerd, CRI-O, Docker, Podman) |

Hooks attach independently. If a kernel lacks one, the agent logs it and runs with the rest.

### Safety rails (`internal/engine`)

| Rail | What it prevents |
|---|---|
| Threshold over a sliding window | Reacting to a single blip |
| Cooldown | Restart storms while a service is still starting |
| Hourly budget (`max_per_hour`) | Endless restarts that hide a real bug. Exhausting it **opens the circuit and escalates**. |
| Consecutive-failure breaker | Retrying an action that doesn't work. A failed health check counts as a failure. |
| One in-flight action per rule | Two remediations racing each other |
| Dry-run | Try new policies in production safely. Dry-run decisions are never persisted. |
| Manual reset | `POST /rules/{name}/reset`: a human closes the circuit after fixing the root cause |
| Persisted state (`state_file`) | Restarting the agent to "clear" an open circuit. State is written atomically after every change. |
| Safe reload | `SIGHUP` / `POST /reload` swaps rules; rules keep their breaker state by name, and an invalid file is rejected while the old policy keeps running. |
| API token (`api_token_file`) | Anyone who can reach the port resetting breakers. Bearer token, constant-time compare. |
| `restart_systemd` guard | Running `systemctl restart ""` when a `${UNIT}` template resolves to nothing. |

## Policy example

```yaml
rules:
  - name: api-oom-restart
    signal: oom_kill
    match: { comm: api-server }
    cooldown: 2m
    max_per_hour: 3
    action: { type: restart_systemd, unit: api-server.service }
    verify: { http_get: http://127.0.0.1:8080/healthz, retries: 5 }
    escalate: { webhook: https://hooks.slack.com/services/... }

  - name: db-path-degraded
    signal: tcp_retransmit
    match: { dest: "10.0.12.5:5432" }
    threshold: 200
    window: 30s
    action: { type: cordon_node }

  # One rule for every service: restart whichever unit segfaulted.
  - name: any-service-segfault
    signal: crash_signal
    match: { cgroup: "/system.slice/*.service", signals: [11] }
    max_per_hour: 2
    action: { type: restart_systemd, unit: "${UNIT}" }

  # Kubernetes: reschedule a pod that keeps getting OOM-killed.
  - name: pod-oom-reschedule
    signal: oom_kill
    match: { cgroup: "/kubepods.slice/**" }
    threshold: 3
    window: 10m
    action: { type: delete_pod }

  # A worker that outgrew its limit: give it 50% more memory per OOM, up to
  # 4G. At the cap the action fails, the breaker trips and a human is paged.
  - name: worker-oom-grow
    signal: oom_kill
    match: { unit: "worker@*.service" }
    action: { type: raise_memory, factor: 1.5, max_memory: 4G }
    escalate: { webhook: "https://hooks.slack.com/services/..." }
```

See [`examples/healerd.yaml`](examples/healerd.yaml) for all options. Unknown fields are rejected, so a typo like `treshold` fails at startup instead of being silently ignored.

**Actions:** `restart_systemd`, `kill_process`, `exec`, `webhook`, `cordon_node`, `delete_pod`, `raise_memory` (multiplies the event cgroup's `memory.max` by `factor`, default 1.5, never above `max_memory`; refuses cgroups with no limit). Templates: `${PID}`, `${COMM}`, `${DEST}`, `${SIGNAL}`, `${NODE}`, `${RULE}`, `${CGROUP}`, `${UNIT}`, `${POD_UID}`, `${CONTAINER_ID}`.

**Global options:** `state_file`, `cgroup_root` (or `$HEALERD_CGROUP_ROOT`), `api_token_file` (or `$HEALERD_API_TOKEN`), `history_size`, `retransmit_poll_interval`, `metrics_addr`, `node_name`, `dry_run`.

Check a policy without starting the agent: `healerd -config healerd.yaml -check` (the systemd unit runs this before every start).

## Try it

**No root, any OS:** replay a recorded incident through the real engine.

```bash
make demo
```

**On Linux (5.8+ with BTF):**

```bash
sudo apt-get install -y clang llvm libbpf-dev
make deps generate build
sudo ./bin/healerd -config examples/healerd.yaml -dry-run
curl localhost:9464/metrics
curl localhost:9464/status
```

**Deploy:** a systemd unit is in [`deploy/healerd.service`](deploy/healerd.service). A Kubernetes DaemonSet with RBAC for `cordon_node` is in [`deploy/daemonset.yaml`](deploy/daemonset.yaml); build the image with the included `Dockerfile`.

## Observability

```
healer_events_total{signal="oom_kill"} 3
healer_rule_triggers_total{rule="api-oom-restart"} 3
healer_suppressed_total{reason="cooldown",rule="api-oom-restart"} 1
healer_remediations_total{action="restart_systemd",result="success",rule="api-oom-restart"} 2
healer_escalations_total{rule="api-oom-restart"} 0
healer_circuit_open{rule="api-oom-restart"} 0          # gauge: alert on == 1
healer_config_reloads_total{result="success"} 1
healer_probe_hooks_attached 4
healer_build_info{goversion="go1.24",version="v0.2.0"} 1
```

Alert on `healer_circuit_open == 1` (automatic remediation is off for that rule) and on `healer_probe_hooks_attached` dropping.

### HTTP API

| Endpoint | What it does |
|---|---|
| `GET /metrics` | Prometheus metrics |
| `GET /healthz` | Liveness |
| `GET /status` | Every rule: window count, budget used, failures, circuit state |
| `GET /incidents?limit=N` | Recent decisions, newest first: remediations (with duration and error), suppressions (collapsed, with a count) and escalations, each with the full attributed event |
| `POST /rules/{name}/reset` | Close a rule's circuit (bearer token if configured) |
| `POST /reload` | Re-read the policy, like `SIGHUP` (bearer token if configured) |

```bash
curl -s localhost:9464/incidents?limit=5 | jq '.[] | {time, rule, outcome, reason, unit: .event.unit}'
curl -X POST -H "Authorization: Bearer $TOKEN" localhost:9464/rules/api-oom-restart/reset
```

## Testing

- `make test` (with `-race`): the engine (thresholds, windows, weighted retransmit counts, cooldown, budget, failure breaker, verify failures, reset, dry-run, matching, cgroup/unit matching, state persistence across restarts, corrupt state, reload semantics, incident history), cgroup attribution (unit/pod/container parsing, globbing, ID resolution), config validation, actions (templating, `delete_pod`, `raise_memory` growth, cap and path containment, unit guard, verify and escalation retries), OOM mark/exit pairing and its fallback, size parsing, metrics (counters and gauges) and the HTTP API (auth, reset, reload, incidents).
- `make smoke` (CI, root), against the real kernel:
  - a process in a temporary cgroup is sent SIGSEGV: `crash_signal` and `process_exit` rules fire, and both events are attributed to the right cgroup and unit;
  - a process in a 32M cgroup allocates 256M and is OOM-killed: the `oom_kill` event carries its name and unit within 1.5 s (so from the kernel path, not the fallback), and `raise_memory` lifts the limit to its 48M cap;
  - SYNs to IPv4 and IPv6 addresses behind a `dummy` interface (which drops everything) are retransmitted, and both retransmit rules fire;
  - `SIGHUP` adds a rule for a new process name, and the kernel watch list picks it up;
  - the state file, `/incidents` and the circuit gauge are checked.

## Project layout

```
bpf/agent.bpf.c        eBPF programs (tracepoints, CO-RE kprobe, ring buffer, LRU aggregation)
internal/probe         load / attach / decode, retransmit polling (Linux only)
internal/engine        decision engine and safety rails (portable, unit tested)
internal/actions       remediations, HTTP verification, escalation
internal/config        YAML policy, defaults, strict validation
internal/metrics       dependency-free Prometheus counters
internal/cgroups       cgroup / unit / pod / container attribution
cmd/healerd            agent binary, HTTP API, reload, replay mode
```

## Limitations and roadmap

- For signals sent by *another* process (`kill -9`), the victim's cgroup is read from `/proc`, which can lose a race with a very fast reap. (OOM kills no longer have this problem.)
- `raise_memory` writes `memory.max` directly. systemd re-applies a unit's `MemoryMax=` on `daemon-reload` or a restart of the unit, and on Kubernetes the kubelet owns container limits, so there prefer `delete_pod` or a VPA.
- `delete_pod` lists the node's pods with `kubectl`; it needs `list` and `delete` on pods (included in the DaemonSet RBAC).
- [x] IPv6 retransmit tracking
- [x] Per-cgroup / per-pod attribution (cgroup ID in events)
- [x] Persist breaker state across agent restarts
- [x] Kubernetes-native action: delete pod
- [x] Hot reload, incident history, API auth
- [ ] Run-queue latency and disk I/O latency signals
- [ ] Kubernetes-native action: scale deployment

## License

MIT. The eBPF program is dual-licensed MIT/GPL-2.0 as the kernel requires.
