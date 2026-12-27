#!/usr/bin/env bash
# Runs healerd against the real kernel and triggers each signal type.
# Uses exec actions that write marker files, so nothing on the host changes
# (a temporary cgroup and a dummy network interface are created and removed).
set -uo pipefail

BIN=${BIN:-./bin/healerd}
work=$(mktemp -d)
cg=/sys/fs/cgroup/healer-smoke.slice
agent=""
cleanup() {
  [[ -n "$agent" ]] && kill "$agent" 2>/dev/null
  ip link del hsmoke0 2>/dev/null
  if [[ -d "$cg" ]]; then
    for d in "$cg"/*/; do [[ -d "$d" ]] && rmdir "$d" 2>/dev/null; done
    rmdir "$cg" 2>/dev/null
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail=0
pass() { echo "PASS  $1"; }
flunk() { echo "FAIL  $1"; fail=1; }
skip() { echo "SKIP  $1"; }

write_config() {
  cat >"$work/healerd.yaml" <<EOF
metrics_addr: "127.0.0.1:19464"
state_file: "$work/state/healerd.json"
retransmit_poll_interval: 500ms
rules:
  - name: exit-watch
    signal: process_exit
    match: { comm: smoke-victim, only_failures: true }
    action: { type: exec, command: ["touch", "$work/exit.fired"] }
  - name: segv-watch
    signal: crash_signal
    match: { comm: smoke-victim, signals: [11] }
    action: { type: exec, command: ["touch", "$work/segv.fired"] }
  # Attribution: only fires for processes in the smoke cgroup, and records
  # what the agent resolved.
  - name: cgroup-exit
    signal: process_exit
    match: { comm: smoke-victim, cgroup: "/healer-smoke.slice/**" }
    action: { type: exec, command: ["sh", "-c", "echo \${CGROUP} \${UNIT} > $work/cgroup-exit.out"] }
  - name: cgroup-crash
    signal: crash_signal
    match: { cgroup: "/healer-smoke.slice", unit: "victim.service", signals: [11] }
    action: { type: exec, command: ["sh", "-c", "echo \${CGROUP} \${UNIT} > $work/cgroup-crash.out"] }
  # OOM kills are attributed in the kernel at the victim's exit, so name,
  # cgroup and unit are right even though the process is gone at once.
  - name: oom-attribution
    signal: oom_kill
    match: { comm: smoke-oom, unit: oom.service }
    action: { type: exec, command: ["sh", "-c", "echo \${COMM} \${UNIT} > $work/oom.out"] }
  - name: oom-raise
    signal: oom_kill
    match: { cgroup: "/healer-smoke.slice/oom.service" }
    cooldown: 1s
    action: { type: raise_memory, factor: 2, max_memory: 48M }
  - name: retrans-v4
    signal: tcp_retransmit
    match: { dest: "10.254.77.2:5432" }
    threshold: 2
    action: { type: exec, command: ["touch", "$work/retrans-v4.fired"] }
  - name: retrans-v6
    signal: tcp_retransmit
    match: { dest: "[fd00:77::2]:5432" }
    threshold: 2
    action: { type: exec, command: ["touch", "$work/retrans-v6.fired"] }
EOF
  cat >>"$work/healerd.yaml" <<EOF
  # A process that handles SIGSEGV itself (JVMs do) has not crashed.
  - name: real-crash
    signal: process_crash
    match: { comm: smoke-crash }
    cooldown: 1ns
    max_per_hour: 1000
    action: { type: exec, command: ["sh", "-c", "echo \$HEALERD_COMM \$HEALERD_SIGNAL >> $work/crash.out"] }
  - name: signal-sent
    signal: crash_signal
    match: { comm: smoke-crash, signals: [11] }
    action: { type: exec, command: ["touch", "$work/signal-sent.fired"] }
  # Every unit has its own breaker, and units that are gone by the time the
  # event is handled are still attributed.
  - name: per-unit
    signal: process_crash
    match: { cgroup: "/healer-smoke.slice/burst*.service", signals: [6] }
    per: unit
    cooldown: 1h
    action: { type: exec, command: ["sh", "-c", "echo \${UNIT} >> $work/burst.out"] }
  - name: injection
    signal: process_crash
    match: { signals: [8] }
    action: { type: exec, command: ["sh", "-c", "cd $work && echo \${COMM} > injection.out"] }
  - name: slow
    signal: process_crash
    match: { comm: smoke-slow }
    action: { type: exec, command: ["sh", "-c", "sleep 1.5; touch $work/slow.done"] }
EOF
  if [[ "${1:-}" == "with-late-rule" ]]; then
    cat >>"$work/healerd.yaml" <<EOF
  - name: late-exit
    signal: process_exit
    match: { comm: smoke-late }
    action: { type: exec, command: ["touch", "$work/late.fired"] }
EOF
  fi
}

write_config
"$BIN" -config "$work/healerd.yaml" -check || { echo "FAIL  config check"; exit 1; }

"$BIN" -config "$work/healerd.yaml" >"$work/agent.log" 2>&1 &
agent=$!
for _ in $(seq 50); do
  curl -fs http://127.0.0.1:19464/healthz >/dev/null && break
  sleep 0.2
done

echo "== crash signal and abnormal exit"
# A process named smoke-victim, started inside a cgroup that looks like a
# systemd unit, that segfaults (kill -SEGV generates the signal).
mkdir -p "$cg/victim.service"
cp "$(type -P sleep)" "$work/smoke-victim"
bash -c "echo \$\$ > $cg/victim.service/cgroup.procs && exec $work/smoke-victim 30" &
victim=$!
sleep 0.5
kill -SEGV "$victim"
wait "$victim" 2>/dev/null
# And one that crashes itself, like a real segfault or abort() does.
bash -c "echo \$\$ > $cg/victim.service/cgroup.procs && kill -SEGV \$\$" 2>/dev/null
sleep 1.5

for f in exit segv; do
  [[ -e "$work/$f.fired" ]] && pass "$f rule fired" || flunk "$f rule did not fire"
done

echo "== cgroup / systemd unit attribution"
want="/healer-smoke.slice/victim.service victim.service"
for f in cgroup-exit cgroup-crash; do
  got=$(cat "$work/$f.out" 2>/dev/null)
  [[ "$got" == "$want" ]] && pass "$f attributed to $want" || flunk "$f: got '$got', want '$want'"
done

echo "== OOM kill: attribution and raise_memory"
if grep -qw memory /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null; then
  echo +memory >"$cg/cgroup.subtree_control"
  mkdir -p "$cg/oom.service"
  echo 32M >"$cg/oom.service/memory.max"
  echo 0 >"$cg/oom.service/memory.swap.max" 2>/dev/null
  cp "$(type -P python3)" "$work/smoke-oom"
  bash -c "echo \$\$ > $cg/oom.service/cgroup.procs && exec $work/smoke-oom -c 'b = bytearray(256 << 20)'" 2>/dev/null
  # Within 1.5s: the /proc fallback only reports after 2s, so this proves
  # the kernel-side path.
  for _ in $(seq 6); do [[ -s "$work/oom.out" ]] && break; sleep 0.25; done
  got=$(cat "$work/oom.out" 2>/dev/null)
  [[ "$got" == "smoke-oom oom.service" ]] && pass "OOM kill attributed in the kernel ($got)" || flunk "OOM attribution: got '$got'"
  lim=$(cat "$cg/oom.service/memory.max")
  [[ "$lim" == "50331648" ]] && pass "raise_memory: 32M -> 48M cap (memory.max=$lim)" || flunk "raise_memory: memory.max is $lim"
else
  skip "OOM kill (memory controller not available)"
fi

echo "== real crashes, not just signals"
cp "$(type -P python3)" "$work/smoke-crash"
"$work/smoke-crash" -c 'import os,signal; signal.signal(11, lambda *a: None); os.kill(os.getpid(), 11)'
for _ in $(seq 20); do [[ -e "$work/signal-sent.fired" ]] && break; sleep 0.1; done
sleep 0.3
[[ -e "$work/signal-sent.fired" && ! -e "$work/crash.out" ]] && pass "a handled SIGSEGV is a crash_signal but not a process_crash" || flunk "handled SIGSEGV: $(cat "$work/crash.out" 2>&1)"
# The faulting thread is not the main one; the process is still what crashed.
"$work/smoke-crash" -c 'import ctypes,threading; t=threading.Thread(target=ctypes.string_at, args=(0,)); t.start(); t.join()' 2>/dev/null
for _ in $(seq 20); do [[ -s "$work/crash.out" ]] && break; sleep 0.1; done
[[ "$(cat "$work/crash.out" 2>/dev/null)" == "smoke-crash 11" ]] && pass "a segfault in a thread is reported once, as the process" || flunk "thread crash: '$(cat "$work/crash.out" 2>&1)'"

echo "== units that vanish as they crash, one breaker each"
cat >"$work/crash-in.sh" <<'EOF'
echo $$ > "$1/cgroup.procs" && kill -ABRT $$
EOF
for i in $(seq 20); do
  mkdir "$cg/burst$i.service"
  bash "$work/crash-in.sh" "$cg/burst$i.service"
  rmdir "$cg/burst$i.service"
done 2>/dev/null
for _ in $(seq 30); do [[ $(sort -u "$work/burst.out" 2>/dev/null | wc -l) -ge 20 ]] && break; sleep 0.1; done
n=$(sort -u "$work/burst.out" 2>/dev/null | grep -c '^burst[0-9]*\.service$')
[[ "$n" == 20 ]] && pass "20 of 20 short-lived units attributed and acted on" || flunk "only $n of 20 short-lived units attributed"

echo "== process names are data, not code"
cat >"$work/evil.py" <<'EOF'
import ctypes, os
ctypes.CDLL(None).prctl(15, b"$(touch pwned)", 0, 0, 0)
os.kill(os.getpid(), 8)
EOF
python3 "$work/evil.py" 2>/dev/null
for _ in $(seq 20); do [[ -s "$work/injection.out" ]] && break; sleep 0.1; done
[[ -s "$work/injection.out" && ! -e "$work/pwned" ]] && pass "a process name with shell code in it stays a name ($(cat "$work/injection.out"))" || flunk "injection: $(ls "$work")"

echo "== TCP retransmits (IPv4 and IPv6)"
# A dummy interface drops everything it transmits, so connects to the
# addresses behind it retransmit their SYN until they time out.
if ip link add hsmoke0 type dummy 2>/dev/null; then
  ip link set hsmoke0 up
  ip addr add 10.254.77.1/24 dev hsmoke0
  ip -6 addr add fd00:77::1/64 dev hsmoke0 nodad
  conns=()
  for dst in 10.254.77.2 fd00:77::2; do
    timeout 6 python3 -c "import socket,sys; socket.create_connection((sys.argv[1], 5432), timeout=6)" "$dst" 2>/dev/null &
    conns+=($!)
  done
  for _ in $(seq 40); do
    [[ -e "$work/retrans-v4.fired" && -e "$work/retrans-v6.fired" ]] && break
    sleep 0.25
  done
  [[ -e "$work/retrans-v4.fired" ]] && pass "IPv4 retransmit rule fired" || flunk "IPv4 retransmit rule did not fire"
  [[ -e "$work/retrans-v6.fired" ]] && pass "IPv6 retransmit rule fired" || flunk "IPv6 retransmit rule did not fire"
  kill "${conns[@]}" 2>/dev/null
  wait "${conns[@]}" 2>/dev/null
else
  skip "retransmits (cannot create a dummy interface on this kernel)"
fi

echo "== hot reload updates the kernel watch list"
write_config with-late-rule
kill -HUP "$agent"
for _ in $(seq 20); do grep -q '"config reloaded"' "$work/agent.log" && break; sleep 0.1; done
cp "$(type -P false)" "$work/smoke-late"
"$work/smoke-late"
sleep 1
[[ -e "$work/late.fired" ]] && pass "rule added by SIGHUP fired for a newly watched process" || flunk "reloaded rule did not fire"

echo "== state, incidents and metrics"
if grep -q '"exit-watch"' "$work/state/healerd.json" 2>/dev/null; then pass "breaker state persisted"; else flunk "state file missing"; fi
n=$(curl -fs "http://127.0.0.1:19464/incidents" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
[[ "${n:-0}" -ge 5 ]] && pass "/incidents lists $n decisions" || flunk "/incidents returned ${n:-nothing}"
curl -fs http://127.0.0.1:19464/metrics | grep -q '^healer_circuit_open{rule="segv-watch"} 0' && pass "circuit gauge exported" || flunk "circuit gauge missing"

curl -fs http://127.0.0.1:19464/metrics | grep -E '^healer_(events|remediations|config_reloads)' || true

echo "== signal flood"
metric() { curl -fs http://127.0.0.1:19464/metrics | awk -v m="$1" 'index($0, m) == 1 { s += $2 } END { printf "%d", s }'; }
ticks() { awk '{ print $14 + $15 }' "/proc/$agent/stat"; }
crashes='healer_events_total{signal="crash_signal"}'
seen0=$(metric "$crashes"); log0=$(stat -c %s "$work/agent.log"); t0=$(ticks)
crashed=$(wc -l <"$work/crash.out")
(sleep 1.5; exec "$work/smoke-crash" -c 'import os; os.abort()') 2>/dev/null & # a real crash in the middle of it
sent=$("$work/smoke-crash" -c '
import os, signal, time
signal.signal(11, lambda *a: None)
p, end, n = os.getpid(), time.time() + 3, 0
while time.time() < end:
    os.kill(p, 11); n += 1
print(n)')
sleep 6 # losses are reported every 5s
seen=$(($(metric "$crashes") - seen0)); lost=$(metric healer_events_dropped_total)
grown=$(($(stat -c %s "$work/agent.log") - log0)); cpu=$(($(ticks) - t0))
[[ "${sent:-0}" -gt 0 && $((seen + lost)) -ge $sent ]] && pass "$sent signals in 3s: $seen handled, $lost reported as lost" || flunk "flood: sent $sent, handled $seen, lost $lost"
[[ $(wc -l <"$work/crash.out") -gt $crashed ]] && pass "a real crash during the flood got through" || flunk "a real crash was lost in the flood"
[[ $grown -lt 20000 ]] && pass "the flood added $grown bytes of log (agent CPU: ${cpu}0 ms)" || flunk "the flood added $grown bytes of log"

echo "== shutdown"
cp "$(type -P python3)" "$work/smoke-slow"
"$work/smoke-slow" -c 'import os; os.abort()' 2>/dev/null
for _ in $(seq 20); do grep '"msg":"remediating"' "$work/agent.log" | grep -q '"rule":"slow"' && break; sleep 0.1; done
kill -TERM "$agent"; wait "$agent"; rc=$?; agent=""
[[ -e "$work/slow.done" && $rc -eq 0 ]] && pass "SIGTERM let the running remediation finish" || flunk "SIGTERM cut a remediation short (rc=$rc)"
[[ $fail -eq 0 ]] || { echo "--- agent log"; cat "$work/agent.log"; exit 1; }
echo "smoke: all checks passed"
