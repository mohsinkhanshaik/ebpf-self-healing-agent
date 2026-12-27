package actions

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/cgroups"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/config"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// Some template values are chosen by whoever runs the process: any user can
// name a process "$(reboot)", or create a cgroup with an odd name where they
// have a delegated subtree, and then crash. healerd runs as root, so those
// values must never be able to change what an action does. Where a value ends
// up in something that is parsed again (a shell script, a URL, a unit
// pattern) it is made safe for that; the raw values are always available to
// commands as HEALERD_* environment variables.

type vars struct{ comm, cgroup, unit, pid, dest, signal, node, rule, pod, container string }

func (r *Runner) vars(rule config.Rule, ev signals.Event) vars {
	return vars{
		comm: ev.Comm, cgroup: ev.Cgroup, unit: ev.Unit,
		pid: strconv.FormatUint(uint64(ev.PID), 10), dest: ev.Dest, signal: strconv.Itoa(ev.Signal),
		node: r.NodeName, rule: rule.Name, pod: ev.PodUID, container: ev.ContainerID,
	}
}

func (v vars) expand(s string) string {
	return strings.NewReplacer(
		"${PID}", v.pid, "${COMM}", v.comm, "${DEST}", v.dest, "${SIGNAL}", v.signal,
		"${NODE}", v.node, "${RULE}", v.rule, "${CGROUP}", v.cgroup, "${UNIT}", v.unit,
		"${POD_UID}", v.pod, "${CONTAINER_ID}", v.container,
	).Replace(s)
}

func (v vars) env() []string {
	return []string{
		"HEALERD_PID=" + v.pid, "HEALERD_COMM=" + v.comm, "HEALERD_DEST=" + v.dest, "HEALERD_SIGNAL=" + v.signal,
		"HEALERD_NODE=" + v.node, "HEALERD_RULE=" + v.rule, "HEALERD_CGROUP=" + v.cgroup, "HEALERD_UNIT=" + v.unit,
		"HEALERD_POD_UID=" + v.pod, "HEALERD_CONTAINER_ID=" + v.container,
	}
}

// expand replaces ${PID}, ${COMM}, ${DEST}, ${SIGNAL}, ${NODE}, ${RULE},
// ${CGROUP}, ${UNIT}, ${POD_UID} and ${CONTAINER_ID} with their raw values.
func (r *Runner) expand(s string, rule config.Rule, ev signals.Event) string {
	return r.vars(rule, ev).expand(s)
}

// interpreters run one of their arguments as code or as a command line.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "fish": true, "busybox": true,
	"ssh": true, "su": true, "runuser": true, "watch": true, "eval": true, "awk": true, "gawk": true, "mawk": true, "sed": true,
}

var codeFlag = regexp.MustCompile(`^-[a-zA-Z]*[ce]$`) // sh -c, bash -lc, python -c, perl -e

// interpreted reports whether a command hands arguments to an interpreter,
// directly or through a wrapper such as nsenter, env or timeout.
func interpreted(command []string) bool {
	for _, a := range command {
		if interpreters[path.Base(a)] || codeFlag.MatchString(a) {
			return true
		}
	}
	return false
}

func (r *Runner) expandCommand(command []string, rule config.Rule, ev signals.Event) []string {
	v := r.vars(rule, ev)
	if interpreted(command) {
		v.comm = safeWord(v.comm, false)
		v.unit = safeWord(v.unit, false)
		v.cgroup = safeWord(v.cgroup, true)
	}
	out := make([]string, len(command))
	for i, a := range command {
		out[i] = v.expand(a)
	}
	return out
}

// safeWord replaces everything a shell (or most other interpreters) could
// read as more than part of one plain word with "_".
func safeWord(s string, isPath bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			strings.IndexByte("_.:@%+=,", c) >= 0:
			b.WriteByte(c)
		case c == '-' && i > 0:
			b.WriteByte(c) // but not in front: it would read as an option
		case c == '/' && isPath:
			b.WriteByte(c)
		case c == '\\' && i+3 < len(s) && s[i+1] == 'x' && isHex(s[i+2]) && isHex(s[i+3]):
			b.WriteByte(c) // systemd's escaping, as in system-getty\x2dfoo.slice
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// expandURL fills in a URL. Values cannot add path elements, parameters or
// change the host.
func (r *Runner) expandURL(s string, rule config.Rule, ev signals.Event) string {
	v := r.vars(rule, ev)
	esc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	v.comm, v.unit = esc(v.comm), esc(v.unit)
	segs := strings.Split(v.cgroup, "/")
	for i := range segs {
		segs[i] = esc(segs[i])
	}
	v.cgroup = strings.Join(segs, "/")
	return v.expand(s)
}

// systemUnit fills in the unit of a restart_systemd action.
func (r *Runner) systemUnit(tmpl string, rule config.Rule, ev signals.Event) (string, error) {
	unit := r.expand(tmpl, rule, ev)
	if unit == "" || strings.HasPrefix(unit, ".") {
		return "", fmt.Errorf("no systemd unit to restart (the event was not attributed to one; unit template %q)", tmpl)
	}
	if unit == tmpl {
		return unit, nil // written by the operator
	}
	// systemctl takes patterns: a process named "*" would restart everything.
	if strings.ContainsAny(unit, "*?[]/ \t\n") || strings.HasPrefix(unit, "-") {
		return "", fmt.Errorf("refusing to restart %q: not a plain unit name", unit)
	}
	// The unit is read from the cgroup path. Inside a user's session or a
	// container those names are chosen by others.
	if strings.Contains(tmpl, "${UNIT}") && ev.Cgroup != "" && cgroups.SystemUnit(ev.Cgroup) != ev.Unit {
		return "", fmt.Errorf("refusing to restart %q: %s belongs to a user session or container, not to the host's systemd", unit, ev.Cgroup)
	}
	return unit, nil
}

var errNoPID = errors.New("event has no PID")
