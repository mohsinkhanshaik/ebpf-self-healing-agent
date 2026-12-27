// Package config loads and validates the healerd policy file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/cgroups"
	"github.com/mohsinkhanshaik/ebpf-self-healing-agent/internal/signals"
)

// Action types.
const (
	ActionRestartSystemd = "restart_systemd"
	ActionKillProcess    = "kill_process"
	ActionExec           = "exec"
	ActionWebhook        = "webhook"
	ActionCordonNode     = "cordon_node"
	ActionDeletePod      = "delete_pod"
	ActionRaiseMemory    = "raise_memory"
)

// DefaultMemoryFactor is how much raise_memory multiplies memory.max by.
const DefaultMemoryFactor = 1.5

// Config is the whole policy file.
type Config struct {
	NodeName       string        `yaml:"node_name"`
	DryRun         bool          `yaml:"dry_run"`
	MetricsAddr    string        `yaml:"metrics_addr"`
	RetransmitPoll time.Duration `yaml:"retransmit_poll_interval"`

	// StateFile persists circuit breakers, budgets and cooldowns across
	// restarts, so restarting the agent never re-arms a rule a human has not
	// reset. Empty disables persistence.
	StateFile string `yaml:"state_file"`
	// CgroupRoot is the cgroup v2 mount used to attribute events to units,
	// containers and pods. Defaults to $HEALERD_CGROUP_ROOT or /sys/fs/cgroup.
	CgroupRoot string `yaml:"cgroup_root"`
	// APITokenFile holds a bearer token required for mutating HTTP endpoints
	// (POST /rules/{name}/reset). $HEALERD_API_TOKEN also works.
	APITokenFile string `yaml:"api_token_file"`
	// HistorySize is how many recent decisions GET /incidents keeps.
	HistorySize int `yaml:"history_size"`

	// MaxActionsPerHour caps remediations across all rules and targets, as a
	// last line of defence against a policy that misfires. 0 = no cap.
	MaxActionsPerHour int `yaml:"max_actions_per_hour"`
	// ShutdownGrace is how long a stopping agent lets running remediations
	// finish before it cancels them.
	ShutdownGrace time.Duration `yaml:"shutdown_grace"`

	Rules []Rule `yaml:"rules"`
}

// Values of Rule.Per.
const (
	PerUnit      = "unit"
	PerCgroup    = "cgroup"
	PerPod       = "pod"
	PerContainer = "container"
	PerComm      = "comm"
	PerDest      = "dest"
)

// Rule maps a signal pattern to a remediation.
type Rule struct {
	Name   string       `yaml:"name"`
	Signal signals.Kind `yaml:"signal"`
	Match  Match        `yaml:"match"`
	// Per keeps the window, cooldown, budget and breaker separately for every
	// unit, cgroup, pod, container, comm or dest, instead of one for the rule.
	Per         string        `yaml:"per"`
	Threshold   uint64        `yaml:"threshold"`
	Window      time.Duration `yaml:"window"`
	Cooldown    time.Duration `yaml:"cooldown"`
	MaxPerHour  int           `yaml:"max_per_hour"`
	MaxFailures int           `yaml:"max_consecutive_failures"`
	Action      Action        `yaml:"action"`
	Verify      *Verify       `yaml:"verify"`
	Escalate    *Escalate     `yaml:"escalate"`
}

// Match narrows which events count toward a rule. Empty fields match anything.
type Match struct {
	Comm         string `yaml:"comm"`
	Dest         string `yaml:"dest"`
	Signals      []int  `yaml:"signals"`
	OnlyFailures bool   `yaml:"only_failures"`
	// Cgroup matches the cgroup path: a prefix ("/system.slice") or a glob
	// ("/kubepods.slice/**", "/system.slice/*.service").
	Cgroup string `yaml:"cgroup"`
	// Unit matches the systemd unit owning the process ("api.service", "worker@*.service").
	Unit string `yaml:"unit"`
}

// Action is what the agent does when a rule fires.
type Action struct {
	Type    string   `yaml:"type"`
	Unit    string   `yaml:"unit"`
	Command []string `yaml:"command"`
	URL     string   `yaml:"url"`
	Signal  int      `yaml:"signal"`
	// raise_memory: multiply the cgroup's memory.max by Factor (default
	// 1.5), never above MaxMemory ("2G", "512M", bytes).
	Factor    float64 `yaml:"factor"`
	MaxMemory string  `yaml:"max_memory"`
	// Timeout for the action itself, not its verification (default 30s).
	Timeout time.Duration `yaml:"timeout"`
}

// MaxMemoryBytes is the parsed raise_memory ceiling.
func (a Action) MaxMemoryBytes() (uint64, error) { return ParseBytes(a.MaxMemory) }

// ParseBytes parses a size such as "512M", "1.5G", "64Ki" or "1048576".
// Suffixes are binary (K = 1024), as in cgroup and systemd settings.
func ParseBytes(s string) (uint64, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, errors.New("empty size")
	}
	mult := 1.0
	up := strings.ToUpper(t)
	for _, suf := range []struct {
		s string
		m float64
	}{{"TI", 1 << 40}, {"GI", 1 << 30}, {"MI", 1 << 20}, {"KI", 1 << 10},
		{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(up, suf.s) {
			mult = suf.m
			t = strings.TrimSpace(t[:len(t)-len(suf.s)])
			break
		}
	}
	n, err := strconv.ParseFloat(t, 64)
	if err != nil || n <= 0 || math.IsInf(n, 0) || math.IsNaN(n) {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	v := n * mult
	if v < 1 {
		return 0, fmt.Errorf("size %q is less than a byte", s)
	}
	if v >= math.MaxInt64 {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return uint64(v), nil
}

// Verify checks that the remediation worked.
type Verify struct {
	HTTPGet      string        `yaml:"http_get"`
	InitialDelay time.Duration `yaml:"initial_delay"`
	Timeout      time.Duration `yaml:"timeout"`
	Retries      int           `yaml:"retries"`
	Interval     time.Duration `yaml:"interval"`
}

// Escalate is where to page a human when self-healing gives up.
type Escalate struct {
	Webhook string `yaml:"webhook"`
}

// Load reads, defaults and validates a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes YAML, rejecting unknown fields so typos fail loudly.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.NodeName == "" {
		c.NodeName = os.Getenv("NODE_NAME") // set by the DaemonSet's downward API
	}
	if c.NodeName == "" {
		c.NodeName, _ = os.Hostname()
	}
	if c.MetricsAddr == "" {
		c.MetricsAddr = ":9464"
	}
	if c.RetransmitPoll == 0 {
		c.RetransmitPoll = time.Second
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = os.Getenv("HEALERD_CGROUP_ROOT")
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = "/sys/fs/cgroup"
	}
	if c.HistorySize == 0 {
		c.HistorySize = 200
	}
	if c.ShutdownGrace == 0 {
		c.ShutdownGrace = 25 * time.Second // below Kubernetes' default of 30s
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Threshold == 0 {
			r.Threshold = 1
		}
		if r.Window == 0 {
			r.Window = time.Minute
		}
		if r.Cooldown == 0 {
			r.Cooldown = time.Minute
		}
		if r.MaxPerHour == 0 {
			r.MaxPerHour = 6
		}
		if r.MaxFailures == 0 {
			r.MaxFailures = 3
		}
		if r.Action.Type == ActionKillProcess && r.Action.Signal == 0 {
			r.Action.Signal = 9
		}
		if r.Action.Type == ActionRaiseMemory && r.Action.Factor == 0 {
			r.Action.Factor = DefaultMemoryFactor
		}
		if v := r.Verify; v != nil {
			if v.Timeout == 0 {
				v.Timeout = 5 * time.Second
			}
			if v.Retries == 0 {
				v.Retries = 5
			}
			if v.Interval == 0 {
				v.Interval = 2 * time.Second
			}
		}
	}
}

// Validate reports every problem in the config at once.
func (c *Config) Validate() error {
	var errs []error
	if len(c.Rules) == 0 {
		errs = append(errs, errors.New("no rules defined"))
	}
	if c.HistorySize < 0 {
		errs = append(errs, errors.New("history_size must not be negative"))
	}
	if c.MaxActionsPerHour < 0 {
		errs = append(errs, errors.New("max_actions_per_hour must not be negative"))
	}
	if c.RetransmitPoll < 0 {
		errs = append(errs, errors.New("retransmit_poll_interval must not be negative"))
	}
	if c.ShutdownGrace < 0 {
		errs = append(errs, errors.New("shutdown_grace must not be negative"))
	}
	seen := map[string]bool{}
	for i, r := range c.Rules {
		bad := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("rule %d (%s): %s", i, r.Name, fmt.Sprintf(format, a...)))
		}
		if r.Name == "" {
			bad("name is required")
		} else if seen[r.Name] {
			bad("duplicate name")
		}
		seen[r.Name] = true

		if r.Window < 0 || r.Cooldown < 0 || r.Action.Timeout < 0 {
			bad("window, cooldown and action.timeout must not be negative")
		}
		if r.MaxPerHour < 0 || r.MaxFailures < 0 {
			bad("max_per_hour and max_consecutive_failures must not be negative")
		}
		switch r.Per {
		case "", PerUnit, PerCgroup, PerPod, PerContainer, PerComm:
			if r.Per != "" && r.Signal == signals.TCPRetransmit {
				bad("tcp_retransmit events carry no process, so per can only be %q", PerDest)
			}
		case PerDest:
			if r.Signal != signals.TCPRetransmit {
				bad("per: dest only applies to tcp_retransmit")
			}
		default:
			bad("unknown per %q (want unit, cgroup, pod, container, comm or dest)", r.Per)
		}

		if !r.Signal.Valid() {
			bad("unknown signal %q", r.Signal)
		}
		if len(r.Match.Comm) > 15 {
			bad("match.comm %q is longer than the kernel's 15-character limit", r.Match.Comm)
		}
		if r.Signal == signals.ProcessExit && r.Match.Comm == "" {
			bad("process_exit rules need match.comm (it is filtered in the kernel)")
		}
		if r.Match.Dest != "" {
			if _, err := netip.ParseAddrPort(r.Match.Dest); err != nil {
				bad("match.dest must be ip:port or [ipv6]:port: %v", err)
			}
		}
		if r.Signal == signals.TCPRetransmit && (r.Match.Cgroup != "" || r.Match.Unit != "" || r.Match.Comm != "") {
			bad("tcp_retransmit events are per destination and carry no process, so match.comm/cgroup/unit cannot apply")
		}
		if !cgroups.ValidPattern(r.Match.Cgroup) {
			bad("invalid match.cgroup pattern %q", r.Match.Cgroup)
		}
		if !cgroups.ValidPattern(r.Match.Unit) {
			bad("invalid match.unit pattern %q", r.Match.Unit)
		}
		if r.Signal == signals.TCPRetransmit {
			all := r.Action.Unit + " " + r.Action.URL + " " + strings.Join(r.Action.Command, " ")
			for _, v := range []string{"${UNIT}", "${CGROUP}", "${POD_UID}", "${CONTAINER_ID}"} {
				if strings.Contains(all, v) {
					bad("tcp_retransmit events carry no process, so %s would be empty", v)
				}
			}
		}

		switch r.Action.Type {
		case ActionRestartSystemd:
			if r.Action.Unit == "" {
				bad("restart_systemd needs action.unit")
			}
		case ActionExec:
			if len(r.Action.Command) == 0 {
				bad("exec needs action.command")
			}
		case ActionWebhook:
			if r.Action.URL == "" {
				bad("webhook needs action.url")
			} else if err := checkURL(r.Action.URL); err != nil {
				bad("action.url: %v", err)
			}
		case ActionKillProcess:
			if r.Signal == signals.TCPRetransmit {
				bad("kill_process needs a PID, which tcp_retransmit events do not carry")
			}
		case ActionCordonNode:
		case ActionDeletePod:
			if r.Signal == signals.TCPRetransmit {
				bad("delete_pod needs a pod, which tcp_retransmit events do not carry")
			}
		case ActionRaiseMemory:
			if r.Signal == signals.TCPRetransmit {
				bad("raise_memory needs a cgroup, which tcp_retransmit events do not carry")
			}
			if r.Action.MaxMemory == "" {
				bad("raise_memory needs action.max_memory, the most it may raise the limit to")
			} else if _, err := r.Action.MaxMemoryBytes(); err != nil {
				bad("action.max_memory: %v", err)
			}
			if r.Action.Factor <= 1 || r.Action.Factor > 10 {
				bad("action.factor must be above 1 and at most 10, got %g", r.Action.Factor)
			}
		default:
			bad("unknown action.type %q", r.Action.Type)
		}

		if v := r.Verify; v != nil {
			if v.HTTPGet == "" {
				bad("verify needs http_get")
			} else if err := checkURL(v.HTTPGet); err != nil {
				bad("verify.http_get: %v", err)
			}
			if v.InitialDelay < 0 || v.Timeout < 0 || v.Interval < 0 || v.Retries < 0 {
				bad("verify settings must not be negative")
			}
		}
		if r.Escalate != nil {
			if r.Escalate.Webhook == "" {
				bad("escalate needs webhook")
			} else if err := checkURL(r.Escalate.Webhook); err != nil {
				bad("escalate.webhook: %v", err)
			}
		}
	}
	return errors.Join(errs...)
}

var templateRe = regexp.MustCompile(`\$\{[A-Z_]+\}`)

// checkURL catches a URL that could never work, which would otherwise only
// show when a human should have been paged.
func checkURL(s string) error {
	// Templates may stand anywhere, also in the host. The URL is not repeated
	// in the error: webhook URLs are secrets.
	u, err := url.Parse(templateRe.ReplaceAllString(s, "x"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("not a valid http(s) URL")
	}
	return nil
}

// APIToken returns the bearer token for mutating endpoints, or "" if none is
// configured.
func (c *Config) APIToken() (string, error) {
	if c.APITokenFile != "" {
		b, err := os.ReadFile(c.APITokenFile)
		if err != nil {
			return "", fmt.Errorf("read api_token_file: %w", err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", errors.New("api_token_file is empty")
		}
		return tok, nil
	}
	return strings.TrimSpace(os.Getenv("HEALERD_API_TOKEN")), nil
}

// WatchedComms lists process names the kernel should report exits for.
func (c *Config) WatchedComms() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if r.Signal == signals.ProcessExit && !seen[r.Match.Comm] {
			seen[r.Match.Comm] = true
			out = append(out, r.Match.Comm)
		}
	}
	return out
}
