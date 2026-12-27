// Package cgroups attributes processes to the cgroup, systemd unit, container
// and Kubernetes pod that own them.
//
// Paths are cgroup v2 paths relative to the cgroup root, for example
// "/system.slice/api.service" or
// "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope".
package cgroups

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Info is what can be derived from a cgroup path.
type Info struct {
	Path        string
	Unit        string
	PodUID      string
	ContainerID string
}

var (
	podRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
	// cri-containerd-<id>.scope, docker-<id>.scope, crio-<id>.scope, libpod-<id>.scope,
	// or a bare 64-hex directory (cgroupfs driver).
	containerRe = regexp.MustCompile(`^(?:(?:cri-containerd|docker|crio|libpod)-)?([0-9a-f]{64})(?:\.scope)?$`)
)

// Describe derives the unit, pod and container from a cgroup path.
func Describe(path string) Info {
	info := Info{Path: path}
	if path == "" {
		return info
	}
	if m := podRe.FindStringSubmatch(path); m != nil {
		info.PodUID = strings.ReplaceAll(m[1], "_", "-")
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if last := segs[len(segs)-1]; last != "" {
		if m := containerRe.FindStringSubmatch(last); m != nil {
			info.ContainerID = m[1]
		}
	}
	// The innermost .service owns the process (user@1000.service/app.slice/x.service -> x.service).
	for i := len(segs) - 1; i >= 0; i-- {
		if strings.HasSuffix(segs[i], ".service") {
			info.Unit = segs[i]
			break
		}
	}
	return info
}

// SystemUnit returns the unit of the host's system manager that owns a cgroup:
// the first path segment that is not a slice. It is "" when that is not a
// unit (cgroupfs container drivers).
//
// It differs from Info.Unit for nested managers. Everything below
// user@1000.service or a container is named by whoever runs there, so a
// "sshd.service" in it has nothing to do with the host's sshd.service.
func SystemUnit(path string) string {
	for _, s := range strings.Split(strings.Trim(path, "/"), "/") {
		switch {
		case strings.HasSuffix(s, ".slice"):
			continue
		case strings.HasSuffix(s, ".service"), strings.HasSuffix(s, ".scope"),
			strings.HasSuffix(s, ".socket"), strings.HasSuffix(s, ".mount"), strings.HasSuffix(s, ".swap"):
			return s
		}
		return ""
	}
	return ""
}

// ParseProcCgroup extracts the cgroup v2 path from /proc/<pid>/cgroup. On a
// hybrid hierarchy it falls back to the name=systemd controller.
func ParseProcCgroup(b []byte) string {
	var fallback string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			return parts[2]
		}
		if parts[1] == "name=systemd" {
			fallback = parts[2]
		}
	}
	return fallback
}

// Match reports whether a cgroup path matches pattern.
//
// A pattern without wildcards matches that cgroup and everything below it
// ("/system.slice" matches "/system.slice/api.service"). With wildcards, "*"
// matches within one path segment, "**" matches across segments and "?"
// matches one character.
func Match(pattern, path string) bool {
	if pattern == "" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		pattern = strings.TrimSuffix(pattern, "/")
		return path == pattern || strings.HasPrefix(path, pattern+"/")
	}
	re, err := globRegexp(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(path)
}

var globCache sync.Map // pattern -> *regexp.Regexp

func globRegexp(pattern string) (*regexp.Regexp, error) {
	if v, ok := globCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	globCache.Store(pattern, re)
	return re, nil
}

// ValidPattern reports whether pattern can be used with Match.
func ValidPattern(pattern string) bool {
	if pattern == "" || !strings.ContainsAny(pattern, "*?") {
		return true
	}
	_, err := globRegexp(pattern)
	return err == nil
}

// Resolver maps PIDs and kernel cgroup IDs to cgroup paths.
type Resolver struct {
	Root    string // cgroup v2 mount point, usually /sys/fs/cgroup
	ProcDir string // usually /proc

	mu        sync.Mutex
	byID      map[uint64]string
	lastBuild time.Time

	// Paths reported by the kernel when the cgroup was created. They stay
	// known after the cgroup is removed, which for a crashing service
	// happens before its crash is processed.
	learned map[uint64]string
	order   []uint64 // learned IDs, oldest first

	info map[string]Info // Describe, cached; bounded
}

// maxLearned bounds the cgroups remembered from creation events. Older ones
// that still exist are found by scanning.
const maxLearned = 4096

// Learn records the path of a newly created cgroup.
func (r *Resolver) Learn(id uint64, path string) {
	if r == nil || id == 0 || path == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.learned == nil {
		r.learned = map[uint64]string{}
	}
	if _, ok := r.learned[id]; !ok {
		if len(r.order) >= maxLearned {
			delete(r.learned, r.order[0])
			r.order = r.order[1:]
		}
		r.order = append(r.order, id)
	}
	r.learned[id] = path
}

// Refresh scans the cgroup tree now.
func (r *Resolver) Refresh() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rebuild()
}

// NewResolver returns a resolver for the given cgroup root.
func NewResolver(root string) *Resolver {
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	return &Resolver{Root: root, ProcDir: "/proc", byID: map[uint64]string{}}
}

// FromPID reads the cgroup of a live process.
func (r *Resolver) FromPID(pid uint32) string {
	if r == nil || pid == 0 {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(r.ProcDir, strconv.FormatUint(uint64(pid), 10), "cgroup"))
	if err != nil {
		return ""
	}
	return ParseProcCgroup(b)
}

// minRebuild limits how often a cache miss walks the whole cgroup tree.
const minRebuild = time.Second

// FromID maps a cgroup v2 ID (the inode number of its directory) to a path.
// Unknown IDs trigger a rescan of the hierarchy, at most once a second.
func (r *Resolver) FromID(id uint64) string {
	if r == nil || id == 0 {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.learned[id]; ok {
		return p
	}
	if p, ok := r.byID[id]; ok {
		return p
	}
	if time.Since(r.lastBuild) < minRebuild {
		return ""
	}
	r.rebuild()
	return r.byID[id]
}

func (r *Resolver) rebuild() {
	r.lastBuild = time.Now()
	idx := make(map[uint64]string, len(r.byID))
	_ = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == r.Root {
				return err
			}
			return fs.SkipDir
		}
		if !d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		ino, ok := inode(info)
		if !ok {
			return fs.SkipAll
		}
		rel, err := filepath.Rel(r.Root, p)
		if err != nil {
			return nil
		}
		idx[ino] = "/" + strings.TrimPrefix(filepath.ToSlash(rel), ".")
		return nil
	})
	r.byID = idx
}

// Lookup is a convenience that resolves the best available path for a
// process: the kernel-reported cgroup ID first, then /proc.
func (r *Resolver) Lookup(id uint64, pid uint32) Info {
	if r == nil {
		return Info{}
	}
	p := r.FromID(id)
	if p == "" {
		p = r.FromPID(pid)
	}
	return r.describe(p)
}

const maxDescribed = 8192

func (r *Resolver) describe(p string) Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i, ok := r.info[p]; ok {
		return i
	}
	if r.info == nil || len(r.info) >= maxDescribed {
		r.info = map[string]Info{}
	}
	i := Describe(p)
	r.info[p] = i
	return i
}
