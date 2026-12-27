package cgroups

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDescribe(t *testing.T) {
	const cid = "4f1c2e0e8d7a6b5c4f1c2e0e8d7a6b5c4f1c2e0e8d7a6b5c4f1c2e0e8d7a6b5c"
	tests := []struct {
		path string
		want Info
	}{
		{"/system.slice/api-server.service", Info{Unit: "api-server.service"}},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/worker.service", Info{Unit: "worker.service"}},
		{"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0b6e5c1a_2f3d_4e5f_8a9b_0c1d2e3f4a5b.slice/cri-containerd-" + cid + ".scope",
			Info{PodUID: "0b6e5c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b", ContainerID: cid}},
		{"/kubepods/besteffort/pod0b6e5c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b/" + cid,
			Info{PodUID: "0b6e5c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b", ContainerID: cid}},
		{"/system.slice/docker-" + cid + ".scope", Info{ContainerID: cid}},
		{"/", Info{}},
		{"", Info{}},
	}
	for _, tt := range tests {
		got := Describe(tt.path)
		tt.want.Path = tt.path
		if got != tt.want {
			t.Errorf("Describe(%q) = %+v, want %+v", tt.path, got, tt.want)
		}
	}
}

func TestParseProcCgroup(t *testing.T) {
	if got := ParseProcCgroup([]byte("0::/system.slice/api.service\n")); got != "/system.slice/api.service" {
		t.Fatalf("v2: %q", got)
	}
	hybrid := "12:memory:/system.slice/x.service\n1:name=systemd:/system.slice/x.service\n0::/\n"
	if got := ParseProcCgroup([]byte(hybrid)); got != "/" {
		t.Fatalf("hybrid with unified: %q", got)
	}
	v1 := "12:memory:/a\n1:name=systemd:/system.slice/y.service\n"
	if got := ParseProcCgroup([]byte(v1)); got != "/system.slice/y.service" {
		t.Fatalf("v1: %q", got)
	}
}

func TestMatch(t *testing.T) {
	const pod = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice/cri-containerd-1.scope"
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"", "/anything", true},
		{"/system.slice", "/system.slice/api.service", true},
		{"/system.slice/", "/system.slice/api.service", true},
		{"/system.slice", "/system.slice", true},
		{"/system.slice", "/system.slicex/api.service", false},
		{"/system.slice/*.service", "/system.slice/api.service", true},
		{"/system.slice/*.service", "/system.slice/a/b.service", false},
		{"/kubepods.slice/**", pod, true},
		{"**/cri-containerd-?.scope", pod, true},
		{"/kubepods.slice/*", pod, false},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.path); got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestResolver(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "system.slice", "api.service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	ino, ok := inode(fi)
	if !ok {
		t.Skip("inode numbers unavailable on this platform")
	}

	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "77"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "77", "cgroup"), []byte("0::/system.slice/db.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := NewResolver(root)
	r.ProcDir = proc
	if got := r.FromID(ino); got != "/system.slice/api.service" {
		t.Fatalf("FromID = %q", got)
	}
	// Unknown ID right after a rebuild is rate limited, then falls back to /proc.
	if got := r.Lookup(ino+999999, 77); got.Unit != "db.service" {
		t.Fatalf("Lookup fallback = %+v", got)
	}
	if got := r.Lookup(ino, 77); got.Unit != "api.service" {
		t.Fatalf("Lookup by id = %+v", got)
	}
	var nilR *Resolver
	if got := nilR.Lookup(1, 1); got != (Info{}) {
		t.Fatalf("nil resolver = %+v", got)
	}
}

func TestSystemUnit(t *testing.T) {
	for path, want := range map[string]string{
		"/system.slice/api.service":                                                           "api.service",
		"/system.slice/system-worker.slice/worker@1.service":                                  "worker@1.service",
		"/system.slice/api.service/sub/evil.service":                                          "api.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service":                "user@1000.service",
		"/user.slice/user-1000.slice/session-3.scope/sshd.service":                            "session-3.scope",
		"/docker/0123456789abcdef/system.slice/sshd.service":                                  "",
		"/kubepods.slice/kubepods-podx.slice/cri-containerd-abc.scope/system.slice/x.service": "cri-containerd-abc.scope",
		"/": "", "": "", "/system.slice": "",
	} {
		if got := SystemUnit(path); got != want {
			t.Errorf("SystemUnit(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestLearnedCgroupsOutliveTheirDirectory(t *testing.T) {
	r := NewResolver(t.TempDir())
	r.Learn(77, "/system.slice/gone.service") // never exists on disk
	if got := r.Lookup(77, 0); got.Unit != "gone.service" {
		t.Fatalf("lookup = %+v", got)
	}
	for i := uint64(1000); i < 1000+2*maxLearned; i++ {
		r.Learn(i, "/x")
	}
	if len(r.learned) > maxLearned {
		t.Fatalf("%d cgroups remembered", len(r.learned))
	}
	(*Resolver)(nil).Learn(1, "/x")
	(*Resolver)(nil).Refresh()
}

func FuzzDescribe(f *testing.F) {
	f.Add("/system.slice/api.service")
	f.Add("//../\x00")
	f.Fuzz(func(t *testing.T, s string) {
		Describe(s)
		SystemUnit(s)
		ParseProcCgroup([]byte(s))
		if ValidPattern(s) {
			Match(s, s)
		}
	})
}
