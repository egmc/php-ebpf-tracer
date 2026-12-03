package procfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cid    = "4f2a6c1e9b0d8a7f3e5c2b1a0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e"
	podUID = "6b1d0d3c-2f6e-4a2b-9c1d-7e8f9a0b1c2d"
)

func TestParseCgroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		want Container
	}{
		{"host service", "0::/system.slice/php8.1-fpm.service\n", Container{}},
		{"kubelet systemd driver, containerd",
			"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" +
				strings.ReplaceAll(podUID, "-", "_") + ".slice/cri-containerd-" + cid + ".scope\n",
			Container{ID: cid, PodUID: podUID}},
		{"kubelet cgroupfs driver, v1",
			"12:memory:/kubepods/burstable/pod" + podUID + "/" + cid + "\n" +
				"11:cpu,cpuacct:/kubepods/burstable/pod" + podUID + "/" + cid + "\n",
			Container{ID: cid, PodUID: podUID}},
		{"cri-o", "0::/kubepods.slice/kubepods-pod" + strings.ReplaceAll(podUID, "-", "_") +
			".slice/crio-" + cid + ".scope", Container{ID: cid, PodUID: podUID}},
		{"docker", "0::/system.slice/docker-" + cid + ".scope\n", Container{ID: cid}},
		{"docker cgroupfs", "0::/docker/" + cid + "\n", Container{ID: cid}},
		{"k3s", "0::/kubepods/besteffort/pod" + podUID + "/" + cid, Container{ID: cid, PodUID: podUID}},
		{"too short an id", "0::/docker/" + cid[:60] + "\n", Container{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseCgroup(tc.data); got != tc.want {
				t.Errorf("parseCgroup = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseMapsLine(t *testing.T) {
	m, ok := parseMapsLine("7f1c2a000000-7f1c2a1b0000 r-xp 00000000 fd:01 1835   /usr/lib/x86_64-linux-gnu/libcurl.so.4.7.0")
	if !ok {
		t.Fatal("file mapping not recognised")
	}
	want := Mapping{Path: "/usr/lib/x86_64-linux-gnu/libcurl.so.4.7.0", Inode: 1835}
	if m != want {
		t.Errorf("got %+v, want %+v", m, want)
	}

	m, ok = parseMapsLine("55d0c0000000-55d0c0100000 r-xp 00000000 00:2f 99 /opt/my app/php-fpm")
	if !ok || m.Path != "/opt/my app/php-fpm" {
		t.Errorf("path with a space: %+v %v", m, ok)
	}

	for _, line := range []string{
		"7ffd5f000000-7ffd5f021000 rw-p 00000000 00:00 0 [stack]",
		"7f1c2a000000-7f1c2a1b0000 rw-p 00000000 00:00 0",
		"7f1c2a000000-7f1c2a1b0000 r-xp 00000000 fd:01 1835 /usr/lib/libgone.so (deleted)",
	} {
		if _, ok := parseMapsLine(line); ok {
			t.Errorf("%q was taken for a file mapping", line)
		}
	}
}

func TestStatIgnoresPath(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "php-fpm")
	if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	a, err1 := Stat(f)
	b, err2 := Stat(filepath.Join(dir, "link"))
	if err1 != nil || err2 != nil || a != b || a.Size != 1 {
		t.Errorf("%+v %v, %+v %v", a, err1, b, err2)
	}
}

// fakeProc lays out the parts of /proc/<pid> the package reads.
func fakeProc(t *testing.T, pid string, exe string, maps, cgroup string) Proc {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"maps": maps, "cgroup": cgroup} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	return Proc{Root: root}
}

func TestProc(t *testing.T) {
	maps := strings.Join([]string{
		"55d0c0000000-55d0c0100000 r--p 00000000 00:2f 99 /usr/local/sbin/php-fpm",
		"55d0c0100000-55d0c0800000 r-xp 00100000 00:2f 99 /usr/local/sbin/php-fpm",
		"7f1c2a000000-7f1c2a1b0000 r-xp 00000000 00:2f 120 /usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0",
		"7ffd5f000000-7ffd5f021000 rw-p 00000000 00:00 0 [stack]",
	}, "\n")
	p := fakeProc(t, "42", "/usr/local/sbin/php-fpm (deleted)", maps,
		"0::/system.slice/docker-"+cid+".scope\n")

	pids, err := p.PIDs()
	if err != nil || len(pids) != 1 || pids[0] != 42 {
		t.Errorf("PIDs = %v, %v", pids, err)
	}
	if exe, err := p.Exe(42); err != nil || exe != "/usr/local/sbin/php-fpm" {
		t.Errorf("Exe = %q, %v", exe, err)
	}
	m, err := p.Maps(42)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m[0].Path != "/usr/local/sbin/php-fpm" || m[1].Inode != 120 {
		t.Errorf("Maps = %+v", m)
	}
	if c, err := p.Container(42); err != nil || c.ID != cid {
		t.Errorf("Container = %+v, %v", c, err)
	}
	// The fake process has no root link, so it never shares the tracer's.
	if got := p.HostPath(42, "/usr/local/sbin/php-fpm"); got != filepath.Join(p.Root, "42", "root")+"/usr/local/sbin/php-fpm" {
		t.Errorf("HostPath = %q", got)
	}
}
