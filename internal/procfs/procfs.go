// Package procfs reads what the tracer needs to know about a process from
// /proc: its executable, the files it maps, the path a file in its mount
// namespace is reached through, and the container it runs in.
//
// The package is free of cgo so it can be tested anywhere, against a fake
// proc root.
package procfs

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// FileID identifies a file independently of the path and mount namespace it
// is reached through. Uprobes are bound to a file, not a process, so two
// processes running the same FileID share them.
//
// The device is left out: a container's overlay filesystem reports its own
// device for every file, also in /proc/<pid>/maps, while the uprobe lands on
// the underlying file, shared by every container of the image. Overlayfs
// does report that file's inode number, which together with the size and
// modification time tells files apart.
type FileID struct {
	Inode   uint64
	Size    int64
	ModTime int64 // ns since the epoch
}

func (id FileID) String() string {
	return fmt.Sprintf("ino %d size %d mtime %d", id.Inode, id.Size, id.ModTime)
}

// Stat returns the FileID of the file at path.
func Stat(path string) (FileID, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileID{}, fmt.Errorf("unexpected stat type for %s", path)
	}

	return FileID{Inode: st.Ino, Size: fi.Size(), ModTime: fi.ModTime().UnixNano()}, nil
}

// Proc reads one procfs mount.
type Proc struct {
	Root string
}

// PIDs lists the processes, skipping entries that are not numbers.
func (p Proc) PIDs() ([]int, error) {
	entries, err := os.ReadDir(p.Root)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(entries))
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, pid)
		}
	}

	return out, nil
}

func (p Proc) path(pid int, elem ...string) string {
	return filepath.Join(append([]string{p.Root, strconv.Itoa(pid)}, elem...)...)
}

// Exe returns the path of the process' executable in its own mount
// namespace.
func (p Proc) Exe(pid int) (string, error) {
	target, err := os.Readlink(p.path(pid, "exe"))
	if err != nil {
		return "", err
	}

	return strings.TrimSuffix(target, " (deleted)"), nil
}

// ExeID returns the FileID of the process' executable.
func (p Proc) ExeID(pid int) (FileID, error) { return Stat(p.path(pid, "exe")) }

// Mapping is a file mapped by a process.
type Mapping struct {
	// Path is where the process sees the file, in its own mount namespace.
	Path  string
	Inode uint64
}

// Maps returns the files the process maps, each once.
func (p Proc) Maps(pid int) ([]Mapping, error) {
	f, err := os.Open(p.path(pid, "maps"))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return parseMaps(f)
}

func parseMaps(f *os.File) ([]Mapping, error) {
	seen := map[string]bool{}
	var out []Mapping
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if m, ok := parseMapsLine(sc.Text()); ok && !seen[m.Path] {
			seen[m.Path] = true
			out = append(out, m)
		}
	}

	return out, sc.Err()
}

// parseMapsLine reads a line such as
//
//	7f1c2a000000-7f1c2a1b0000 r-xp 00000000 fd:01 1835 /usr/lib/x86_64-linux-gnu/libcurl.so.4.7.0
//
// keeping file mappings only.
func parseMapsLine(line string) (Mapping, bool) {
	fields := strings.Fields(line)
	if len(fields) < 6 || !strings.HasPrefix(fields[5], "/") {
		return Mapping{}, false
	}
	ino, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || ino == 0 {
		return Mapping{}, false
	}
	// A path with spaces is split into several fields.
	path := strings.Join(fields[5:], " ")
	if strings.HasSuffix(path, " (deleted)") {
		return Mapping{}, false
	}

	return Mapping{Path: path, Inode: ino}, true
}

// SameRoot reports whether the process sees the same root directory as the
// tracer, i.e. whether its paths can be used as they are.
func (p Proc) SameRoot(pid int) bool {
	self, err1 := os.Stat("/")
	root, err2 := os.Stat(p.path(pid, "root"))

	return err1 == nil && err2 == nil && os.SameFile(self, root)
}

// HostPath returns a path the tracer can open the file at path in the
// process' mount namespace through: path itself when the process shares the
// tracer's root, otherwise <proc>/<pid>/root/<path>, which libbpf also
// understands when it resolves USDT markers for that pid.
func (p Proc) HostPath(pid int, path string) string {
	if p.SameRoot(pid) {
		return path
	}

	return p.path(pid, "root") + path
}

// Container identifies the container a process runs in, as far as its cgroup
// tells.
type Container struct {
	// ID is the container runtime's id, 64 hex digits.
	ID string
	// PodUID is the Kubernetes pod the container belongs to, empty outside
	// Kubernetes.
	PodUID string
}

// Container reads the process' cgroup. The zero Container means the process
// does not run in a container that can be recognised.
func (p Proc) Container(pid int) (Container, error) {
	data, err := os.ReadFile(p.path(pid, "cgroup"))
	if err != nil {
		return Container{}, err
	}

	return parseCgroup(string(data)), nil
}

var (
	// The last 64 hex digits of the path, as runtimes name the scope or
	// directory of a container: docker-<id>.scope, cri-containerd-<id>.scope,
	// crio-<id>.scope, /docker/<id>, /kubepods/burstable/pod<uid>/<id>...
	containerIDRe = regexp.MustCompile(`(?:^|[/\-:])([0-9a-f]{64})(?:\.scope)?$`)
	// pod<uid> with dashes (cgroupfs driver) or underscores (systemd driver).
	podUIDRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
)

// parseCgroup reads /proc/<pid>/cgroup. With cgroup v2 there is one line,
// 0::/path; with v1 the paths of every controller are the same for a
// container.
func parseCgroup(data string) Container {
	var c Container
	for _, line := range strings.Split(data, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := parts[2]
		if c.ID == "" {
			if m := containerIDRe.FindStringSubmatch(path); m != nil {
				c.ID = m[1]
			}
		}
		if c.PodUID == "" {
			if m := podUIDRe.FindStringSubmatch(path); m != nil {
				c.PodUID = strings.ReplaceAll(m[1], "_", "-")
			}
		}
		if c.ID != "" && c.PodUID != "" {
			break
		}
	}

	return c
}
