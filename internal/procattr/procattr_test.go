package procattr

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egmc/php-ebpf-tracer/internal/procfs"
)

const cid = "4f2a6c1e9b0d8a7f3e5c2b1a0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e"

func writeCgroup(t *testing.T, root, pid, data string) {
	t.Helper()
	dir := filepath.Join(root, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAttributes(t *testing.T) {
	root := t.TempDir()
	writeCgroup(t, root, "1", "0::/kubepods/besteffort/pod6b1d0d3c-2f6e-4a2b-9c1d-7e8f9a0b1c2d/"+cid+"\n")
	writeCgroup(t, root, "2", "0::/system.slice/php8.1-fpm.service\n")

	now := time.Unix(1000, 0)
	r := New(procfs.Proc{Root: root})
	r.now = func() time.Time { return now }

	got := r.Attributes(1)
	if len(got) != 2 || got[0].Value.AsString() != cid || got[1].Value.AsString() != "6b1d0d3c-2f6e-4a2b-9c1d-7e8f9a0b1c2d" {
		t.Errorf("container process: %v", got)
	}
	if got := r.Attributes(2); len(got) != 0 {
		t.Errorf("host process: %v", got)
	}
	if got := r.Attributes(3); len(got) != 0 {
		t.Errorf("missing process: %v", got)
	}

	// The pid is reused by a host process: noticed once the entry expires.
	writeCgroup(t, root, "1", "0::/system.slice/cron.service\n")
	if got := r.Attributes(1); len(got) != 2 {
		t.Errorf("cached entry not used: %v", got)
	}
	now = now.Add(2 * ttl)
	if got := r.Attributes(1); len(got) != 0 {
		t.Errorf("expired entry used: %v", got)
	}
}
