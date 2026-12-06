// Package procattr gives the resource attributes of the process that served a
// request: the container it runs in, as its cgroup tells. An OpenTelemetry
// Collector's k8sattributes processor can then add the pod's name, namespace,
// labels and so on from k8s.pod.uid or container.id, without the tracer
// talking to the Kubernetes API.
//
// The package is free of cgo so it can be tested anywhere.
package procattr

import (
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/egmc/php-ebpf-tracer/internal/procfs"
)

// ttl bounds how long the attributes of a pid are reused, so a pid that is
// reused by another process is read again.
const ttl = time.Minute

// Resolver reads and caches the attributes of processes.
type Resolver struct {
	proc procfs.Proc
	now  func() time.Time

	mu        sync.Mutex
	cache     map[uint32]entry
	lastSweep time.Time
}

type entry struct {
	attrs []attribute.KeyValue
	read  time.Time
}

// New returns a Resolver reading the procfs at proc.
func New(proc procfs.Proc) *Resolver {
	return &Resolver{proc: proc, now: time.Now, cache: map[uint32]entry{}}
}

// Attributes returns container.id and, in Kubernetes, k8s.pod.uid of the
// process pid. A process outside any container, or gone, has none.
func (r *Resolver) Attributes(pid uint32) []attribute.KeyValue {
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	if now.Sub(r.lastSweep) > ttl {
		r.lastSweep = now
		for p, e := range r.cache {
			if now.Sub(e.read) > ttl {
				delete(r.cache, p)
			}
		}
	}
	if e, ok := r.cache[pid]; ok && now.Sub(e.read) <= ttl {
		return e.attrs
	}

	c, err := r.proc.Container(int(pid))
	if err != nil {
		// Most likely gone; do not remember, a later request may succeed.
		return nil
	}
	var attrs []attribute.KeyValue
	if c.ID != "" {
		attrs = append(attrs, attribute.String("container.id", c.ID))
	}
	if c.PodUID != "" {
		attrs = append(attrs, attribute.String("k8s.pod.uid", c.PodUID))
	}
	r.cache[pid] = entry{attrs: attrs, read: now}

	return attrs
}
