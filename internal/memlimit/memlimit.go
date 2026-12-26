// Package memlimit makes the Go runtime respect the container's memory limit
// (qits-3554). It sets a soft limit (GOMEMLIMIT semantics) below the cgroup
// limit, so the garbage collector works harder before the kernel kills the
// process. It also reads the heap, for the load log and for shedding flows.
package memlimit

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
)

// MinHeadroom is the least room left between the soft and the hard limit,
// for memory the Go heap does not count (stacks, the kernel's socket buffers).
const MinHeadroom = 32 << 20

// Hard reads the cgroup memory limit under root (normally /sys/fs/cgroup):
// cgroup v2 memory.max, else cgroup v1 memory.limit_in_bytes. ok is false
// when there is no limit or no file.
func Hard(root string) (bytes int64, ok bool) {
	for _, f := range []string{"memory.max", filepath.Join("memory", "memory.limit_in_bytes")} {
		raw, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(raw))
		if v == "max" {
			return 0, false
		}
		n, err := strconv.ParseInt(v, 10, 64)
		// cgroup v1 writes a huge number for "no limit".
		if err != nil || n <= 0 || n >= math.MaxInt64/2 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// Soft is the soft limit for a hard limit: a fifth below it, and at least
// MinHeadroom below it.
func Soft(hard int64) int64 {
	room := max(hard/5, MinHeadroom)
	return max(hard-room, hard/2)
}

// Apply sets the runtime's soft limit from the cgroup limit under root. It
// only ever lowers the limit: a GOMEMLIMIT that is already lower stays. It
// returns the hard limit (0 when there is none) and the limit now in force.
func Apply(root string) (hard, soft int64) {
	current := debug.SetMemoryLimit(-1)
	hard, ok := Hard(root)
	if !ok {
		return 0, current
	}
	if s := Soft(hard); s < current {
		debug.SetMemoryLimit(s)
		return hard, s
	}
	return hard, current
}

// Limit is the soft limit in force; math.MaxInt64 is none.
func Limit() int64 { return debug.SetMemoryLimit(-1) }

// Heap is what the runtime says about its memory.
type Heap struct {
	// Live is the heap that the last GC found reachable.
	Live int64
	// InUse is the heap in objects now, garbage not yet swept included.
	InUse int64
	// Total is all memory the runtime has mapped and not released.
	Total int64
	// Goroutines is the number of goroutines.
	Goroutines int64
}

var names = []string{
	"/gc/heap/live:bytes",
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/total:bytes",
	"/memory/classes/heap/released:bytes",
	"/sched/goroutines:goroutines",
}

// Read reads the heap.
func Read() Heap {
	s := make([]metrics.Sample, len(names))
	for i, n := range names {
		s[i].Name = n
	}
	metrics.Read(s)
	v := func(i int) int64 {
		if s[i].Value.Kind() != metrics.KindUint64 {
			return 0
		}
		return int64(s[i].Value.Uint64())
	}
	return Heap{Live: v(0), InUse: v(1), Total: v(2) - v(3), Goroutines: v(4)}
}

// Sockets is the kernel's socket memory in the container ("sock" in cgroup
// v2's memory.stat under root); 0 when it is not told. It counts for the
// container's limit like the heap (qits-5389).
func Sockets(root string) int64 {
	raw, err := os.ReadFile(filepath.Join(root, "memory.stat"))
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(raw)) {
		if v, ok := strings.CutPrefix(line, "sock "); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// Pressure is true when the live heap and extra, memory outside the heap, are
// above the share (0..1) of the soft limit. Without a limit there is no
// pressure.
func Pressure(share float64, extra int64) bool {
	limit := Limit()
	if limit == math.MaxInt64 || limit <= 0 {
		return false
	}
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 {
		return false
	}
	return float64(s[0].Value.Uint64())+float64(extra) > share*float64(limit)
}
