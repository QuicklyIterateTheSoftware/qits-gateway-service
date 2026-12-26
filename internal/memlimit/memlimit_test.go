package memlimit

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestHard(t *testing.T) {
	v2 := t.TempDir()
	os.WriteFile(filepath.Join(v2, "memory.max"), []byte("536870912\n"), 0o644)
	if n, ok := Hard(v2); !ok || n != 512<<20 {
		t.Fatalf("v2: %d %v", n, ok)
	}
	none := t.TempDir()
	os.WriteFile(filepath.Join(none, "memory.max"), []byte("max\n"), 0o644)
	if _, ok := Hard(none); ok {
		t.Fatal("max is no limit")
	}
	v1 := t.TempDir()
	os.MkdirAll(filepath.Join(v1, "memory"), 0o755)
	os.WriteFile(filepath.Join(v1, "memory", "memory.limit_in_bytes"), []byte("9223372036854771712\n"), 0o644)
	if _, ok := Hard(v1); ok {
		t.Fatal("cgroup v1's huge number is no limit")
	}
	os.WriteFile(filepath.Join(v1, "memory", "memory.limit_in_bytes"), []byte("134217728\n"), 0o644)
	if n, ok := Hard(v1); !ok || n != 128<<20 {
		t.Fatalf("v1: %d %v", n, ok)
	}
	if _, ok := Hard(t.TempDir()); ok {
		t.Fatal("no file is no limit")
	}
}

func TestSoft(t *testing.T) {
	for _, c := range []struct{ hard, want int64 }{
		{512 << 20, 512<<20 - (512<<20)/5},
		{128 << 20, 96 << 20},
		{48 << 20, 24 << 20},
	} {
		if got := Soft(c.hard); got != c.want {
			t.Errorf("Soft(%d) = %d, want %d", c.hard, got, c.want)
		}
	}
}

func TestApplyOnlyLowers(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "memory.max"), []byte("536870912\n"), 0o644)

	debug.SetMemoryLimit(math.MaxInt64)
	if hard, soft := Apply(dir); hard != 512<<20 || soft != Soft(512<<20) || Limit() != soft {
		t.Fatalf("apply: hard %d soft %d limit %d", hard, soft, Limit())
	}
	debug.SetMemoryLimit(100 << 20) // a lower GOMEMLIMIT stays
	if _, soft := Apply(dir); soft != 100<<20 || Limit() != 100<<20 {
		t.Fatalf("a lower limit was raised to %d", Limit())
	}
	if Read().Goroutines <= 0 || Read().Total <= 0 {
		t.Fatalf("heap read: %+v", Read())
	}
}

func TestSockets(t *testing.T) {
	dir := t.TempDir()
	if n := Sockets(dir); n != 0 {
		t.Fatalf("without memory.stat: %d", n)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.stat"), []byte("anon 5\nsock 4096\nshmem 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := Sockets(dir); n != 4096 {
		t.Fatalf("sockets: %d, want 4096", n)
	}
}
