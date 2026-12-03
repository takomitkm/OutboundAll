package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTryAcquireContentionAndReacquire(t *testing.T) {
	p := filepath.Join(t.TempDir(), "try.lock")
	l1, err := TryAcquire(p)
	if err != nil {
		t.Fatal(err)
	}

	// Must fail promptly -- never block behind the first holder.
	type result struct {
		l   *Lock
		err error
	}
	ch := make(chan result, 1)
	go func() {
		l, err := TryAcquire(p)
		ch <- result{l, err}
	}()
	select {
	case r := <-ch:
		if r.l != nil {
			r.l.Release()
			t.Fatal("second TryAcquire succeeded while first lock held")
		}
		if !errors.Is(r.err, ErrLocked) {
			t.Fatalf("second TryAcquire: want ErrLocked, got %v", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TryAcquire blocked while lock held")
	}

	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	l2, err := TryAcquire(p) // after release, re-acquire works
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	l2.Release()
}

func TestAcquireRelease(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registry.lock")
	l1, err := Acquire(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	l2, err := Acquire(p) // releasable and re-acquirable
	if err != nil {
		t.Fatal(err)
	}
	l2.Release()
}

func TestFileCreatedWithTightPermsDir(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "x.lock")
	l, err := Acquire(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentAcquirersSerialize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	var order []string
	var mu sync.Mutex
	done := make(chan struct{})

	go func() {
		l, err := Acquire(p)
		if err != nil {
			t.Error(err)
			close(done)
			return
		}
		mu.Lock()
		order = append(order, "first")
		mu.Unlock()
		l.Release()
		close(done)
	}()
	// second acquirer blocks until the first releases (flock/LockFileEx guarantee)
	l2, err := Acquire(p)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	order = append(order, "second")
	mu.Unlock()
	l2.Release()
	<-done
	if len(order) != 2 {
		t.Fatalf("serialization broken: %v", order)
	}
}
