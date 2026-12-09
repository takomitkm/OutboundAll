package delay

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayForwardsBytes(t *testing.T) {
	// Echo target.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	r, err := NewRelay("127.0.0.1:0", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for r.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if r.Addr() == "" {
		t.Fatal("relay did not start")
	}

	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hello-relay")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello-relay"))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello-relay" {
		t.Fatalf("got %q", buf)
	}
	cancel()
	r.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not stop")
	}
}

func TestRelayRequiresConfig(t *testing.T) {
	if _, err := NewRelay("", "127.0.0.1:1"); err == nil {
		t.Fatal("expected error")
	}
}
