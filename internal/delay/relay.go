package delay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Relay is the Tier 3 data plane: it accepts Controller connections on the
// delay machine and re-originates a TCP connection to the Node's published
// loopback port. It is a real middlebox at the TCP layer (the Controller's
// connection terminates here), but it does not parse or terminate SSH.
type Relay struct {
	Listen      string
	Target      string
	DialTimeout time.Duration

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	wg     sync.WaitGroup
}

// NewRelay validates the relay configuration.
func NewRelay(listen, target string) (*Relay, error) {
	if listen == "" || target == "" {
		return nil, errors.New("delay-relay: listen and target are required")
	}
	return &Relay{Listen: listen, Target: target, DialTimeout: 5 * time.Second}, nil
}

// Run serves until ctx is cancelled or Close is called.
func (r *Relay) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", r.Listen)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return errors.New("delay-relay: closed")
	}
	r.ln = ln
	r.mu.Unlock()

	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			_ = c.Close()
			return nil
		}
		r.wg.Add(1)
		r.mu.Unlock()
		go func() { defer r.wg.Done(); r.handle(ctx, c) }()
	}
}

func (r *Relay) handle(ctx context.Context, in net.Conn) {
	defer in.Close()
	d := net.Dialer{Timeout: r.DialTimeout}
	out, err := d.DialContext(ctx, "tcp", r.Target)
	if err != nil {
		return
	}
	defer out.Close()

	// Cancel both sides when the context is cancelled.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = in.Close()
			_ = out.Close()
		case <-stop:
		}
	}()

	errc := make(chan error, 2)
	copyOne := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		errc <- err
	}
	go copyOne(out, in)
	go copyOne(in, out)
	for i := 0; i < 2; i++ {
		select {
		case <-errc:
		case <-ctx.Done():
			return
		}
	}
}

// Close stops accepting and waits for active relays to finish (bounded by
// connection close; callers should also cancel the Run context).
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	ln := r.ln
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	r.wg.Wait()
}

// Addr returns the bound listener address (after Run has started).
func (r *Relay) Addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return ""
	}
	return r.ln.Addr().String()
}
