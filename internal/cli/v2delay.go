package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/takomitkm/outboundall/internal/delay"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/platform"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
	controlv2 "github.com/takomitkm/outboundall/internal/transport/v2/control"
)

func delayV2Layout() (dir, storePath string) {
	dir = platform.DataDir("delay")
	return dir, filepathJoin(dir, "delay-store.json")
}

func filepathJoin(parts ...string) string {
	out := parts[0]
	for _, p := range parts[1:] {
		out = out + string(os.PathSeparator) + p
	}
	return out
}

// runV2Delay implements the delay-machine role: the path registry and the
// signed path-decision service.
func runV2Delay(args []string) error {
	if len(args) == 0 {
		return v2Usage()
	}
	switch args[0] {
	case "-h", "--help", "help":
		return v2Usage()
	case "init":
		return runV2DelayInit(args[1:])
	case "register":
		return runV2DelayRegister(args[1:])
	case "show":
		return runV2DelayShow(args[1:])
	case "path-control":
		return runV2DelayPathControl(args[1:])
	case "relay":
		return runV2DelayRelay(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 delay command %q (expected init|register|show|path-control|relay)", errs.ErrUsage, args[0])
	}
}

func runV2DelayInit(args []string) error {
	fs := flag.NewFlagSet("v2 delay init", flag.ContinueOnError)
	storePath := fs.String("store", envOr("OUTBOUNDALL_DELAY_STORE", ""), "delay store JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *storePath
	if path == "" {
		_, def := delayV2Layout()
		path = def
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: store already exists: %s", errs.ErrGeneric, path)
	}
	s, err := delay.NewStore()
	if err != nil {
		return err
	}
	if err := s.Save(path); err != nil {
		return err
	}
	pub, err := s.PublicKey()
	if err != nil {
		return err
	}
	fmt.Printf("DELAY STORE CREATED path=%s\n", path)
	fmt.Printf("DELAY PUBLIC KEY %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Println("Put the public key in the Node config transport.delay_identity and keep the store file 0600.")
	return nil
}

func runV2DelayRegister(args []string) error {
	fs := flag.NewFlagSet("v2 delay register", flag.ContinueOnError)
	storePath := fs.String("store", envOr("OUTBOUNDALL_DELAY_STORE", ""), "delay store JSON path")
	nodeID := fs.String("node", "", "node identity used in path reports")
	pubPath := fs.String("pubkey-file", "", "node report public key file (raw base64 or hex)")
	pubB64 := fs.String("pubkey", "", "node report public key (base64 or hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *storePath
	if path == "" {
		_, def := delayV2Layout()
		path = def
	}
	if *nodeID == "" {
		return fmt.Errorf("%w: --node is required", errs.ErrUsage)
	}
	raw, err := readPubKey(*pubPath, *pubB64)
	if err != nil {
		return err
	}
	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: node public key must be %d bytes, got %d", errs.ErrUsage, ed25519.PublicKeySize, len(raw))
	}
	s, err := delay.LoadStore(path)
	if err != nil {
		return err
	}
	if err := s.RegisterNode(*nodeID, ed25519.PublicKey(raw)); err != nil {
		return err
	}
	if err := s.Save(path); err != nil {
		return err
	}
	fmt.Printf("DELAY NODE REGISTERED node=%s store=%s\n", *nodeID, path)
	return nil
}

func runV2DelayShow(args []string) error {
	fs := flag.NewFlagSet("v2 delay show", flag.ContinueOnError)
	storePath := fs.String("store", envOr("OUTBOUNDALL_DELAY_STORE", ""), "delay store JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *storePath
	if path == "" {
		_, def := delayV2Layout()
		path = def
	}
	s, err := delay.LoadStore(path)
	if err != nil {
		return err
	}
	pub, err := s.PublicKey()
	if err != nil {
		return err
	}
	fmt.Printf("DELAY STORE path=%s\n", path)
	fmt.Printf("DELAY PUBLIC KEY %s\n", base64.StdEncoding.EncodeToString(pub))
	for _, id := range s.NodeIDs() {
		fmt.Printf("DELAY NODE %s\n", id)
	}
	return nil
}

// runV2DelayPathControl serves the signed path control protocol on stdin and
// stdout. It is designed to run as an SSH forced command.
func runV2DelayPathControl(args []string) error {
	fs := flag.NewFlagSet("v2 delay path-control", flag.ContinueOnError)
	storePath := fs.String("store", envOr("OUTBOUNDALL_DELAY_STORE", ""), "delay store JSON path")
	maxAge := fs.Duration("max-age", time.Minute, "maximum accepted report age")
	clockSkew := fs.Duration("clock-skew", 30*time.Second, "accepted clock skew for report timestamps")
	decisionTTL := fs.Duration("decision-ttl", 30*time.Second, "issued decision validity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *storePath
	if path == "" {
		_, def := delayV2Layout()
		path = def
	}
	s, err := delay.LoadStore(path)
	if err != nil {
		return err
	}
	dm, err := s.BuildMachine(*maxAge, *clockSkew)
	if err != nil {
		return err
	}
	h := &controlv2.Handler{
		Delay: dm, TTL: *decisionTTL,
		Persist: func(state tv2.MachineState) error {
			s.PathState = state
			return s.Save(path)
		},
	}
	if err := h.Serve(os.Stdin, os.Stdout); err != nil {
		return fmt.Errorf("v2 delay path-control: %w", err)
	}
	return nil
}

// runV2DelayRelay serves Tier 3: accept on the delay machine and relay TCP to
// the Node's published loopback port. This is a real middlebox; status/audit
// must label it as such.
func runV2DelayRelay(args []string) error {
	fs := flag.NewFlagSet("v2 delay relay", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:0", "listen address on the delay machine")
	target := fs.String("target", "", "node published loopback target (127.0.0.1:<port>)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	relay, err := delay.NewRelay(*listen, *target)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("DELAY RELAY STARTED listen=%s target=%s (application middlebox)\n", *listen, *target)
	if err := relay.Run(ctx); err != nil {
		return fmt.Errorf("v2 delay relay: %w", err)
	}
	relay.Close()
	fmt.Println("DELAY RELAY STOPPED")
	return nil
}

func readPubKey(path, inline string) ([]byte, error) {
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return decodePubKeyBytes(raw)
	}
	if inline != "" {
		return decodePubKeyBytes([]byte(inline))
	}
	return nil, fmt.Errorf("%w: --pubkey-file or --pubkey is required", errs.ErrUsage)
}

func decodePubKeyBytes(raw []byte) ([]byte, error) {
	trimmed := trimSpaceBytes(raw)
	if b, err := base64.StdEncoding.DecodeString(string(trimmed)); err == nil && len(b) == ed25519.PublicKeySize {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(string(trimmed)); err == nil && len(b) == ed25519.PublicKeySize {
		return b, nil
	}
	if b, err := hex.DecodeString(string(trimmed)); err == nil && len(b) == ed25519.PublicKeySize {
		return b, nil
	}
	return nil, fmt.Errorf("%w: not a valid ed25519 public key", errs.ErrUsage)
}

func trimSpaceBytes(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && isSpaceByte(b[start]) {
		start++
	}
	for end > start && isSpaceByte(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isSpaceByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n':
		return true
	}
	return false
}
