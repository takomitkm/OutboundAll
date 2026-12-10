package cli

import (
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/crypto"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/relay"
)

// relayPaths resolves the on-disk locations for the relay role.
func relayPaths() (store, ak, helperBin string, err error) {
	base := relayDataDir()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", "", "", err
	}
	bin, err := os.Executable()
	if err != nil {
		bin = "OutboundAll"
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		return "", "", "", herr
	}
	akPath := filepath.Join(home, ".ssh", "authorized_keys")
	// Tests (and operator-side dry runs) can redirect the AK to a sandbox file.
	// Production never sets this; the default is always the system AK.
	if custom := os.Getenv("OUTBOUNDALL_RELAY_AK"); custom != "" {
		akPath = custom
	}
	return base, akPath, bin, nil
}

func runRelayImpl(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	base, akPath, helperBin, err := relayPaths()
	if err != nil {
		return err
	}
	_ = base
	store := relay.NewStore(base+string(os.PathSeparator)+"registry.json", base+string(os.PathSeparator)+"registry.lock")
	auditPath := filepath.Join(base, "audit.jsonl")

	switch args[0] {
	case "init":
		fsInit := flag.NewFlagSet("relay init", flag.ContinueOnError)
		advertise := fsInit.String("advertise", "", "HOST:PORT nodes dial for enrollment (default: documented site address 10.101.54.192:18322; use 127.0.0.1:22 for co-located)")
		relayUser := fsInit.String("relay-user", "", "SSH account on the relay that nodes dial (default: current user)")
		nodeForwardAK := fsInit.String("node-forward-ak", "", "optional forwarding-only authorized_keys file for node tunnels")
		if err := fsInit.Parse(args[1:]); err != nil {
			return err
		}
		// registry.json default + helper path + advertising config
		err = store.WithLock(func(r *relay.Registry) error {
			r.HelperPath = helperBin
			if *advertise != "" {
				r.Advertise = *advertise
			}
			if *relayUser != "" {
				r.AdvertiseUser = *relayUser
			}
			if *nodeForwardAK != "" {
				r.NodeForwardAK = *nodeForwardAK
			}
			return nil
		})
		if err == nil && *nodeForwardAK != "" {
			// backfill existing node lines into the forwarding-only file
			raw, rerr := os.ReadFile(akPath)
			if rerr == nil {
				for _, e := range relay.Parse(string(raw)) {
					if e.Kind != "node" {
						continue
					}
					if line, ok := relay.ConvertNodeLine(e.Raw, e.Name); ok {
						if err := relay.UpsertForwardNode(*nodeForwardAK, e.Name, line); err != nil {
							return err
						}
					}
				}
			}
		}
		if err != nil {
			return err
		}
		_ = os.MkdirAll(filepath.Join(base, "backups"), 0o700)
		if _, err := os.Stat(akPath); errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("system authorized_keys missing at %s (create it first)", akPath)
		}
		fmt.Println("relay init ok: " + base)
		fmt.Println("managing system authorized_keys: " + akPath)
		return nil

	case "service-key":
		return relayServiceKey(akPath, helperBin, args[1:])

	case "classmate-key":
		return relayClassmateKey(store, akPath, helperBin, args[1:])

	case "bridge-init":
		return relayBridgeInit(store, args[1:])

	case "invite":
		return runRelayInvite(store, akPath, helperBin, auditPath, args[1:])

	case "controller-keys":
		return runRelayControllerKeys(store, akPath, args[1:])

	case "credentials":
		if len(args) < 3 {
			return fmt.Errorf("%w: credentials issue <name> [--manager-pub FILE] | credentials revoke <id>", errs.ErrUsage)
		}
		switch args[1] {
		case "issue":
			fs := flag.NewFlagSet("credentials issue", flag.ContinueOnError)
			managerPub := fs.String("manager-pub", "", "path to the controller manager public key line")
			ttlHours := fs.Int("ttl-hours", 24, "credential lifetime in hours (default 24; max 8760)")
			if err := fs.Parse(args[3:]); err != nil {
				return err
			}
			if *ttlHours <= 0 || *ttlHours > maxCredentialTTLHours {
				return fmt.Errorf("%w: --ttl-hours must be between 1 and %d", errs.ErrUsage, maxCredentialTTLHours)
			}
			return relayCredentialIssue(store, akPath, helperBin, auditPath, args[2], *managerPub, time.Duration(*ttlHours)*time.Hour)
		case "revoke":
			return relayCredentialRevoke(store, akPath, auditPath, args[2])
		default:
			return fmt.Errorf("%w: unknown credentials verb %q", errs.ErrUsage, args[1])
		}

	case "enroll":
		// `relay enroll <name>` issues a credential for <name> (spec §5.2 uses this form too)
		// This shortcut always uses the default 24h lifetime.
		return relayCredentialIssue(store, akPath, helperBin, auditPath, args[1], "", 0)

	case "list":
		r, err := store.Load()
		if err != nil {
			return err
		}
		fmt.Printf("%-24s %-8s %-6s %-6s %-20s %s\n", "NODE", "STATE", "APP", "SSH", "TUNNEL-FP", "HW")
		for name, n := range r.Nodes {
			hw := "-"
			if n.Hardware.UUID != "" {
				hw = "uuid✓"
			}
			fmt.Printf("%-24s %-8s %-6d %-6d %-20s %s\n", name, n.State, n.Ports.App, n.Ports.SSH, short(n.TunnelKeyFP, 18), hw)
		}
		return nil

	case "inspect":
		if len(args) < 2 {
			return fmt.Errorf("%w: inspect <name>", errs.ErrUsage)
		}
		r, err := store.Load()
		if err != nil {
			return err
		}
		n, ok := r.Nodes[args[1]]
		if !ok {
			return fmt.Errorf("node %q not found", args[1])
		}
		raw, _ := json.MarshalIndent(n, "", "  ")
		fmt.Println(string(raw))
		return nil

	case "migrate-legacy":
		// import legacy magpie-node-* / magpie-tunnel-node-* AK lines + old
		// machines.json into the new registry, rewriting ONLY the forced command
		// (same key, same ports -- running tunnels are never disturbed)
		oldAK := ""
		if len(args) > 1 {
			oldAK = args[1]
		}
		return relayMigrateLegacy(store, akPath, helperBin, base, oldAK, auditPath)

	case "ports":
		r, err := store.Load()
		if err != nil {
			return err
		}
		for _, p := range relay.UsedPorts(r) {
			fmt.Println(p)
		}
		return nil

	case "revoke":
		if len(args) < 2 {
			return fmt.Errorf("%w: revoke <name>", errs.ErrUsage)
		}
		return relayRevoke(store, akPath, auditPath, args[1])

	case "purge":
		// permanently delete a REVOKED node's tombstone. Active nodes are refused
		// so a typo can never free a live production node's registration.
		if len(args) < 2 {
			return fmt.Errorf("%w: purge <name>", errs.ErrUsage)
		}
		return relayPurge(store, akPath, auditPath, args[1])

	case "serve":
		fs := flag.NewFlagSet("relay serve", flag.ContinueOnError)
		addr := fs.String("addr", "127.0.0.1:18080", "listen address (loopback by default; terminate TLS in a reverse proxy)")
		install := fs.String("install-script", "", "path to install.ps1 served at /install.ps1")
		publicBase := fs.String("public-base-url", "", "external URL to inject into install.ps1 (e.g. http://10.101.54.192:18223); empty = derive from request")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		srv := &relay.HTTPServer{Store: store, AKPath: akPath, HelperPath: helperBin, Now: time.Now, LivePorts: func() []int { return livePorts() }, PublicBaseURL: *publicBase}
		if *install != "" {
			raw, err := os.ReadFile(*install)
			if err != nil {
				return err
			}
			srv.InstallPS1 = raw
		}
		fmt.Println("invite server listening on " + *addr + " (put TLS in front; loopback only)")
		return srv.Serve(*addr)

	case "audit":
		fs := flag.NewFlagSet("audit", flag.ContinueOnError)
		last := fs.Int("last", 50, "show only the last N events")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *last <= 0 {
			return fmt.Errorf("%w: --last must be positive", errs.ErrUsage)
		}
		events, err := relay.ReadAudit(auditPath, *last)
		if err != nil {
			return err
		}
		for _, ev := range events {
			b, _ := json.Marshal(ev)
			fmt.Println(string(b))
		}
		return nil

	case "reconcile", "verify":
		return fmt.Errorf("%w: relay %s lands in Phase 6/9 (needs node channel)", errs.ErrNotImplemented, args[0])

	default:
		return fmt.Errorf("%w: unknown relay subcommand %q", errs.ErrUsage, args[0])
	}
}

const maxCredentialTTLHours = 8760 // one year: sanity bound for --ttl-hours

// relayServiceKey creates a dedicated, shell-less SSH identity for OutboundAll
// service queries (controller-keys / node-list). It never touches the user's
// normal login keys and requires no root: the generated AK line is printed for
// the relay administrator to append to the account's authorized_keys.
func relayServiceKey(akPath, helperBin string, args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("%w: relay service-key init [--out DIR] [--append]", errs.ErrUsage)
	}
	fs := flag.NewFlagSet("service-key init", flag.ContinueOnError)
	outDir := fs.String("out", "", "directory for service.key / service.pub (default: relay data dir)")
	appendAK := fs.Bool("append", false, "append the restricted line to the relay authorized_keys")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	dir := *outDir
	if dir == "" {
		dir = relayDataDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	kp, err := crypto.Generate("OutboundAll-service")
	if err != nil {
		return err
	}
	privPath := filepath.Join(dir, "service.key")
	pubPath := filepath.Join(dir, "service.pub")
	if err := os.WriteFile(privPath, []byte(kp.Private), 0o600); err != nil {
		return err
	}
	if err := platform.HardenFile(privPath); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(kp.Public.Line()+"\n"), 0o644); err != nil {
		return err
	}
	line := relay.ServiceKeyLine(helperBin, kp.Public)
	if *appendAK {
		if err := appendAKLine(akPath, line); err != nil {
			return err
		}
		fmt.Println("SERVICE-KEY AK appended to " + akPath)
	} else {
		fmt.Println("Append this line to the relay account's ~/.ssh/authorized_keys:")
		fmt.Println(line)
	}
	fmt.Println("SERVICE-KEY-PRIV = " + privPath)
	fmt.Println("SERVICE-KEY-PUB  = " + pubPath)
	fmt.Println("This key has NO shell: restrict + forced relay-helper service only.")
	return nil
}

// relayClassmateKey creates a jump-only key for a classmate: it can ProxyJump
// to the relay's node loopback ports but cannot obtain a relay shell.
func relayClassmateKey(store *relay.Store, akPath, helperBin string, args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("%w: relay classmate-key init [--out DIR] [--append]", errs.ErrUsage)
	}
	fs := flag.NewFlagSet("classmate-key init", flag.ContinueOnError)
	outDir := fs.String("out", "", "directory for classmate.key / classmate.pub")
	appendAK := fs.Bool("append", true, "append the jump-only line to the relay authorized_keys")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	dir := *outDir
	if dir == "" {
		dir = relayDataDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	kp, err := crypto.Generate("OutboundAll-classmate")
	if err != nil {
		return err
	}
	priv := filepath.Join(dir, "classmate.key")
	pub := filepath.Join(dir, "classmate.pub")
	if err := os.WriteFile(priv, []byte(kp.Private), 0o600); err != nil {
		return err
	}
	if err := platform.HardenFile(priv); err != nil {
		return err
	}
	if err := os.WriteFile(pub, []byte(kp.Public.Line()+"\n"), 0o644); err != nil {
		return err
	}
	var ports []int
	r, lerr := store.Load()
	if lerr == nil {
		for _, n := range r.Nodes {
			if n.State == "active" {
				ports = append(ports, n.Ports.SSH)
			}
		}
	}
	line := relay.ClassmateKeyLine(helperBin, ports, kp.Public)
	if *appendAK {
		if err := appendAKLine(akPath, line); err != nil {
			return err
		}
		fmt.Println("CLASSMATE AK appended (jump-only; shell denied)")
	} else {
		fmt.Println("Append this line to the relay authorized_keys:")
		fmt.Println(line)
	}
	fmt.Println("CLASSMATE-KEY-PRIV = " + priv)
	fmt.Println("CLASSMATE-KEY-PUB  = " + pub)
	fmt.Println("Permits ProxyJump to node ports only; `relay-helper deny` blocks shell.")
	return nil
}

// relayBridgeInit configures the password bridge: public host/port/user,
// the bridge key path (owned by oabridge) and the world-readable node map.
func relayBridgeInit(store *relay.Store, args []string) error {
	fs := flag.NewFlagSet("bridge-init", flag.ContinueOnError)
	host := fs.String("host", "", "public host classmates dial (required)")
	port := fs.Int("port", 18222, "public SSH port of the bridge")
	user := fs.String("user", "oabridge", "relay password account")
	password := fs.String("password", "", "password for the bridge account (required)")
	keyPath := fs.String("key", "/home/oabridge/.ssh/bridge.key", "relay-held bridge private key")
	pubPath := fs.String("pub", "/home/oabridge/.ssh/bridge.key.pub", "bridge public key")
	mapPath := fs.String("map", "/var/lib/outboundall/bridge.json", "world-readable node map")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *host == "" || *password == "" {
		return fmt.Errorf("%w: bridge-init needs --host and --password", errs.ErrUsage)
	}
	if *port <= 0 || *port > 65535 {
		return fmt.Errorf("%w: bad --port", errs.ErrUsage)
	}
	err := store.WithLock(func(r *relay.Registry) error {
		r.Bridge = relay.BridgeConfig{
			Host: *host, Port: *port, User: *user, Password: *password,
			KeyPath: *keyPath, PubPath: *pubPath, MapPath: *mapPath,
		}
		return relay.WriteBridgeMap(*mapPath, r)
	})
	if err != nil {
		return err
	}
	fmt.Printf("BRIDGE = %s@%s:%d\n", *user, *host, *port)
	fmt.Println("BRIDGE-MAP = " + *mapPath)
	fmt.Println("Note: the oabridge account must have a forced command `relay-helper bridge`.")
	return nil
}

func runRelayInvite(store *relay.Store, akPath, helperBin, auditPath string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: relay invite create|list|revoke", errs.ErrUsage)
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("relay invite create", flag.ContinueOnError)
		ttl := fs.Duration("ttl", 15*time.Minute, "invitation lifetime")
		uses := fs.Int("uses", 1, "maximum redemptions")
		prefix := fs.String("prefix", "node", "generated node name prefix")
		installURL := fs.String("install-url", "", "base URL of install.ps1 (prints a one-line PowerShell command)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *ttl <= 0 || *ttl > 24*time.Hour || *uses < 1 || *uses > 100 {
			return fmt.Errorf("%w: invalid --ttl/--uses", errs.ErrUsage)
		}
		id, token, err := store.CreateInvitation(*ttl, *uses, *prefix)
		if err != nil {
			return err
		}
		kp, err := crypto.Generate("OutboundAll-invite-" + id)
		if err != nil {
			return err
		}
		if err := appendAKLine(akPath, relay.InviteKeyLine(helperBin, id, kp.Public)); err != nil {
			return err
		}
		if auditPath != "" {
			_ = relay.AppendAudit(auditPath, relay.AuditEvent{
				Event: "invite.create", Node: id,
				Detail: fmt.Sprintf("ttl=%s uses=%d", *ttl, *uses),
			})
		}
		fmt.Println("INVITE-ID   = " + id)
		fmt.Println("TOKEN       = " + token)
		fmt.Println("EXPIRES-IN  = " + (*ttl).String())
		if *installURL != "" {
			sep := "?"
			if strings.Contains(*installURL, "?") {
				sep = "&"
			}
			fmt.Println("POWERSHELL  = irm '" + *installURL + sep + "token=" + token + "&invite=" + id + "' | iex")
		}
		return nil
	case "list":
		r, err := store.Load()
		if err != nil {
			return err
		}
		fmt.Printf("%-22s %-10s %-6s %-24s %s\n", "ID", "USES", "STATE", "EXPIRES", "PREFIX")
		for id, inv := range r.Invitations {
			state := "active"
			if inv.Revoked || inv.Uses >= inv.MaxUses {
				state = "spent"
			}
			fmt.Printf("%-22s %d/%d     %-10s %-24s %s\n", id, inv.Uses, inv.MaxUses, state, inv.ExpiresAt, inv.NodePrefix)
		}
		return nil
	case "revoke":
		if len(args) < 2 {
			return fmt.Errorf("%w: relay invite revoke <id>", errs.ErrUsage)
		}
		raw, err := os.ReadFile(akPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		entries := relay.Parse(string(raw))
		kept := make([]relay.Entry, 0, len(entries))
		for _, e := range entries {
			if strings.Contains(e.Raw, "OutboundAll-invite-"+args[1]) {
				continue
			}
			kept = append(kept, e)
		}
		if err := relay.WriteWithBackup(akPath, relay.Render(kept)); err != nil {
			return err
		}
		return store.WithLock(func(r *relay.Registry) error {
			if inv := r.Invitations[args[1]]; inv != nil {
				inv.Revoked = true
			}
			return nil
		})
	default:
		return fmt.Errorf("%w: unknown invite verb %q", errs.ErrUsage, args[0])
	}
}

func runRelayControllerKeys(store *relay.Store, akPath string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: relay controller-keys sync|list|add|remove", errs.ErrUsage)
	}
	switch args[0] {
	case "sync":
		raw, err := os.ReadFile(akPath)
		if err != nil {
			return err
		}
		keys := relay.ControllerPublicKeys(string(raw))
		err = store.WithLock(func(r *relay.Registry) error {
			next := map[string]*relay.ControllerKey{}
			now := time.Now().UTC().Format(time.RFC3339)
			for _, k := range keys {
				old := r.ControllerKeys[k.Fingerprint]
				if old != nil && old.Source == "admin" {
					next[k.Fingerprint] = old
					continue
				}
				k.AddedAt = now
				next[k.Fingerprint] = &k
			}
			for fp, k := range r.ControllerKeys {
				if k.Source == "admin" {
					if _, exists := next[fp]; !exists {
						next[fp] = k
					}
				}
			}
			r.ControllerKeys = next
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Printf("controller keys synced: %d authorized\n", len(keys))
		return nil
	case "list":
		r, err := store.Load()
		if err != nil {
			return err
		}
		for fp, k := range r.ControllerKeys {
			fmt.Printf("%s  %-16s %s\n", fp, k.Source, k.Comment)
		}
		return nil
	case "add":
		if len(args) < 3 {
			return fmt.Errorf("%w: relay controller-keys add <name> <public-key-line>", errs.ErrUsage)
		}
		pub, err := crypto.ParsePublicKeyLine(args[2])
		if err != nil {
			return err
		}
		fp := pub.Fingerprint()
		return store.WithLock(func(r *relay.Registry) error {
			r.ControllerKeys[fp] = &relay.ControllerKey{
				Fingerprint: fp, PublicLine: pub.Type + " " + base64.StdEncoding.EncodeToString(pub.Blob),
				Comment: args[1], Source: "admin", AddedAt: time.Now().UTC().Format(time.RFC3339),
			}
			return nil
		})
	case "remove":
		if len(args) < 2 {
			return fmt.Errorf("%w: relay controller-keys remove <fingerprint>", errs.ErrUsage)
		}
		return store.WithLock(func(r *relay.Registry) error {
			if k := r.ControllerKeys[args[1]]; k != nil && k.Source == "admin" {
				k.Source = "admin-removed"
			}
			delete(r.ControllerKeys, args[1])
			return nil
		})
	default:
		return fmt.Errorf("%w: unknown controller-keys verb %q", errs.ErrUsage, args[0])
	}
}

func appendAKLine(path, line string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries := relay.Parse(string(raw))
	entries = append(entries, relay.Entry{Raw: line, Kind: "other"})
	return relay.WriteWithBackup(path, relay.Render(entries))
}

func relayCredentialIssue(store *relay.Store, akPath, helperBin, auditPath, name string, managerPubPath string, ttl time.Duration) error {
	kp, err := crypto.Generate("OutboundAll-credential")
	if err != nil {
		return err
	}
	credID := "cred-" + randHex(6)
	now := time.Now().UTC()
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	exp := now.Add(ttl).Format(time.RFC3339)
	managerPub := ""
	if managerPubPath != "" {
		raw, err := os.ReadFile(managerPubPath)
		if err != nil {
			return fmt.Errorf("manager-pub: %w", err)
		}
		managerPub = strings.TrimSpace(string(raw))
	} else if raw, err := os.ReadFile(filepath.Join(platform.DataDir("relay"), "manager.pub")); err == nil {
		managerPub = strings.TrimSpace(string(raw))
	}
	var credB64 string
	err = store.WithLock(func(r *relay.Registry) error {
		// idempotent: an existing node keeps its ports
		ports, err := relay.AllocatePair(r, relay.UsedPorts(r), livePorts())
		if err != nil {
			return err
		}
		n := r.Nodes[name]
		if n == nil {
			n = &relay.NodeRecord{Ports: ports, RegisteredAt: time.Now().UTC().Format(time.RFC3339)}
			r.Nodes[name] = n
		} else {
			n.CredentialID = credID
		}
		if n.State == "" || n.State == "revoked" {
			n.State = "pending"
		}
		n.CredentialID = credID
		r.Credentials[credID] = &relay.Credential{
			Node:      name,
			PubKeyFP:  kp.Public.Fingerprint(),
			ExpiresAt: exp,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		raw, rerr := os.ReadFile(akPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		entries := relay.Parse(string(raw))
		entries = append(entries, relay.Entry{Raw: relay.CredentialLine(helperBin, credID, kp.Public), Kind: "credential", Name: credID})
		if err := relay.WriteWithBackup(akPath, relay.Render(entries)); err != nil {
			return err
		}
		doc := map[string]any{
			"credential_version":      1,
			"node_name":               name,
			"private_key_openssh_b64": base64.StdEncoding.EncodeToString([]byte(kp.Private)),
			"manager_pubkey":          managerPub,
			"ports_ssh":               n.Ports.SSH,
			"ports_app":               n.Ports.App,
			"relay_address":           advertiseAddr(r),
			"relay_port":              advertisePort(r),
			"relay_user":              advertiseUser(r),
			"expires_at":              exp,
		}
		docB, _ := json.MarshalIndent(doc, "", "  ")
		credB64 = base64.StdEncoding.EncodeToString(docB)
		return nil
	})
	if err != nil {
		return err
	}
	if auditPath != "" {
		if aerr := relay.AppendAudit(auditPath, relay.AuditEvent{
			At:     now.Format(time.RFC3339),
			Event:  "credential.issue",
			Node:   name,
			Detail: "credential=" + credID + " expires=" + exp,
		}); aerr != nil {
			return aerr
		}
	}
	fmt.Println("CREDENTIAL-B64 = " + credB64)
	fmt.Println("feed it to: OutboundAll node install --credential <that b64 or file>")
	return nil
}

func relayCredentialRevoke(store *relay.Store, akPath, auditPath, credID string) error {
	err := store.WithLock(func(r *relay.Registry) error {
		if c, ok := r.Credentials[credID]; ok {
			delete(r.Credentials, credID)
			_ = c
		} else {
			return fmt.Errorf("credential %s not found", credID)
		}
		raw, err := os.ReadFile(akPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		entries := relay.Parse(string(raw))
		entries, removed := relay.RemoveCredential(entries, credID)
		if !removed {
			fmt.Println("credential AK line already absent")
		}
		return relay.WriteWithBackup(akPath, relay.Render(entries))
	})
	if err != nil {
		return err
	}
	if auditPath != "" {
		return relay.AppendAudit(auditPath, relay.AuditEvent{Event: "credential.revoke", Node: credID})
	}
	return nil
}

func relayRevoke(store *relay.Store, akPath, auditPath, name string) error {
	credIDs := []string{}
	err := store.WithLock(func(r *relay.Registry) error {
		n, ok := r.Nodes[name]
		if !ok {
			return fmt.Errorf("node %s not found", name)
		}
		n.State = "revoked"
		// P1: a still-unused enrollment credential bound to this node could
		// otherwise resurrect it (EnrollCommand used to set State=active without
		// checking). Retire every credential of this node alongside the node key,
		// and remove their authorized_keys lines. Both the helper guard and this
		// cleanup are required for defence in depth.
		for id, c := range r.Credentials {
			if c.Node == name {
				credIDs = append(credIDs, id)
				delete(r.Credentials, id)
			}
		}
		// invalidate any stale binding left on the tombstone
		n.CredentialID = ""
		raw, err := os.ReadFile(akPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		entries := relay.Parse(string(raw))
		entries, removed := relay.RemoveNode(entries, name)
		if !removed {
			fmt.Println("node AK line already absent")
		}
		for _, id := range credIDs {
			entries, _ = relay.RemoveCredential(entries, id)
		}
		if err := relay.WriteWithBackup(akPath, relay.Render(entries)); err != nil {
			return err
		}
		if r.NodeForwardAK != "" {
			if err := relay.RemoveForwardNode(r.NodeForwardAK, name); err != nil {
				return err
			}
		}
		fmt.Printf("revoked %s (ports %d/%d freed; %d enrollment credential(s) retired)\n",
			name, n.Ports.App, n.Ports.SSH, len(credIDs))
		return nil
	})
	if err != nil {
		return err
	}
	if auditPath != "" {
		return relay.AppendAudit(auditPath, relay.AuditEvent{
			Event:  "node.revoke",
			Node:   name,
			Detail: fmt.Sprintf("credentials=%d", len(credIDs)),
		})
	}
	return nil
}

// relayPurge removes a revoked node's registry tombstone AND every credential
// still bound to it -- including the corresponding authorized_keys lines, so no
// dead public key is left trusted by sshd (review finding P2). It refuses
// active/pending nodes deliberately: purging a live node would silently free its
// port pair for another enrollment.
func relayPurge(store *relay.Store, akPath, auditPath, name string) error {
	credIDs := []string{}
	err := store.WithLock(func(r *relay.Registry) error {
		n, ok := r.Nodes[name]
		if !ok {
			return fmt.Errorf("node %s not found", name)
		}
		if n.State != "revoked" {
			return fmt.Errorf("refusing to purge node %s in state %q (revoke it first)", name, n.State)
		}
		delete(r.Nodes, name)
		for id, c := range r.Credentials {
			if c.Node == name {
				credIDs = append(credIDs, id)
				delete(r.Credentials, id)
			}
		}
		// remove the credential AK lines too: registry and sshd must agree
		if len(credIDs) > 0 {
			raw, err := os.ReadFile(akPath)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			entries := relay.Parse(string(raw))
			for _, id := range credIDs {
				entries, _ = relay.RemoveCredential(entries, id)
			}
			if err := relay.WriteWithBackup(akPath, relay.Render(entries)); err != nil {
				return err
			}
		}
		fmt.Printf("purged %s (tombstone + %d credential(s) + their AK lines removed; ports %d/%d free for reuse)\n",
			name, len(credIDs), n.Ports.App, n.Ports.SSH)
		return nil
	})
	if err != nil {
		return err
	}
	if auditPath != "" {
		return relay.AppendAudit(auditPath, relay.AuditEvent{
			Event:  "node.purge",
			Node:   name,
			Detail: fmt.Sprintf("credentials=%d", len(credIDs)),
		})
	}
	return nil
}

func runRelayHelperImpl(args []string) error {
	fs := flag.NewFlagSet("relay-helper", flag.ContinueOnError)
	port := fs.Int("port", 0, "ssh port baked into the caller's authorized_keys line")
	cred := fs.String("credential", "", "credential id baked into the caller's authorized_keys line")
	invite := fs.String("invite", "", "invitation id baked into the caller's authorized_keys line")
	akPath := fs.String("ak", "", "system authorized_keys path (defaults to ~/.ssh/authorized_keys)")
	base := relayDataDir()
	fs.StringVar(&base, "base", base, "relay data dir")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *akPath == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return herr
		}
		*akPath = filepath.Join(home, ".ssh", "authorized_keys")
	}
	original := os.Getenv("SSH_ORIGINAL_COMMAND")
	store := relay.NewStore(base+string(os.PathSeparator)+"registry.json", base+string(os.PathSeparator)+"registry.lock")
	h := &relay.Helper{
		Store:      store,
		AKPath:     *akPath,
		AuditPath:  filepath.Join(base, "audit.jsonl"),
		OpenSSHZip: base + string(os.PathSeparator) + "openssh/OpenSSH-Win64.zip",
		Now:        time.Now,
	}
	verb := ""
	if fs.NArg() > 0 {
		verb = fs.Arg(0) // positional form: relay-helper enroll|tunnel ...
	}
	switch {
	case *invite != "" || verb == "redeem":
		out, code := h.RedeemInvite(*invite, original)
		fmt.Print(out)
		if code != 0 {
			os.Exit(code)
		}
	case *cred != "" || verb == "enroll":
		out, code := h.EnrollCommand(*cred, original)
		fmt.Print(out)
		if code != 0 {
			os.Exit(code)
		}
	case *port != 0 || verb == "tunnel":
		out, code := h.TunnelCommand(*port, original)
		if out != "" {
			fmt.Print(out)
		}
		if code != 0 {
			os.Exit(code)
		}
	case verb == "service":
		out, code := h.ServiceCommand(original)
		fmt.Print(out)
		if code != 0 {
			os.Exit(code)
		}
	case verb == "deny":
		// forced command for jump-only classmate keys: never give a shell
		fmt.Println("DENY: this key is jump-only (no shell)")
		os.Exit(1)
	case verb == "node-ak":
		// AuthorizedKeysCommand for the forwarding-only account: print the
		// relay-managed AK file (owned by the relay user, read by root).
		// Default location is the relay data dir (~/.OutboundAll, or
		// OUTBOUNDALL_DATA_DIR), so it never depends on a hard-coded home path.
		akPath := os.Getenv("OUTBOUNDALL_NODE_AK")
		if akPath == "" {
			akPath = filepath.Join(base, "oanode_authorized_keys")
		}
		if fs.NArg() < 2 || fs.Arg(1) != "oanode" {
			os.Exit(0)
		}
		raw, rerr := os.ReadFile(akPath)
		if rerr != nil {
			os.Exit(0)
		}
		os.Stdout.Write(raw)
		os.Exit(0)
	case verb == "bridge":
		// forced command for the oabridge password account: bridge the session
		// to the requested node's loopback sshd with the relay-held bridge key.
		// Runs as oabridge, so it reads ONLY the world-readable map + key paths
		// configured via flags/env (never the 0700 relay registry).
		node, perr := relay.ParseBridgeCommand(original)
		if perr != nil {
			fmt.Fprintln(os.Stderr, "DENY: expected `connect <node>`")
			os.Exit(1)
		}
		mapPath := os.Getenv("OUTBOUNDALL_BRIDGE_MAP")
		if mapPath == "" {
			mapPath = "/var/lib/outboundall/bridge.json"
		}
		keyPath := os.Getenv("OUTBOUNDALL_BRIDGE_KEY")
		if keyPath == "" {
			keyPath = "/home/oabridge/.ssh/bridge.key"
		}
		target, terr := h.BridgeTarget(node, mapPath)
		if terr != nil {
			fmt.Fprintln(os.Stderr, "DENY: "+terr.Error())
			os.Exit(1)
		}
		if _, kerr := os.Stat(keyPath); kerr != nil {
			fmt.Fprintln(os.Stderr, "DENY: bridge key missing on relay")
			os.Exit(1)
		}
		bridgeArgs := []string{
			"-tt", "-p", fmt.Sprint(target.Port), "-i", keyPath,
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
			"-o", "UserKnownHostsFile=/home/oabridge/.ssh/bridge_known_hosts",
			target.User + "@127.0.0.1",
		}
		bridgeCmd := exec.Command("ssh", bridgeArgs...)
		bridgeCmd.Stdin, bridgeCmd.Stdout, bridgeCmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if rerr := bridgeCmd.Run(); rerr != nil {
			os.Exit(1)
		}
		os.Exit(0)
	default:
		return fmt.Errorf("%w: relay-helper needs enroll --credential <id> | tunnel --port <p> | redeem --invite <id> | service | deny", errs.ErrUsage)
	}
	return nil
}

func livePorts() []int {
	out, err := exec.Command("ss", "-ltn").Output()
	if err != nil {
		return nil
	}
	// single source of truth: relay.LivePortsFromSS handles wildcard/IPv6 binds
	var ports []int
	for _, s := range relay.LivePortsFromSS(string(out)) {
		p := 0
		for _, r := range s {
			p = p*10 + int(r-'0')
		}
		if p > 0 {
			ports = append(ports, p)
		}
	}
	return ports
}

// advertiseUser is the SSH account on the relay that nodes dial. Configurable
// via `relay init --relay-user`; falls back to the process user (which is the
// relay account on a normal deployment), then to the legacy "user" default.
func advertiseUser(r *relay.Registry) string {
	if r != nil && r.AdvertiseUser != "" {
		return r.AdvertiseUser
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	return "user"
}

// advertiseAddr returns the HOST part only (port comes from advertisePort).
// The default is the documented site address; override with `relay init --advertise`
// (e.g. 127.0.0.1:22 when controller/relay/node share a host).
func advertiseAddr(r *relay.Registry) string {
	full := "10.101.54.192"
	if r != nil && r.Advertise != "" {
		full = r.Advertise
	}
	if i := strings.LastIndex(full, ":"); i >= 0 {
		port := full[i+1:]
		numeric := true
		for _, c := range port {
			if c < '0' || c > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			return full[:i]
		}
	}
	return full
}

// advertisePort derives the ssh port from the advertised address (default 18322
// for the public address, 22 for a bare loopback co-located relay).
func advertisePort(r *relay.Registry) int {
	addr := advertiseAddr(r)
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		p := 0
		for _, c := range addr[i+1:] {
			if c < '0' || c > '9' {
				p = 0
				break
			}
			p = p*10 + int(c-'0')
		}
		if p > 0 {
			return p
		}
	}
	if addr == "127.0.0.1" {
		return 22
	}
	return 18322
}

// relayDataDir is ALWAYS ~/.OutboundAll on the relay machine -- it must not honor
// OUTBOUNDALL_DATA_DIR (that override exists for node/controller testing; the helper
// runs under sshd whose env never matches the caller's shell, and a mismatch makes
// credentials "unknown"). Explicit --base still wins for tests.
func relayDataDir() string {
	if custom := os.Getenv("OUTBOUNDALL_RELAY_DIR"); custom != "" {
		return custom
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return platform.DataDir("relay")
	}
	return filepath.Join(home, ".OutboundAll")
}

func randHex(n int) string {
	const hex = "0123456789abcdef"
	b := make([]byte, n)
	_, _ = cryptorand.Read(b)
	for i := range b {
		b[i] = hex[int(b[i])%16]
	}
	return string(b)
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
