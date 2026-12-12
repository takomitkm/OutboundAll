# Peer Relay relay-to-self E2E (native Tailscale CLI)

Reproducible **network-environment** verification for direct → native Peer
Relay (destination node relays to itself) → DERP. One Linux host, three
uniquely-owned network namespaces, no third relay machine. This harness runs
standalone `tailscaled` 1.106.4; it is **not** the embedded OutboundAll
`tsnet.Provider` and **not** the full SSH application path.

## What it proves

- A is both the target node and its own Tailscale Peer Relay server.
- B reaches A through A's own relay when only the direct A↔B UDP tuple is
  blocked; the path is reported from Tailscale runtime diagnostics.
- DERP remains the final fallback; direct recovers when the block lifts.
- Negative authorization: direct A↔C is **also blocked**, so C must relay
  through A or fall back to DERP. Untagged C gets no relay allocation; A's
  session table shows B present and C absent.

## What it does NOT prove

- Not a real two-router Easy-NAT + Hard-NAT Internet test (`tc` on one host).
- Does not exercise OutboundAll's SSH User CA, host-key pinning, PQ KEX, or
  revocation. Those are covered by Go integration tests.
- Does not prove embedded `tsnet.Provider` restart recovery; that is the
  environment-gated Go live test `TestProviderPeerRelayLive`.

## Prerequisites

- Root on Linux; `ip`, `tc`, `openssl`, `curl`, `python3`, `sha256sum`.
- Pinned, checksum-verified binaries via `fetch-deps.sh` (Tailscale 1.106.4,
  Headscale v0.29.8).

## Run

```bash
scripts/e2e/peerrelay/fetch-deps.sh
sudo scripts/e2e/peerrelay/setup.sh     # prints run id + private run dir
sudo scripts/e2e/peerrelay/accept.sh    # cleans only its own run; nonzero on failure
# If setup was aborted before accept, clean a specific run explicitly:
sudo PEERRELAY_RUN_ID=<run-id> scripts/e2e/peerrelay/cleanup.sh
```

## Ownership and cleanup safety

- Each setup creates a unique `RUN_ID`; namespaces, bridge, veths, state dirs,
  and PIDs are derived from it and written to `<run-dir>/manifest.sh`.
- Before any host change, setup rejects pre-existing resources with the same
  names and picks a conflict-free `10.210.x.0/24` (never the host default route).
- Cleanup reads the manifest, validates paths are inside the run directory,
  verifies process cmdlines reference the run-owned paths, and removes only
  manifest-listed resources. No shared hard-coded paths, no wildcard deletion.
- `accept.sh` cleans only its own run on success or failure and archives
  non-secret evidence to `docs/v2-evidence/peerrelay/<run-id>/`.

## Topology (per run)

| endpoint | address | role |
|---|---|---|
| `<run>-br` | `10.210.N.254` | bridge, Headscale control + embedded DERP |
| `<run>-a` | `10.210.N.10` | target + Peer Relay (UDP/40000), `tag:peer-relay` |
| `<run>-b` | `10.210.N.11` | client, `tag:peer-relay-client` |
| `<run>-c` | `10.210.N.12` | untagged, unauthorized (negative test) |

## Least-privilege policy

Tag-based grants only; `autogroup:member` is rejected by setup. See
`docs/V2_PEER_RELAY_SELF.md`.
