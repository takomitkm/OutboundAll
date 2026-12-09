# Direct-path UDP probe — 2026-12-09 (non-invasive)

Purpose: check whether the local machine and the school machine can exchange
UDP packets directly through their NATs, without touching the existing SSH
reverse tunnel or installing anything.

Method:
- One ephemeral UDP socket per side; STUN binding request to
  `stun.l.google.com:19302` to discover each side's NAT-mapped endpoint.
- Endpoints exchanged through a local file / existing `school-guest` SSH command
  channel (used only to launch the probe; no tunnel/firewall/route changes).
- Both sides send `PROBE` datagrams to the peer's mapped endpoint for up to
  60 seconds and listen for `PROBE`/`ACK`.

Result (2026-12-09):
- local mapped: `183.36.189.145:45362`
- school mapped: `183.11.219.30:52343`
- **local received: 0 packets; school received: 0 packets**
- both exited `success=false`.

Interpretation:
- Raw UDP hole punching between this home network and the school network
  failed in this test. This is consistent with symmetric NAT / carrier NAT or
  restrictive UDP filtering.
- Tailscale/WireGuard direct may still succeed via UPnP/NAT-PMP or other
  endpoint discovery not exercised here; it is not proven by this probe.
- Therefore a direct peer-to-peer path between these two networks cannot be
  assumed. DERP fallback is likely; self-hosted DERP on 102 can at least keep
  the relay traffic under user control.
- The existing `school-guest` SSH connection was used only for command
  launch/read-back and remained healthy; no existing tunnel was modified.

Files:
- `local_probe.log`, `school_probe.log` — raw probe output.
- `stun_probe.py` — probe implementation (stdlib only).
- `run_stun_pair.sh` — orchestration used for the run.
