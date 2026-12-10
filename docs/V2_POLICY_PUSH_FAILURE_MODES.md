# V2 policy distribution — failure modes and tests (2026-12-11)

Scope: the signed Control→Node admission policy. Control signs a
`PolicyDocument` with an ed25519 key; the Node fetches it on demand
(`/policy`), verifies it against a pinned public key, applies it to its v3
registry, and retries the admission once. Device grants are registered on
Control through the authenticated `/admin/policy` surface.

Trust model: the Control policy signing key is trusted; TLS protects the
transport; the Node is the enforcement point; any unknown device can force
at most one policy fetch per rate window.

| ID | Failure mode | Mitigation | Evidence |
|---|---|---|---|
| P1 | Policy forged without the signing key | ed25519 verification of the exact canonical document | `TestSignedPolicyRoundTripAndRejections` (wrong key) |
| P2 | Signature valid for one document, payload swapped | Signature covers the canonical document bytes; envelope is verified whole | `TestSignedPolicyRoundTripAndRejections` (tampered doc) |
| P3 | Old valid policy replayed after a revoke | Per `user|node` monotonic serial; `ErrPolicyStale` | `TestApplySignedPolicyAddsDevicesAndGrant` (replay rejected) |
| P4 | Policy for another Node replayed here | `node_id` must equal the local Node identity; `ErrPolicyNodeMismatch` | `TestSignedPolicyRoundTripAndRejections` |
| P5 | Expired policy admitted | RFC3339 expiry checked against the apply clock | `TestSignedPolicyRoundTripAndRejections` |
| P6 | Policy re-grants a revoked user | `ApplySignedPolicy` rejects when the user is revoked; pull is never attempted on the hard denial | `TestApplySignedPolicyNeverOverridesRevocation`, `TestSyncingAuthorizerDoesNotPullForRevokedUser` |
| P7 | Policy revives a revoked device | Revoked device records are never flipped back to active | `TestApplySignedPolicyNeverOverridesRevocation` |
| P8 | Device identity confusion (same StableID under another user / different NodeKey) | Pre-validation rejects the whole document; `ErrPolicyDeviceConflict` | `TestApplySignedPolicyRejectsKeyConflictAtomically` |
| P9 | Partial application when one entry conflicts | All conflict checks run before any mutation; a failed document changes nothing | `TestApplySignedPolicyRejectsKeyConflictAtomically` |
| P10 | Malformed envelope / document / signature hex | Fail closed with `ErrPolicyBadSignature` | `TestSignedPolicyRoundTripAndRejections` |
| P11 | Document names an unknown user or Node | Apply refuses; registry is unchanged | `ApplySignedPolicy` user/node checks (unit suite) |
| P12 | A denied peer forces unbounded fetches (pull storm) | `SyncingAuthorizer` rate limit (5 s default) plus one fetch per denial | `TestSyncingAuthorizerRateLimitsPulls` |
| P13 | Policy fetch fails or times out | Keep the original fail-closed denial; no error leak upward | `TestSyncingAuthorizerRateLimitsPulls` (fetch error path), `TestHTTPPolicyPuller` |
| P14 | Policy overrides a hard denial (revoked user/device, PQ cap floor) | The inner authorizer returns an error; `SyncingAuthorizer` returns before any pull | `TestSyncingAuthorizerDoesNotPullForRevokedUser` |
| P15 | Badly signed policy admits a device | Verification failure keeps the denial | `TestSyncingAuthorizerRejectsBadPolicy` |
| P16 | Plain-HTTP downgrade / MITM of the policy URL | `HTTPPolicyPuller` refuses non-HTTPS URLs (test-only plain-HTTP escape hatch is not wired into the CLI) | `TestHTTPPolicyPuller` |
| P17 | Oversized policy response (memory abuse) | 64 KiB response cap | `TestHTTPPolicyPuller` |
| P18 | Non-200 response treated as a policy | Only `200 OK` is accepted | `TestHTTPPolicyPuller` |
| P19 | Admin device-registration surface exposed unauthenticated | Bearer required with constant-time compare; 503 when no token is configured | `TestAdminPolicyRegistrationRequiresBearer` |
| P20 | Admin token leaks into argv, store, or logs | Token comes from an env var name (`--admin-token-env`); nothing is persisted | `TestAdminPolicyRegistrationRequiresBearer`, `TestControlServeRejectsEmptyAdminTokenEnv` |
| P21 | Policy signer missing / bad key length | `--policy-key-env` must decode to 64 hex bytes; `/policy` returns 503 when unconfigured | `TestSignedPolicyEndpoint`, `TestControlServeRejectsBadPolicyKeyEnv` |
| P22 | Policy applied after expiry due to clock skew | 5-minute TTL; expiry comparison at apply time; operators need sane clocks | design constraint |
| P23 | Node restart loses the in-memory applied policy | Deliberate: applied state is not a second authorization source; the next denied device re-pulls a fresh signed document | design constraint |
| P24 | Device removed from Control keeps working on the Node | Policy application is additive; removal requires an explicit `revoke-device` on the Node | documented limitation |
| P25 | Several Nodes share one device grant | Policy is scoped by `user_id` + `node_id`; a Node only accepts a document naming itself | `TestSignedPolicyRoundTripAndRejections` (node mismatch) |
| P26 | Control restart resets device grants or serials below what a Node applied | Device grants are persisted in the Control store (`policy_devices`); the serial uses a millisecond time floor so it stays above prior documents | `TestPolicyDevicesPersistAcrossReload`, `TestPolicySerialMonotonicAcrossRestart` |

Open gaps (not claimed as fixed):

- Control does not yet learn devices automatically from Headscale; the
  `/admin/policy` registration surface is the current way to populate the
  policy. Automatic discovery is the remaining production gap.
- There is no background push channel: "policy distribution" is a signed
  document fetched on demand after a fail-closed denial (see
  `docs/V2_POLICY_PUSH.md`).
