# V2 Control→Headscale HTTP automation — failure modes (2026-12-11)

Scope: the NO-GO #1 slice "102 Headscale HTTP automation behind the
KeyIssuer interface". The existing tests cover the handler with a stub
issuer and the real `HeadscaleIssuer` in isolation. This slice adds a
composition test that runs the installer's real `HTTPEnroller` against the
real Control `/enroll` handler, backed by the real `HeadscaleIssuer`, with a
real HTTP(S) Headscale API endpoint (httptest TLS fake in CI; the live 102
endpoint has separate evidence in `docs/V2_CONTROL_DEPLOY_102.md`).

Acceptance test: `TestEnrollerControlHeadscaleIssuerIntegration` in
`internal/cli/v2_control_headscale_integration_test.go`.
Red calibration: break the issuer endpoint path; the test must fail with an
assertion (not compile/undefined).

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| H25 | Installer client and Control handler disagree on the wire shape | functional failure | `HTTPEnroller` GET `/enroll?token=...` + `X-Verified-User`; handler returns `node_id` + `pre_auth_key`; the composition test uses both real implementations |
| H26 | Control handler calls a stub instead of the real HTTP issuer | false evidence | the test constructs `HeadscaleIssuer` with the fake Headscale endpoint; no stub issuer is used |
| H27 | Issuer calls the wrong Headscale path/method | functional failure | fake Headscale requires `POST /api/v1/preauthkey`; a wrong path returns 404 and the test goes red |
| H28 | Management API key leaks or is missing | secret leak / auth failure | fake Headscale requires `Authorization: Bearer <test-key>` and errors if absent; the key is never in the Control response |
| H29 | Key request is reusable/ephemeral/unbounded or not user-bound | privilege creep | body must have `user=u-alice`, `reusable=false`, `ephemeral=false`, and a near-future `expiration` |
| H30 | Replay mints a second key | credential replay | second `HTTPEnroller` call returns error; fake Headscale sees exactly one request |
| H31 | Header mismatch redeems another user's invite | identity confusion | invite for `u-bob` redeemed with `X-Verified-User: u-alice` → 403; no issuer call |
| H32 | Malformed Headscale response is accepted as a key | fail-open | fake returns no `preAuthKey.key`; Control returns an error and no key reaches the client |
| H33 | Red calibration does not red | test not proven | issuer path changed to `/api/v1/wrong`; composition test must fail with an assertion (`headscale rejected the request with status 404`) |

Pass criteria: H25–H33 demonstrated; composition test green, red run
assertion-red, and replay/mismatch/malformed paths fail closed. The public
HTTPS hosting and production release-key custody/rotation remain outside
this slice and stay NOT IMPLEMENTED.

Evidence: `.tmp/e2e-control-http/evidence/green.log` (both tests PASS) and
`red.log` (`--- FAIL: TestEnrollerControlHeadscaleIssuerIntegration` after
the issuer path was changed to `/api/v1/wrong`; restored afterwards).