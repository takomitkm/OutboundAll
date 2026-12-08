# GitHub Actions evidence — v2

Run: **48103368438** — https://github.com/takomitkm/OutboundAll/actions/runs/48103368438
Branch: `v2` — head `5b5089ff1e004cdf0be28fd607877f422ea6296e`
Conclusion: **success** (2026-12-08T16:14–16:24Z, all 5 jobs)

Subsequent follow-up runs on the same branch also passed 5/5:
`48107337682` (head 0ee9cea), `48109707181` (head b6125a4),
`48112692002` (head 38f9fea). They cover the docs/evidence commits, the
rollback-test strengthening, and the final sshd Wait/Stop fix.

| Job | Conclusion | What it gates |
|---|---|---|
| vet + test (ubuntu-latest) | success | gofmt, go vet, full go test, named regressions |
| vet + test (windows-latest) | success | same on Windows |
| smoke (linux install/run/doctor) | success | binary build, doctor, exit codes, bad credential fails |
| v2 hardening gates (race + fuzz + TLC) | success | pinned PQ deps, `go test -race ./...`, two fuzz targets, TLC (28450/3501/depth19), named v2 tests |
| build matrix + checksums | success | 6 targets + SHA256SUMS, artifacts |

Raw job log (all jobs, selected by GitHub): `ci-48103368438.log` (220 KB).
Key observed lines:

```text
go test -race: all packages ok (19 with tests)
v2 controller/node/CLI named tests: PASS (incl. TestControllerExecEndToEnd skip on runner w/o SSH)
TLC: Model checking completed. No error has been found.
     28450 states generated, 3501 distinct states found, 0 states left on queue.
build matrix: wrote dist/SHA256SUMS for 6 targets
```

This is CI (hosted runner) evidence; the real Windows sshd E2E and WSL E2E remain
in `docs/v2-evidence/tests/`.
