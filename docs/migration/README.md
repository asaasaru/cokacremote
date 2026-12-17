# Coka Next migration — baseline, not a production release

RFM2612170921. Base: upstream and fork main `d7ceca39a0308d4a91238d35e5599ece30e69a19`; branch `coka-next/native-core`. The original application exposes broad command and file operations. Do not expose this candidate or start it with production credentials; the candidate has not yet implemented or verified the replacement's production authorization boundary. Existing service remains unchanged.

## Baseline validation
- Node 26.7.0 / npm 11.19.0 on Mac. Initial lockfile audit: 14 vulnerabilities (6 moderate, 5 high, 3 critical). Updated SDK 1.30.0 → 1.32.2, Zod 4.4.3 → 4.6.7, Vitest 4.1.11 → 4.1.12; non-force transitive audit fix, lockfile only, lifecycle scripts disabled. Reported 0 vulnerabilities after fix. No original vulnerable server started.
- `npm ci --ignore-scripts --no-audit --no-fund`, `npm run typecheck`, `npm run build` and isolated loopback integration tests: 8 test files, 39 tests PASS. Fixed Linux-only script temp-directory expectation to assert the actual OS temp directory for the local fixture; preserved original external Linux fixture assertion. Test HOME/TMPDIR disposable, no inherited production MCP tokens or external endpoint.
- Tests cover 20 original tools, authentication, OAuth, process handling, file operations. Not a Windows or production security boundary test.

## Inventory and next gates
- Existing runtime project identity inventory remains incomplete: managed project registry and live worker counts differ. Local evidence stays in the private operator workspace, not the public fork. No new registration or privileges were granted.
- Existing production release and rollback proof verified separately; actual restore rehearsal, per-client tool-consumer map, all device project IDs and compatibility verification still required before migration. Next implementation stage: minimum authenticated core with OS/identity protection and tests; no unrestricted production endpoint. No public deployment, production migration, or OTP change in this branch.

## Second development checkpoint
- Candidate HTTP startup accepts only authenticated literal loopback test configurations; public metadata endpoints and proxy trust are rejected. The standalone production entrypoint deliberately refuses to start until the actual OS/identity authorization boundary is implemented and verified. This development guard is not OS containment, nor an assertion that the original tools have become confined.
- Exact registry identity diagnostics distinguish duplicate IDs, wrong device/root, missing identity and same-device/root alias candidates; no automatic alias adoption or grant. Receipt reconciliation compares request ID, digest, subject and device, and refuses to reopen terminal receipts. These two modules are pure reference contracts; persistent storage and authenticated runtime integration remain unimplemented.
- OAuth expiry comparison is strictly future. Typecheck, build, 69/69 tests (11 files), including the original 20-tool integration suite, passed on macOS. Standalone entrypoint rejection was actually tested. Windows, production boundary, persistence, consumer inventory and cutover remain incomplete.
- Local operator evidence has the specific registration discrepancies and receipts. No internal host inventory is included in this public-fork candidate.

## Third development checkpoint
- Added local SQLite receipt persistence prototype using the built-in Node sqlite module (no new package dependency). Primary request ID, identity comparison, BEGIN IMMEDIATE transaction, full synchronous WAL, revision CAS and terminal state immutability. Reopen and two-connection stale revision tests pass. No execution dispatch, automatic replay, or authority; authenticated production binding, trusted storage location/ACL and crash recovery verification are separate gates.
- Mac: typecheck, build, 12 files / 77 tests pass. Windows Node 24.22.1 supports the same SQLite 3.53.4 engine. Candidate standalone startup remains disabled.

## Cross-platform checkpoint
- A checked Git bundle transferred the identical candidate history to a separate Windows checkout, without a remote push. Windows Node 24.22.1/npm dependencies, typecheck and build pass. Mac full suite 81/81 (13 files); Windows portable subset 42/42 (5 files). Added four portable direct-child process tests for literal Unicode/space cwd and arguments, stdin, timeout, and termination; verified on both OSes. The initial portable test expected an MCP wrapper field on the lower-level ProcessManager result; corrected the assertion to require terminal state and exit/signal evidence.
- Windows original Linux-specific tests still need OS adaptations, including shell, chmod/symlink, process-tree termination. Passing direct-child tests do not prove descendant cleanup or production identity boundaries. Production startup remains disabled; no actual production runtime migration.

## Native shell compatibility checkpoint
- Original full Windows regression run exposed 14 failures (67/81 passed), including POSIX shell syntax, mode bits, CRLF and path assumptions. Added a small platform shell adapter; Windows default uses PowerShell, macOS retains its configured POSIX shell. Explicit Windows PowerShell invokes no-profile/non-interactive semantics; not a production authorization change.
- Mac build/typecheck and full 85/85 regression passed before the portable stateless fixture adjustment. Final targeted native-shell and authenticated stateless MCP integration 8/8 on both OSes, including real PowerShell execution and response retrieval on Windows. Full Windows post-adapter run before fixture adjustment: 71/85; remaining full-suite failures must be corrected and rerun, not counted as passing. Windows descendant cleanup, POSIX modes versus Windows ACL, command quoting/encoding, and OS authority boundary remain open.
- No standalone candidate production startup, external listener, privilege enlargement, new OTP, production deployment, or new remote branch push.
