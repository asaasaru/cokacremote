# approval-http / approval-resume / telegram-totp-approval port

Date: 2026-12-17. Source: legacy `connector/runner/cokacremote/src`.
Target: `connector-next/src`. No production process was touched; nothing
here is wired into a running server yet.

## Ported files (verbatim, sha256-identical to legacy)

| File | Lines | sha256 (first 12) |
| --- | ---: | --- |
| `src/approval-http.ts` | 629 | `b2ba88eb827c` |
| `src/approval-resume.ts` | 154 | `fae4585e5644` |
| `src/telegram-totp-approval.ts` | 438 | `31ceb1dc0c74` |
| `src/operator-browser-pairing.ts` (minimal dep) | 44 | `4e9388c36e10` |
| `src/ordinary-enrollment-review.ts` (minimal dep) | 32 | `637b4747a6fb` |

No import adjustments were needed in the final state. At port start,
`executor-registry`, `agentcore-broker`, `universal-execution-ledger`
and `native-tools` did not exist in connector-next, so a structural
`approval-deps.ts` port layer was drafted; those modules landed from
parallel work during this task, the real imports typechecked as-is,
and the port layer was deleted again rather than kept as a second
source of truth. Remaining dependencies are the already-ported
`approval-broker`, `capability-policy`, `capability-ticket`, `auth`,
`config`, `policy-profiles`, `principal-policy`, `execution-core`,
plus `express`.

Typecheck (`tsc -p tsconfig.json --noEmit`, baseline was clean before
this port): **0 errors in the five files above**. 16 errors remain in
parallel-work files (`execution-tools.ts`, `executor-client.ts`,
`executor-server.ts`, `universal-execution-tools.ts`), all of them
`config.agentcoreStateFile` missing from `AppConfig` or
`process-manager` shape drift — owned by those ports, not this one.

Legacy tests not ported yet: `telegram-totp-approval.test.ts`,
`approval-http.integration.test.ts`, `telegram-package-install.test.ts`,
`principal-native-approval.test.ts`.

## Surface

- `registerApprovalRoutes(app, config, broker, executorRegistry?, enrollmentContext?)`
  — `GET|POST /approvals/:requestId`, `GET|POST /approvals/session`.
  Registers `broker.setWebPlanApprovalEligibility(webPlanApprovalEligible)`.
  Enrollment review shares the same route when the id is an enrollment
  request and not a pending approval.
- `registerTelegramTotpRoutes(app, broker, settings?, stateFile?)`
  — `POST /internal/telegram-totp-approval`, opt-in only
  (`MCP_TELEGRAM_TOTP_ENABLED=true` plus secret/bridge-key/chat-id env,
  names only). Decisions: `list`, `history`, `approve`, `deny`,
  `approve_batch`, `renew`, `pair_browser`, `request_ssh_approval`,
  `verify_ssh_approval`. Sets `broker.otpEnabled = true`.
- `createApprovalResumeHandler(deps)` + `reconcileNativeContinuation(...)`
  — claim-before-dispatch auto-resume through legacy
  `submitNativeForSubject`; reconcile never replays.

None of the three is called from connector-next wiring yet
(`http-server.ts` / `mcp-server.ts` unchanged by this task).

## Single writer: approval state

The `ApprovalBroker` instance is the only writer of approval state.
All three surfaces mutate exclusively through it
(`approveFromTrustedChannel`, `denyFromTrustedChannel`,
`recordOtpCounter`, `recordOtpAttempt`, claim/record continuation);
the one direct field write, `grant.uses += 1` in
`verify_ssh_approval`, is immediately followed by `broker.persist()`
on the same instance. `persist()` writes an HMAC-sealed envelope via
tmp file (`0600`, `wx`) + fsync + rename + directory fsync, and
`configurePersistence()` refuses unsafe directory/file modes, symlinks
and foreign owners. There is no file lock: **single-writer is a
deployment invariant, not an enforced one.** Two broker processes
pointed at one state file will last-writer-wins overwrite each other,
including OTP replay counters.

Rules for wiring/cutover:

1. Exactly one `ApprovalBroker` instance per process, and the same
   instance must be passed to `registerApprovalTools`,
   `registerApprovalRoutes`, `registerTelegramTotpRoutes` and
   `setApprovalResumeHandler`. A second instance (e.g. one for MCP,
   one for HTTP) splits pending/grant state even in one process.
2. `configurePersistence()` is first-call-wins (`if (this.stateFile)
   return`). Legacy wiring let the Telegram route configure it:
   `registerTelegramTotpRoutes(app, broker, undefined,
   (config.agentcoreStateFile ?? config.oauthStateFile) + ".approvals")`,
   which also made the bridge key the state integrity key.
   connector-next already configures persistence in `mcp-server.ts`
   from `MCP_APPROVAL_STATE_FILE` + `MCP_APPROVAL_STATE_KEY_FILE` when
   `MCP_APPROVAL_NATIVE=true`. Therefore next wiring must call
   `registerTelegramTotpRoutes(app, broker)` **without** `stateFile`:
   passing it is either a silent no-op (broker already configured) or,
   if Telegram registration runs first / native flag is off, silently
   re-keys the state file to the bridge key at a different path.
   The bridge key stays a bearer credential only; the state key stays
   in its key file. Do not carry the legacy `.approvals` path/key
   pairing over without an explicit state migration decision.
3. If persistence is not configured, OTP replay protection degrades
   to the verifier's in-memory counter set: a restart inside the
   ±1-step window can replay a code. Persistence on is a precondition
   for enabling the Telegram route in production, same as legacy.
4. Browser sessions, review challenges (approval-http closure maps)
   and browser pairings (`operator-browser-pairing` WeakMap keyed by
   broker) are process-local by design. Restart drops them; the
   operator re-pairs. This is safe only under the single-process
   assumption — a second HTTP process would accept pairings/sessions
   the first never saw and vice versa. No sticky-session or shared
   store exists; do not scale this surface horizontally.
5. Cutover must stop the legacy writer before the next writer starts
   on migrated state (or start next on fresh state and let legacy
   pendings expire). Running both against copies of the same state
   double-approves: each side sees the request as pending.

## Single poller: Telegram bot

Neither legacy cokacremote nor this port polls Telegram. There is no
`getUpdates`/webhook consumer in either tree. The bot is owned by the
external bridge host (`connector/knowledge/coka_totp_bridge.py`, run
by the existing bot process), which renders cards/prompts and POSTs
decisions to `/internal/telegram-totp-approval` with the bridge
bearer key and an allowlisted chat id. TOTP verification and replay
state live server-side in the broker, not in the bridge.

Rules for wiring/cutover:

1. Keep exactly one bot consumer (the existing bridge host). Do not
   add a poller to connector-next; the internal endpoint is the whole
   contract. A second `getUpdates` consumer on the same bot token
   steals updates nondeterministically.
2. Repoint the bridge endpoint (and rotate/replace the bridge key)
   to connector-next exactly once at cutover, and disable the legacy
   endpoint in the same step (`MCP_TELEGRAM_TOTP_ENABLED` off or key
   revoked on the legacy side). Two live endpoints with the same
   bridge key = two approval writers for one bot, even if each state
   file is internally consistent.
3. `pair_browser` confirmation flows bridge → internal endpoint →
   `confirmBrowserPairing` against the same broker instance that
   issued the pairing cookie via approval-http. Splitting HTTP and
   Telegram registration across processes breaks pairing silently
   (`unavailable`), another reason for rule 1 under single writer.

## Remaining wiring (not done here)

- `http-server.ts`: register approval + telegram routes on the shared
  broker, with `executorRegistry` and an `enrollmentContext`
  (`agentcoreBroker.activeDevices()` + managed roots) for enrollment
  review; without them enrollment web review is disabled, plan
  approval still works.
- `mcp-server.ts`: `broker.setApprovalResumeHandler(
  createApprovalResumeHandler({ config, agentcoreBroker,
  approvalBroker, executorRegistry, universalLedger }))` (legacy
  call shape; unchanged).
- `config.ts`: `agentcoreStateFile` does not exist in next `AppConfig`
  (16 typecheck errors in parallel files reference it). Decide whether
  next keeps `MCP_APPROVAL_STATE_FILE` only — recommended, per single
  writer rule 2 — and fix those call sites accordingly.
- Env (names only): `MCP_TELEGRAM_TOTP_ENABLED`,
  `MCP_TELEGRAM_TOTP_SECRET`, `MCP_TELEGRAM_APPROVAL_BRIDGE_KEY`,
  `MCP_TELEGRAM_APPROVAL_CHAT_IDS`, `MCP_OAUTH_APPROVAL_KEY`,
  `MCP_WEB_PLAN_APPROVAL_SCOPES`, `MCP_APPROVAL_NATIVE`,
  `MCP_APPROVAL_STATE_FILE`, `MCP_APPROVAL_STATE_KEY_FILE`.
