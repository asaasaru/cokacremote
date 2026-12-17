# Deployment / universal execution port (2026-12-17)

Source: connector/runner/cokacremote/src/ -> connector-next/src/.
Ported verbatim except the one type adjustment noted below; no behavior
change. Production service untouched; nothing here is wired into the
candidate server yet.

## Files

| File | Change |
|---|---|
| src/universal-execution-tools.ts (1735 lines) | verbatim except registerUniversalExecutionTools takes UniversalToolsConfig = AppConfig & { agentcoreStateFile?: string } because config.ts does not yet carry MCP_AGENTCORE_STATE_FILE; when the field is absent the CompletionGate is disabled, exactly as legacy with no state file |
| src/universal-execution-ledger.ts (564 lines) | verbatim (landed by a parallel port; diff against legacy is empty) |
| src/completion-gate.ts (209 lines) | verbatim (parallel port; diff empty) |
| src/recovery-workflow.ts (420 lines) | verbatim (parallel port; diff empty); only dependency is backend-health types |

Runtime dependencies were already present from parallel ports and are used
as-is, no stubs: agentcore-broker (enqueue/getForSubject/cancelForSubject/
leaseDiagnostics/activeDevices), approval-broker, approval-resume
(reconcileNativeContinuation), executor-registry (schemas, constants,
evaluateEligibility, inspectNativeScopeAlignment), native-tools
(executionOptions, nativeRequestSchema, submitNativeForSubject),
ordinary-enrollment-review, capability-policy/ticket, policy-profiles,
tool-metadata, tool-result, auth, backend-health, circuit-breaker.

Tools registered (10): executor_register, executor_status,
executor_capabilities, execution_approve, execution_resume,
execution_result, execution_verify, execution_cancel, executor_revoke,
execution_build_deploy.

execution_build_deploy, unchanged from legacy: idempotency dedup via the
ledger, executor eligibility preflight (ledger stage PREFLIGHT, failure
recorded with remediation), then either the coka_release path
(projectId must be connector; batch + handoffSha256 + releaseTag +
releaseFingerprint required; single-use human grant bound to the CDH
coka_deployment_hub.py cpaa-prepare/cpaa-deploy command, otherwise an
approval request is created; dispatch is one agentcore.antigravity
coka.release enqueue) or the general project path (authority tier
classification, registered-scope auto-allow, chat-plan-signal 1 only below
tier3/hard_deny, otherwise approval request; dispatch is one
agentcore.antigravity enqueue). Both paths record the transport receipt
in the ledger and return DISPATCHED; completion still requires
execution_verify.

## State paths

Legacy derivation (config.ts in the old tree), to reproduce at wiring:

- Universal ledger file: env MCP_UNIVERSAL_LEDGER_FILE, else
  MCP_AGENTCORE_STATE_FILE + ".ledger.json", else undefined (in-memory).
- CompletionGate directory: MCP_AGENTCORE_STATE_FILE + ".completion"
  (derived inside registerUniversalExecutionTools; no separate env).
- Executor registry sibling: MCP_EXECUTOR_REGISTRY_FILE, else
  MCP_AGENTCORE_STATE_FILE + ".executors.json" (executor-registry port).

New config.ts currently has none of agentcoreStateFile /
universalLedgerFile / executorRegistryFile. Wiring must add the fields
and env parsing, construct one UniversalExecutionLedger and one
ExecutorRegistry with those paths, and pass the same instances (plus
broker, approval broker, health, circuits) to
registerUniversalExecutionTools. Until then the tools are not exposed by
the candidate server.

## Single-writer design (ledger and completion gate)

- The ledger is a **single-writer, whole-file snapshot** store. The
  constructor loads the entire JSON state ({version:1, tasks}) once into
  memory; every mutation rewrites the whole file from that in-memory
  snapshot (temp file "<path>.<pid>.<random>.tmp", mode 0600, parent dir
  0700, atomic rename; no fsync, no lock, no CAS, no reload). Load fails
  closed on a symlinked directory/file, a non-file, group/other
  permission bits, or size over 4 MiB. At most 1000 tasks are retained
  (oldest terminal records pruned on save); per-task history is capped
  at 32 entries. Task storage keys are sha256 of
  [subjectId, projectId, taskId].
- Because there is no locking or re-read, **exactly one process may own
  a ledger file**. Two writers (old + new during cutover, or two new
  instances) silently lose each other updates: last rename wins, and
  each side keeps serving its stale snapshot (idempotency dedup,
  approval bindings and verification receipts can diverge). Cutover must
  stop the old writer before the new process constructs the ledger, and
  rollback must do the reverse. The same applies within one process:
  share a single UniversalExecutionLedger instance across
  universal-execution-tools, approval-resume and any other consumer;
  do not construct a second instance on the same path.
- CompletionGate records are one JSON file per
  sha256([subjectId, projectId, taskId]) in the completion directory,
  written temp-file (0600) + fsync + rename, directory 0700. Updates
  are read-modify-write with no lock, so the same single-writer rule
  applies to the directory.
- With no state path configured both stores are in-memory only:
  dedup, approval binding and completion evidence do not survive a
  restart. That is the legacy unset-env behavior, preserved.

## Verification

- tsc -p tsconfig.json --noEmit: clean for the whole tree at port time
  (including this file; the only initial error was the missing
  agentcoreStateFile config field, resolved by UniversalToolsConfig).
- In-memory MCP smoke (disposable, not committed): registered the tools
  on a bare McpServer with real ApprovalBroker / BackendHealthRegistry /
  BackendCircuitBreaker / ExecutorRegistry(undefined) /
  UniversalExecutionLedger(undefined) and a stub broker; listTools
  returned exactly the 10 tools above and executor_status answered
  registrySeeded=false, executorCount=0, liveDeviceCount=0.

## Remaining wiring / dependencies

1. config.ts: add agentcoreStateFile, universalLedgerFile,
   executorRegistryFile (+ env parsing above); then UniversalToolsConfig
   can collapse back to AppConfig.
2. mcp-server.ts: construct the shared services once and call
   registerUniversalExecutionTools; update the all-tools catalog count.
3. approval-resume createApprovalResumeHandler needs the injected
   submitNativeForSubject (approval-deps) and the same ledger instance.
4. executionOptions() reads COKA_EXECUTION_OPTIONS_FILE at call time
   (commands allowlist, managedRoots); tier classification and ordinary
   enrollment review depend on it being provisioned as in production.
5. Legacy tests not yet ported: universal-execution-system.integration,
   autonomous-execution-32.integration, executor-scope-persistence,
   approval-auto-resume, all-tools catalog expectations.
