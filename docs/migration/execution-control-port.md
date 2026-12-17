# Execution-control port (2026-12-17)

Source: `connector/runner/cokacremote/src/` -> `connector-next/src/`.
Ported verbatim except the adjustments noted below; no behavior change, no
production wiring, no production state touched.

## Tools

`registerExecutionTools` registers 12 tools (5 execution + 7 native via
`registerNativeTools`): `execution_wait`, `execution_status`,
`execution_route`, `execution_request`, `execution_recovery`,
`execution_options`, `execution_preflight`, `host_request`,
`host_file_read`, `host_file_write_cas`, `host_file_patch_cas`,
`host_cancel`. Verified by constructing the services against a temp state
dir and listing the registered tool names.

## Files

| File | Change |
|---|---|
| `src/execution-tools.ts` (1063 lines) | verbatim except config type (below) |
| `src/execution-router.ts`, `src/execution-adapters.ts` | verbatim |
| `src/executor-registry.ts`, `src/executor-registry-http.ts` | verbatim |
| `src/executor-client.ts`, `src/executor-server.ts`, `src/executor-network-bridge.ts` | verbatim |
| `src/native-tools.ts` (904 lines) | verbatim dependency: registers the 7 native/host tools and provides `submitNative`/`cancelNative`/preflight used by execution-tools and approval-resume |
| `src/completion-gate.ts`, `src/fallback-policy.ts`, `src/safe-project-read.ts`, `src/rdc-recovery.ts`, `src/private-rpc.ts`, `src/recovery-workflow.ts`, `src/universal-execution-ledger.ts`, `src/permission-preflight.ts` | verbatim runtime dependencies of the above |
| `src/process-manager.ts` (+29/-2) | additive only, all copied from legacy: `ProcessManagerLike` interface, `StartProcessRequest.cleanupPath`, `ProcessManagerOptions.environmentAllowlist`/`blockedEnvironmentPrefixes` with the legacy env filtering in `start()`, and the legacy `cleanupPath` cleanup fallback. Without the env filtering, `executor-server.ts` children would inherit the full server environment (including the shared key); the options are optional, so existing callers are unchanged. |

Already landed by parallel ports and reused as-is: `agentcore-broker.ts`,
`backend-health.ts`, `circuit-breaker.ts`, `isolated-pilot-policy.ts`,
`approval-resume.ts` (its injected `submitNativeForSubject` can now be the
real one from `native-tools.ts`), plus the earlier capability/principal/
approval/response-profile modules. No import repointing was needed: every
legacy relative import resolves in connector-next.

Config adjustment: `registerExecutionTools` takes the exported structural
`ExecutionToolsConfig extends AppConfig { agentcoreStateFile?: string }`
because connector-next `AppConfig` does not carry that field yet (legacy
env `MCP_AGENTCORE_STATE_FILE`). Once `config.ts` adds it, the full
`AppConfig` satisfies the type with no change here. This follows the
`AgentCoreHttpConfig` precedent in `agentcore-http.ts`.

## State files / single-writer design

Each stateful module is the **single writer** of its own file through one
in-process instance; none of them takes a file lock, so never run two
processes (old + new, or two new) against the same path. Cutover must stop
the old writer before the new one loads. Legacy path derivation (from
legacy `config.ts`, to be reproduced when wiring):

- Broker state: `MCP_AGENTCORE_STATE_FILE` (see
  `docs/migration/agentcore-broker-port.md`).
- Executor registry: `MCP_EXECUTOR_REGISTRY_FILE`, default
  `<agentcoreStateFile>.executors.json`. `ExecutorRegistry(stateFilePath?)`;
  unset = in-memory only. Load fails closed on symlink directory/file,
  group/other permission bits, oversize, bad version/shape, or forbidden
  keys. Save: full snapshot `{version:1, executors, requests}` to
  `<file>.<pid>.<rand>.tmp` (0600, parent 0700), atomic rename. No fsync:
  a crash can lose the last mutation but cannot tear the file.
- Universal ledger: `MCP_UNIVERSAL_LEDGER_FILE`, default
  `<agentcoreStateFile>.ledger.json`. Same load/save protocol as the
  registry (`{version:1, tasks}`, terminal tasks pruned past the cap).
- Completion gate: directory `<agentcoreStateFile>.completion`, one
  `<sha256(subject,project,task)>.json` per task. Save is
  tmp-file (0600) + fsync + atomic rename; the task contract is immutable
  once begun. Only constructed when `agentcoreStateFile` is set.
- `BackendHealthRegistry`, `BackendCircuitBreaker`, `FallbackPolicy`,
  `RecoveryWorkflow` are in-memory only; health must be re-probed after
  restart (legacy wiring marks `coka_local` healthy at startup).

All four persisted formats are byte-compatible with the legacy writers, so
the legacy files can be adopted as-is at cutover under the single-writer
rule above.

## Executor server/client

`executor-server.ts` is a standalone entrypoint (top-level
`startExecutorServer()`): do not import it from the MCP server. It requires
`RUNNER_SHARED_KEY` (>= 32 chars); with `RUNNER_SOCKET` it listens on that
Unix socket (umask 077) and also starts `executor-network-bridge.ts`,
whose default socket paths (`/run/egress/service.sock`,
`/run/preview-app/service.sock`, proxy 127.0.0.1:3128) are
container-specific (`network_mode:none` executor) and will fail outside
that container. Without `RUNNER_SOCKET` it listens on
`127.0.0.1:$RUNNER_PORT` (default 3100). Children get only the allowlisted
environment (`PATH HOME TMPDIR LANG LC_ALL USER SHELL MCP_PUBLIC_URL`
proxy vars) and caller-supplied `MCP_`/`RUNNER_`/`TUNNEL_` env keys are
dropped. `ExecutorClient(url, key)` speaks to it over `unix:<socket>`
(private-rpc) or HTTP and implements `ProcessManagerLike`.

## Wiring still needed (not in this port)

1. `config.ts`: add `agentcoreStateFile` (`MCP_AGENTCORE_STATE_FILE`),
   `executorRegistryFile` (`MCP_EXECUTOR_REGISTRY_FILE`, default
   `<state>.executors.json`), `universalLedgerFile`
   (`MCP_UNIVERSAL_LEDGER_FILE`, default `<state>.ledger.json`),
   `executorKey` (`MCP_EXECUTOR_SHARED_KEY`, required with the existing
   `executorUrl`, >= 32 chars). Legacy resolves these to absolute paths.
2. Server: construct `BackendHealthRegistry` (+ `markHealthy("coka_local")`),
   `BackendCircuitBreaker`, `FallbackPolicy`, `RecoveryWorkflow`,
   `ExecutorRegistry`, `UniversalExecutionLedger`, pass them plus the
   broker to `registerExecutionTools`, call
   `registerExecutorRegistryRoutes(app, config, executorRegistry)`, seed
   `executorRegistry.ensureMissingDefaults(...)` when it has executors,
   inject the real `submitNativeForSubject` into
   `createApprovalResumeHandler`, and select `ExecutorClient` vs local
   `ProcessManager` from `executorUrl`/`executorKey` (legacy
   `mcp-server.ts` shows the exact shape). `universal-execution-tools.ts`
   is a separate module, not ported here.
3. Decide the new state file locations and old/new single-writer cutover
   order before enabling; do not point both at one file.

## Verification

- `tsc -p tsconfig.json --noEmit` (whole connector-next): exit 0. Before
  the two adjustments above it reported exactly 14 errors, all in this
  port (7x `agentcoreStateFile`, 1x `ProcessManagerLike`, 6x executor
  server options/`cleanupPath`).
- Runtime smoke (tsx, temp state dir, dummy values only): all 12 tools
  register; `ExecutionRouter` routes `coka.sandbox`/local/ALLOW to
  `coka_local` and hard-denies on policy DENY; empty registry/ledger
  construct against sibling paths.
- Executor smoke (loopback TCP, dummy key): client `start`/`read`/`list`
  and `runScript` round-trip; child process saw neither the server-only
  env var nor a caller-supplied `MCP_`-prefixed key, and kept `PATH`.
  The Unix-socket + network-bridge path was not exercised on macOS (its
  default paths are container-only, above).
