# AgentCore broker port (2026-12-17)

Source: `connector/runner/cokacremote/src/` -> `connector-next/src/`.
Ported verbatim except the import adjustments noted below; no behavior change.

## Files

| File | Change |
|---|---|
| `src/agentcore-broker.ts` (1279 lines) | verbatim; `native-tools.js` import repointed to `native-request-schema.js` |
| `src/agentcore-http.ts` (457 lines) | `AppConfig` replaced by local structural `AgentCoreHttpConfig` (see Wiring) |
| `src/backend-health.ts` | verbatim dependency (`BackendId`, `BackendHealthRegistry`) |
| `src/circuit-breaker.ts` | verbatim dependency (`BackendCircuitBreaker`, depends only on backend-health) |
| `src/isolated-pilot-policy.ts` | verbatim dependency (RFM2612110357 canary restriction; root still points at legacy cokacremote path - review at cutover) |
| `src/native-request-schema.ts` | new: strict native operation union extracted verbatim from legacy `native-tools.ts` (only what the broker validates/persists); uses `isProjectLocalExecutable` from existing `capability-policy.ts` |

Not ported: legacy `native-tools.ts` itself (tool registration / permission
logic), `config.ts` agentcore fields, server wiring. `src/agentcore-types.ts`
(pre-existing structural `AgentCoreJob` used by approval-broker /
approval-tools / response-profile) is untouched; unify it with the broker's
own `AgentCoreJob` when wiring, since two same-named types now exist.

## State file / single-writer design

- The broker is the **single writer** of its state. All mutations go through
  one `AgentCoreBroker` instance in one process; there is no file lock, so
  never run two broker processes (old + new, or two new) against the same
  state file. Cutover must stop the old writer before the new one loads.
- Path comes from `AgentCoreBrokerOptions.stateFilePath`; legacy wiring fed
  it from env `MCP_AGENTCORE_STATE_FILE` (unset = in-memory only,
  `hasPersistence() === false`). Sibling files derive from the same path:
  `<state>.maintenance.json` (maintenance lease), and legacy siblings
  `<state>.executors.json` / `<state>.ledger.json` / `<state>.completion` /
  `<state>.approvals` belong to other modules, not this broker.
- Write protocol (`persistSync`): serialize full snapshot
  `{version:1, savedAt, devices, jobs}` to `<state>.tmp.<uuid>` (mode 0600,
  parent dir 0700), fsync file, atomic rename over the state file, fsync
  directory. Live attestation fields (`otpExecutableDigests`,
  `releaseVerified`) are stripped before persisting; a restart requires a
  fresh authenticated device registration.
- Load protocol (`loadSync`, constructor): missing file = empty start;
  non-regular file, group/other permission bits, bad JSON, schema mismatch,
  duplicate device/job ids, or job referencing unknown device all fail
  closed with `corrupt_broker_state`; `version !== 1` fails with
  `unsupported_state_version`. Snapshot schema is backward compatible with
  the legacy writer, so the legacy state file can be adopted as-is at
  cutover (single-writer rule above still applies).
- Failure semantics: if persist fails after the rename, the broker sets
  `persistenceUncertain` and refuses further work
  (`AgentCorePersistenceError`) until restart reloads the authoritative
  snapshot; it never retries from stale memory.

## Wiring still needed (not in this port)

1. `config.ts`: add `agentcoreDeviceKeyHashes` (legacy env
   `MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON`, sha256 hex per device, max 32),
   `agentcoreDeviceStaleMs` / `agentcoreJobTtlMs` /
   `agentcoreExecutionTimeoutMs` (defaults 90s / 15m / 15m), and
   `agentcoreStateFile` (`MCP_AGENTCORE_STATE_FILE`). Once
   `agentcoreDeviceKeyHashes` exists on `AppConfig`, it structurally
   satisfies `AgentCoreHttpConfig` with no change to `agentcore-http.ts`.
2. Server: construct `AgentCoreBroker(new Set(Object.keys(hashes)), {...})`,
   `BackendHealthRegistry`, `BackendCircuitBreaker`, and call
   `registerAgentCoreRoutes(app, config, broker, health, circuits, onTerminal, onBuzzEvent)`
   (legacy `mcp-server.ts` / `http-server.ts` show the exact shape).
3. Decide the new state file location and the old/new single-writer cutover
   order before enabling; do not point both at one file.

## Verification

- `tsc --noEmit` (whole connector-next): exit 0.
- Runtime smoke (tsx, temp state file): construct, register device, state
  file written, second instance reloads 1 device, health+circuit CLOSED.
- Note: `test/core-boundary.test.ts` 5000-line core budget is already
  exceeded by parallel ports (src total >10000 lines before this port);
  budget decision is out of scope here.
