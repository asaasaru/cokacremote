# Coka Next external MCP extensions

The core is not a plugin host for arbitrary code. Its source remains in src/ and the optional MCP gateway is compiled separately from extensions/. Existing authenticated services retain ownership of their execution, approval and state.

## Build and connection contract

- `npm run build:core` compiles the core; `npm run build:extensions` compiles the gateway. `npm run check:architecture` checks the proposed 5,000-line core source budget and ordinary import/dependency conventions. This is an engineering regression check, not OS isolation.
- `PluginGateway` is constructed by an authenticated connection owner for one session. The owner supplies an already-connected MCP SDK client and the live authorization callback. The manifest does not grant authority, create credentials, launch services or load executable modules.
- The reviewed manifest pins plugin ID/version, each exact public name, upstream name and SHA-256 of its complete tool descriptor. Install/replace/remove uses an expected catalog revision; tool names cannot collide with existing plugins or the reserved core names. Catalog changes notify connected clients. The authenticated owner is responsible for independent upstream version/identity, connection lifecycle, revocation and catalog refresh across sessions.
- Each invocation is authorized before forwarding, checks that the registration has not changed, and uses exactly the selected upstream connection. Failure or unknown response never triggers a retry, alternate provider or fabricated completion. The original provider remains responsible for receipts and reconciliation. The SDK fixture validates the protocol, not production credential binding.
- Tool list/schema and independent plugin deployment must be verified with the actual consumers. Protected operations retain their authoritative approval check; independent OTP/control services are not optional on those paths.

## Development checkpoint

Existing Native read limits restored to 131072 bytes and list_dir to 500 entries (depth 3), matching the existing Native contract; no new authority. Mac typecheck, core build, extension-only build and all 146 tests in 21 files pass. Extension-only build leaves all 75 core dist file hashes unchanged. Connected synthetic MCP tests cover hot add/replace/remove, legacy name binding, provider failure isolation, live denial, descriptor drift, reserved/colliding names, revision conflicts, and removal during authorization. No core package dependency added.

## Existing provider: Drive Transfer read-only STDIO extension

The independent `drive-readonly-gateway.ts` entrypoint connects the reviewed existing Drive Transfer MCP provider over STDIO. It is a local operator-owned process, not a remotely authenticated Coka endpoint. No provider source or credential is copied. The launcher owner selects the reviewed existing connector checkout; provider version and complete descriptor digest are pinned, the upload flag is disabled, and both existing default read-only operations (`drive_namespaces`, `drive_health`) are exposed. The optional upload/status/verify mode is not enabled by this local adapter; existing approved Drive upload workflows remain unchanged.

Build extensions independently, then configure an authorized local MCP client with command `node`, arguments `[ABSOLUTE_CANDIDATE_DIST/extensions/drive-readonly-gateway.js, --connector-root, ABSOLUTE_REVIEWED_CONNECTOR_CHECKOUT]`, using its own existing operator identity. Do not expose this local STDIO process publicly or as a substitute for remote authenticated execution. Existing service policy and upload workflows are unchanged; health is delegated to the existing provider with the exact requested namespace. The gateway closes the provider when its owning client closes.

Mac live-provider verification: two independent STDIO process hops, actual provider name/version policy-drive-transfer 1.1.0, both exact reviewed descriptors, actual namespace catalog (13 configured, 9 enabled), real read-only remote health of macmini-warehouse returned ready=true, invalid arguments, disabled namespace and unexposed write tool rejected. No remote file content was downloaded or changed; no credentials were copied. All 75 core dist hashes remained unchanged after extension-only build. No client registration or persistent service installation occurred. Windows source/build verification does not establish access to the existing Drive provider.

The candidate standalone production guard is still in effect. The existing production service is unchanged. Real authenticated plugin/provider attachment, session lifecycle, complete 57-tool schema and operation parity, durable admission linkage, live per-client workflows, resource/latency comparison, rollback rehearsal and production cutover remain required. No deployment or live permissions are inferred from the fixture.

## Owner-run official OAuth read-only connection check

Run on the Mac mini in the operator's own terminal, with the browser on the same machine:

```sh
cd /Users/vicmac/DevMac/connector-next
node extensions/owner-oauth-canary.mjs --authorize
```

Use the official authorization URL printed by that terminal and authenticate the intended account. The script uses the SDK's normal authorization-code/PKCE flow and, if supported by the provider, ordinary public client registration. It opens a temporary loopback callback and verifies state, confines network requests to the existing official Coka origin, and holds the new session credentials only in memory. It does not import existing client tokens, modify permissions, or request an execution approval. Do not paste authorization URLs, callbacks, codes or tokens into chat. Existing server-side client registration/grant lifecycle remains with its operator.

The script calls account_status and uses the authenticated subject identity returned by the server, regardless of optional account profile registration, then obtains the existing Native preflight, then runs the candidate's actual NativeReadClient on a stat of connector/README.md. Only the result classification and receipt ID are printed. Success requires authenticated=true and verifiedNativeRead=true, not just browser login. If the new client lacks registration/authority or official OAuth fails, reconcile with the actual owner instead of retrying or bypassing. This is a read-only authenticated connection check to the **existing** service, not the new production server, no authority expansion and no cutover. Full actual operation parity, durable admission and OS authority remain release requirements.

The script imports the already-built dist/src modules as a standalone .mjs, so the extension-only TypeScript build does not recompile core modules. Mac syntax/import/no-opt-in checks and 75 unchanged core artifact hashes verified. The interactive live login has not been executed. No production change.

Each new owner canary run has its own callback and state. Complete only the current run's browser authorization while its terminal is active; the five-minute timer begins when the URL is issued. Failure reports a stage, safe reason/error type and optional HTTP status, without printing credentials, raw server errors or callback values. Do not reuse a terminated run's authorization URL.

## Operational ingress and external plugin catalog

- `extensions/native-operational-tools.ts`: registers the 10 Native operational MCP tools (`execution_preflight`, `host_request`, `host_file_read`, `host_file_write_cas`, `host_file_patch_cas`, `host_cancel`, `execution_wait`, `execution_status`, `execution_result`, `execution_verify`) without importing `src/`.
- `extensions/external-plugin-bridge.ts`: manages data-driven external MCP plugins (`extensions/plugins-catalog.json`) on top of `PluginGateway` with hot catalog reload, caller-scoped credentials, and outage isolation.
- `extensions/operational-ingress.mjs`: wires `dist/src/*` and `dist/extensions/*` into the confined operational HTTP/MCP server.

## Continue the live owner check with command and CAS write
The previous owner read result already established OAuth/Native read connectivity; do not repeat that check. If ready to verify the remaining operations, use the operator's own Mac terminal:

```sh
cd /Users/vicmac/DevMac/connector-next
node extensions/owner-oauth-canary.mjs --authorize --verify-operations
```

The prior one-shot session ended, so this mode requires one new interactive OAuth authorization and uses that one session for both new operations. It checks existing provider admission, executes only `git rev-parse --is-inside-work-tree`, then creates one unique synthetic marker under connector/plan using CAS absent. It does not overwrite any file or change permissions. The marker and receipt are reported for later exact-hash-verified cleanup; a failed or ambiguous write is never replayed. Return only the result JSON, not the authorization URL or credentials. This is an explicitly opted-in operation check against the existing authenticated service, not production cutover. Mac syntax/import/no-opt-in test passed; live operation-mode execution not yet performed.


## 2026-12-18 direct repair candidate (not deployed)

The operational entrypoint owns composition. Core imports no runtime modules. Runtime configuration, Buzz, account, approval, native execution and deployment services live under extensions/runtime/. Core's only new HTTP surface is the generic registerRoutes hook. Shared approval and native job state retain a single writer; those stateful features are deliberately deployed as one coordinated runtime bundle. Independent external HTTP/STDIO providers remain catalog-based, with local tool dispatch taking precedence over duplicate plugin names. No feature changes may require a core source edit merely to add an operational module.

Build core once, then build extensions against the core declaration output. A project reference prevents extension builds from re-emitting core. Keep the checked 5,000-line architecture limit and test both native and proxy tool inventories. The deployment catalog defaults to the actually deployed one-plugin inventory; Drive Transfer stays disabled.

Approval startup must load the existing signed ledger, using an explicitly configured integrity key file or the existing Telegram bridge integrity key and the established broker-state + .approvals path. Missing files, missing keys, invalid HMAC and active digest mismatches refuse startup. HMAC-verified expired records with historical scope digests are retained verbatim in a separate non-authoritative in-memory map; no scope digest rewrite, new grant, proof or automatic renewal is allowed. The signed state retains the original records on persistence. Approval history is readable without exposing executable authority. See docs/migration/postcutover-repair-261218.md for the protected cutover checklist.
