# Coka Next 실행제어 네이티브 컷오버 설계 (2026-12-17)

상태: 이식+배선+스테이징 검증 완료, 운영 컷오버 미실행(부모 보고 후 승인 단계).

## 이식 범위 (connector-next/src, 구 runner/cokacremote/src verbatim 중심)
- execution-control: execution-tools(12도구 실등록), execution-router/adapters, executor-registry(+http), executor-client/server/network-bridge, native-tools, permission-preflight, safe-project-read, rdc-recovery, private-rpc, fallback-policy
- agentcore 브로커: agentcore-broker, agentcore-http, backend-health, circuit-breaker, isolated-pilot-policy, native-request-schema(추출)
- approval-http + telegram-totp: approval-http, approval-resume, telegram-totp-approval, operator-browser-pairing, ordinary-enrollment-review
- deployment: universal-execution-tools(execution_build_deploy 포함 10도구), universal-execution-ledger, completion-gate, recovery-workflow
- 배선: config(agentcore/executor/ledger 필드+env), mcp-server(서비스 구성+도구 등록), http-server(라우트 등록), operational-ingress(네이티브 모드 시 /internal 포워딩·프록시 Native 도구 비활성), agentcore-types 중복 통합
- 게이트: MCP_EXECUTION_NATIVE=true일 때만 구성/등록. 기본 off라 현 운영 무영향.

## 상태 단일 writer 불변조건
- 상태 파일군: agentcore-broker-v2.json(+.approvals/.executors.json/.ledger.json/.completion/) — 현재 구 엔진 docker volume cokacremote-state(/var/lib/cokacremote)가 유일 writer. 파일 락 없음, tmp+rename 방식이라 구·신 동시 가동 시 last-rename-wins로 유실.
- 승인 상태: ApprovalBroker 단일 인스턴스만 기록. telegram 라우트는 stateFile 없이 호출(기설정 유지, 재키잉 방지). 텔레그램 봇 폴러는 외부 브릿지(coka_totp_bridge.py) 소유 — 컷오버 시 브릿지 대상만 신 쪽으로 1회 전환.
- 따라서 컷오버는 "구 writer 정지 → 상태 인수 → 신 writer 기동" 원자 순서 필수.

## 컷오버 순서 (운영, 승인 후)
1. 사전: connector-next 빌드(dist 갱신), 카탈로그에서 coka-approval/coka-execution-control/coka-deployment 프록시 그룹 제거본 준비(도구명 중복 방지), env 준비(MCP_EXECUTION_NATIVE/APPROVAL_NATIVE, 상태 파일 경로 ~/.devmac/coka-next/state/, 디바이스 해시·텔레그램·executor 키는 구 컨테이너 env에서 값 비노출 이동).
2. 구 엔진 컨테이너 정지(devmac-cokacremote-workspace). 워커 폴링 일시 중단 허용 구간 공지.
3. 상태 복사: docker volume cokacremote-state의 agentcore-broker-v2.json* + account-profiles.json을 ~/.devmac/coka-next/state/로 복사(0600), 해시 대조. oauth-state는 이미 신 쪽이 writer라 건드리지 않음.
4. 신 ingress 재기동(launchd, MCP_EXECUTION_NATIVE=true + 새 카탈로그). /internal 포워딩 자동 off.
5. 검증: health, tools/list(중복 0, execution_*/executor_*/host_* 네이티브), 워커 재등록·poll, execution_request 종단 1건, 승인 라우트, 텔레그램 브릿지 대상 전환 후 승인 1건, 프로브.
6. Cloudflare /internal/* 분리 규칙 제거(전부 3010으로).
7. 롤백: 신 정지 → 상태 파일 역복사(신 writer 구간 변경분 포함) → 구 컨테이너 기동 → 카탈로그/라우팅 복원. 상태 역복사 없이는 롤백 금지(승인·원장 유실).

## 스테이징 검증 (2026-12-17 23:52~23:55 KST)
- tsc 전체 exit 0. 임시 빌드(/tmp, 운영 dist 무접촉) + 3019 포트 + 임시 상태로 기동.
- health 200, initialize 200, tools/list 51개(프록시 카탈로그 비움 기준), execution_request/route, executor_register, execution_build_deploy, request_capability, approval_status, host_request 전부 네이티브 노출.
- /internal/agentcore/poll: 정상 키 409(미등록 디바이스, 인증 통과), 잘못된 키 401. /approvals 라우트 응답 확인.
- vitest operational-ingress+approval-broker 38/38 PASS.
- 미검증: 실제 워커 등록 종단, 텔레그램 승인 종단, executor 소켓 경로(컨테이너 전용), 구 테스트 일부 미이식(telegram-totp/approval-http/universal 통합 등).

## 남은 것
- 운영 컷오버 승인·실행(위 순서), 카탈로그 프록시 그룹 제거본, env 값 이동, 브릿지 전환.
- core-boundary 5,000줄 예산 초과(이식 누계) — 예산 결정 필요.
- 커밋 미실행(병행 작업 트리, 부모 판단).
