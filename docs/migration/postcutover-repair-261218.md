# RFM2612170921 후속 — Coka Next 경량화 및 OTP 복원 후보

상태: 독립 작업 공간에서 직접 수정 및 회귀 검증. 운영 전환은 별도 보호 배포 승인 필요.

## 결정
구 Coka 복구 대신 현행 Next의 연결, OAuth, Buzz, AgentCore 상태를 유지한다. 현행 운영 checkout, launchd, 상태 파일, Cloudflare 라우팅은 수정하지 않았다.

## 변경
- 기존 43개 도메인 소스를 extensions/runtime/으로 이동, 실행 설정도 분리. Core 4,921줄, 5,000줄 한도 보존.
- Core/extension 빌드 분리: TS 프로젝트 참조로 extension 빌드가 Core 81개 산출물을 변경하지 않음.
- 승인 원장 연결 누락 복구: 기존 상태 경로 및 기존 Telegram bridge HMAC 키를 사용. 누락/불일치 시 memory-only 기동 금지.
- 실제 signed 원장 사본 375 요청/267 grants 대조: 80 scope digest 불일치는 모두 만료, 활성 grant 0. 비실행 역사 기록으로만 유지; 기존 scopeDigest 변경 없음. 활성 불일치는 기동 거부. 기존 두 요청 approved / grant expired 복원, 저장 및 재기동 검증.
- 로컬 도구와 외부 catalog 중복 시 로컬 도구가 우선. 실제 catalog 기준으로 중복 legacy proxy 그룹 제거. 계정/승인/health 라우트 보존.
- 기존 OTP/CPAA, approval history, resume, account HTTP 테스트 복원. 실제 사용자 OTP 입력이나 live deployment는 시행하지 않음.
- MCP Events 신규 운영 활성화 및 Drive Transfer 활성화는 하지 않음.

## 배포 전 보호 절차 (실행하지 않은 항목)
1. 별도 릴리스 브랜치의 정확한 Git SHA/clean build/manifest를 승인 대상에 고정하고, 현행 Next 운영 소스/빌드 및 기존 구 엔진 archive 보존. 독립 저장소의 커밋을 기존 connector Docker CDH commit으로 위장하지 않는다.
2. 기존 launchd가 사용하는 경로 및 실행 인자 확인. 기존 OAuth, Buzz, AgentCore, approval 원장, 설정은 private 상태 위치에 유지하고 기존 키를 변경하거나 출력하지 않는다. 승인 브로커가 memory-only였던 기간의 요청/결정/실행 영수증은 기존 호출자별 상태와 대조, 미결/불확실 작업은 재실행 금지. 공유 원장 writer가 단 하나인지 확인.
3. 운영 승인 후 기존 ingress 정상 종료 및 worker drain. 원래 checkout과 산출물 보존, 정확한 승인 후보 소스를 적용하고 build:core 및 build:extensions 실행. 기존 launchd 설정으로 단일 ingress 기동. 동시에 두 writer 기동 금지.
4. 공개 health 및 approvalPersistence=verified, 기존 두 요청 status, 57 tool 이름/descriptor, 등록된 Mac/Win worker, 실제 read-only 작업, Buzz receipt 및 새 보호 OTP 1건의 실제 승인·실행·영수증, 중복 금지, 재기동 후 기록 검증. 신규 user 승인 실제 종단은 보호 승인 필요.
5. 실패 시 후보 중지, 상태 변화가 없는지 확인하고 기존 소스/산출물 및 상태를 일관되게 복원. 승인/실행 결과 발생 후에는 상태 역이전 및 호환성 검증 없이 rollback 금지. 구 엔진 병행 기동 금지.

현재 이 후보는 운영본이 아니며, 실제 승인 원장 원본에는 변경을 가하지 않았다. 모든 테스트는 격리된 합성 자격증명/작업 영역을 사용했다. 실제 원장 복사본만 HMAC/복원 시험 후 제거했다.
