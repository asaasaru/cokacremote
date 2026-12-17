import type { PolicyProfile } from "./capability-policy.js";

const SANDBOX = "/work/sandbox";
const TVAUTO = "/Users/vicmac/DevMac/Biz/TVauto";
const WEBAI_ROOTS = [
  "/Users/vicmac/DevMac/connector/webai/webai-connector",
  "/Users/vicmac/DevMac",
  "F:\\DevF\\UTIL\\connector\\webaiconnector",
  "F:\\DevF",
];
const EGO_EXECUTABLES = [
  "ego-browser",
  "ego-browser.exe",
  "ego",
  "ego.exe",
  "EgoLite",
  "EgoLite.exe",
];
const EXECUTABLES = [
  "git",
  "node",
  "npm",
  "python",
  "python3",
  "pytest",
  ...EGO_EXECUTABLES,
];

export const baseCokaProfile: PolicyProfile = {
  id: "coka-base",
  alwaysAllow: [
    { capability: "workspace.read", paths: [SANDBOX] },
    { capability: "workspace.write", paths: [SANDBOX] },
    {
      capability: "host.exec",
      paths: WEBAI_ROOTS,
      commands: EGO_EXECUTABLES,
    },
  ],
  approvalRequired: [
    { capability: "workspace.exec", paths: [SANDBOX] },
    { capability: "host.read" },
    { capability: "host.write" },
    { capability: "host.exec" },
    { capability: "package.install" },
    { capability: "destructive.fs" },
  ],
  hardDeny: [
    { capability: "real_trading" },
    { capability: "secrets.read" },
    { capability: "docker.socket" },
    { capability: "browser.personal_profile" },
    { capability: "host.unrestricted" },
  ],
};

export const pineTvautoProfile: PolicyProfile = {
  id: "pine-tvauto",
  alwaysAllow: [...baseCokaProfile.alwaysAllow],
  approvalRequired: [
    { capability: "workspace.exec", paths: [SANDBOX], commands: EXECUTABLES },
    { capability: "host.read", paths: [TVAUTO] },
    { capability: "host.write", paths: [TVAUTO] },
    { capability: "destructive.fs", paths: [TVAUTO] },
    { capability: "package.install", paths: [TVAUTO] },
    {
      capability: "host.exec",
      paths: [TVAUTO],
      commands: EXECUTABLES,
    },
    { capability: "tradingview.app" },
    {
      capability: "tradingview.cdp",
      networkTargets: ["127.0.0.1:9229", "127.0.0.1:9333", "127.0.0.1:9222"],
    },
    { capability: "loopback.http", networkTargets: ["127.0.0.1:5300"] },
  ],
  hardDeny: [...baseCokaProfile.hardDeny],
};

const CANARY_ROOT =
  "/Users/vicmac/DevMac/connector/agentcore-mac/agentcore-cpaa-canary-rootfix-20261004";

export const cpaaCanaryProfile: PolicyProfile = {
  id: "cpaa-canary",
  alwaysAllow: [
    ...baseCokaProfile.alwaysAllow,
    { capability: "host.read", paths: [CANARY_ROOT] },
  ],
  approvalRequired: [
    { capability: "host.write", paths: [CANARY_ROOT] },
  ],
  hardDeny: [...baseCokaProfile.hardDeny],
};

const PROFILES = new Map<string, PolicyProfile>([
  [baseCokaProfile.id, baseCokaProfile],
  [pineTvautoProfile.id, pineTvautoProfile],
  [cpaaCanaryProfile.id, cpaaCanaryProfile],
]);

export function getPolicyProfile(profileId: string): PolicyProfile {
  const profile = PROFILES.get(profileId);
  if (!profile) {
    throw new Error(`Unknown policy profile: ${profileId}`);
  }
  return profile;
}

export function listPolicyProfileIds(): string[] {
  return [...PROFILES.keys()];
}
