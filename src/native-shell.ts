/** Shell invocation for isolated candidate tests; OS authorization is external. */
import path from "node:path";
export function defaultNativeShell(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string {
  return env.MCP_DEFAULT_SHELL?.trim() || (platform === "win32"
    ? "powershell.exe"
    : env.SHELL?.trim() || "/bin/bash");
}
export function nativeShellArguments(executable: string, command: string, login: boolean, platform: NodeJS.Platform = process.platform): string[] {
  const name = path.win32.basename(executable).toLowerCase();
  if (platform === "win32" && ["powershell", "powershell.exe", "pwsh", "pwsh.exe"].includes(name)) {
    return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command];
  }
  return [login ? "-lc" : "-c", command];
}
