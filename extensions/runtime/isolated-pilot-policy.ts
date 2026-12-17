/** Existing RFM2612110357 isolated approval canary. This restriction is
 * server-owned and deliberately narrow; it grants no access. A changed
 * registration must be explicitly reviewed rather than silently widened. */
export const isolatedPilot = {
  projectId: "connector-isolated",
  deviceId: "mac-isolated-msg-11f948ed",
  root: "/Users/vicmac/DevMac/connector/runner/cokacremote",
  command: { executable: "npm", args: ["run", "typecheck"] },
} as const;
export function isIsolatedPilot(projectId:string, deviceId:string):boolean {
  return projectId === isolatedPilot.projectId || deviceId === isolatedPilot.deviceId;
}
export function isolatedPilotCommandMatches(executable?:string, args?:readonly string[]):boolean {
  return executable === isolatedPilot.command.executable &&
    JSON.stringify(args ?? []) === JSON.stringify(isolatedPilot.command.args);
}
export function isolatedPilotTargetMatches(projectId:string,deviceId:string,root:string):boolean {
  return projectId === isolatedPilot.projectId && deviceId === isolatedPilot.deviceId && root === isolatedPilot.root;
}
export function isolatedPilotDenial(input:{projectId:string,deviceId:string,root:string,op?:string,executable?:string,args?:readonly string[],timeoutSec?:number,cleanup?:unknown}):string|undefined {
  if (!isIsolatedPilot(input.projectId,input.deviceId)) return undefined;
  if (!isolatedPilotTargetMatches(input.projectId,input.deviceId,input.root)) return "Isolated Plan registration changed";
  if(input.op !== "exec" || !isolatedPilotCommandMatches(input.executable,input.args) ||
     input.cleanup !== undefined || (input.timeoutSec !== undefined && input.timeoutSec > 30)) {
    return "Isolated Plan permits only npm run typecheck (maximum 30 seconds)";
  }
  return undefined;
}
