import { describe, expect, it } from "vitest";
import { defaultNativeShell, nativeShellArguments } from "../src/native-shell.js";
describe("native shell invocation", () => {
  it("preserves explicit configured shell", () => expect(defaultNativeShell("win32", {MCP_DEFAULT_SHELL:"pwsh.exe"})).toBe("pwsh.exe"));
  it("selects PowerShell on Windows and the configured POSIX shell on Mac", () => {
    expect(defaultNativeShell("win32", {})).toBe("powershell.exe");
    expect(defaultNativeShell("darwin", {SHELL:"/bin/zsh"})).toBe("/bin/zsh");
    expect(defaultNativeShell("darwin", {})).toBe("/bin/bash");
  });
  it("passes Windows PowerShell command as one argument", () => {
    expect(nativeShellArguments("powershell.exe", "[Console]::Write('ok')",true,"win32")).toEqual(["-NoLogo","-NoProfile","-NonInteractive","-Command","[Console]::Write('ok')"]);
  });
  it("preserves POSIX invocation semantics", () => {
    expect(nativeShellArguments("/bin/bash","printf ok",true,"darwin")).toEqual(["-lc","printf ok"]);
    expect(nativeShellArguments("/bin/sh","printf ok",false,"linux")).toEqual(["-c","printf ok"]);
  });
});
