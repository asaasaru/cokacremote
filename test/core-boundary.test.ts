import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

function sourceFiles(dir:string):string[]{
  return readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.isDirectory()?sourceFiles(path.join(dir,e.name)):e.name.endsWith(".ts")?[path.join(dir,e.name)]:[]);
}
const root=path.resolve("src");
const files=sourceFiles(root);
describe("lightweight core architecture budget",()=>{
  it("keeps the core within its reviewed 5000-line source budget",()=>{
    expect(files.reduce((n,f)=>n+readFileSync(f,"utf8").trimEnd().split(/\r?\n/).length,0)).toBeLessThanOrEqual(5000);
  });
  it("prevents ordinary core imports of extensions or new feature packages",()=>{
    const deps=Object.keys(JSON.parse(readFileSync("package.json","utf8")).dependencies).sort();
    expect(deps).toEqual(["@modelcontextprotocol/sdk","express","zod"]);
    const check=(file:string,specifier:string)=>{
      if(specifier.startsWith("node:"))return;
      if(specifier.startsWith(".")){
        expect(path.resolve(path.dirname(file),specifier).startsWith(root+path.sep),file+":"+specifier).toBe(true);return;
      }
      expect(deps.some(d=>specifier===d||specifier.startsWith(d+"/")),file+":"+specifier).toBe(true);
    };
    // Source convention regression lint, not an authorization/security boundary.
    // TypeScript 7 no longer exposes the legacy compiler AST API.
    for(const file of files){
      const source=readFileSync(file,"utf8");
      for(const m of source.matchAll(/\b(?:from\s*|import\s*|import\s*\(\s*|require\s*\(\s*)["']([^"'\r\n]+)["']/g)){
        check(file,m[1]!);
      }
      for(const m of source.matchAll(/(?<![\w.#])(?:import|require)\s*\(\s*([^\s])/g)){
        expect(["'",'"'].includes(m[1]!),"Nonliteral core import: "+file).toBe(true);
      }
    }
  });
});
