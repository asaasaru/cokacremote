/**
 * Read-only migration inventory. No grants, no execution, no authority decisions.
 * The caller supplies metadata from authenticated registry exports.
 */
export interface WorkspaceRecord {
  readonly id: string;
  readonly device: string;
  readonly root: string;
}
export type IdentityFinding =
  | { kind: "exact"; record: WorkspaceRecord }
  | { kind: "missing"; id: string }
  | { kind: "ambiguous"; id: string; matches: readonly WorkspaceRecord[] }
  | { kind: "alias-candidate"; id: string; matches: readonly WorkspaceRecord[] }
  | { kind: "conflict"; id: string; matches: readonly WorkspaceRecord[] };

export function inspectIdentity(expected: WorkspaceRecord, records: readonly WorkspaceRecord[]): IdentityFinding {
  // Root strings must already have been canonicalized by their own OS.
  // Never equate Windows paths with POSIX paths or infer permission from an alias.
  const matches = records.filter(r => r.id === expected.id);
  if (matches.length > 1) return { kind: "ambiguous", id: expected.id, matches };
  const exact = matches[0];
  if (exact) {
    if (exact.device === expected.device && exact.root === expected.root) {
      return { kind: "exact", record: exact };
    }
    return { kind: "conflict", id: expected.id, matches };
  }
  const aliases = records.filter(r => r.device === expected.device && r.root === expected.root);
  if (aliases.length) return { kind: "alias-candidate", id: expected.id, matches: aliases };
  return { kind: "missing", id: expected.id };
}
