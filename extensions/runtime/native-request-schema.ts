/** Native request schema extracted verbatim from legacy native-tools.ts
 * (agentcore-broker port, 2026-12-17). Only the strict operation union the
 * broker validates/persists lives here; tool registration and permission
 * logic stay with the native-tools port. Keep in sync with the worker
 * protocol: unknown fields are rejected (.strict()) by design. */
import * as z from "zod/v4";
import { isProjectLocalExecutable } from "./capability-policy.js";

const approvalRequestId=z.string().uuid().optional().describe("Human approval ID for exact Native scope.");
const read=z.object({approvalRequestId,op:z.enum(['read','stat']),path:z.string().min(1).max(2048),offset:z.number().int().nonnegative().optional(),maxBytes:z.number().int().min(1).max(131072).optional()}).strict();
const nativeExecutableSchema=z.string().min(1).max(256).refine(v=>/^[A-Za-z0-9._+-]+$/.test(v)||isProjectLocalExecutable(v),"Executable must be a bare name or project-local runtime path (.venv/bin/*, node_modules/.bin/*, bin/*)");
const listDir=z.object({approvalRequestId,op:z.literal('list_dir'),path:z.string().min(1).max(2048).default('.'),depth:z.number().int().min(1).max(3).default(1),limit:z.number().int().min(1).max(500).default(200)}).strict();
const mkdirOp=z.object({approvalRequestId,op:z.literal('mkdir'),path:z.string().min(1).max(2048),parents:z.boolean().default(true)}).strict();
const copyOp=z.object({approvalRequestId,op:z.literal('copy'),source:z.string().min(1).max(2048),destination:z.string().min(1).max(2048),overwrite:z.boolean().default(false)}).strict();
const moveOp=z.object({approvalRequestId,op:z.literal('move'),source:z.string().min(1).max(2048),destination:z.string().min(1).max(2048),overwrite:z.boolean().default(false)}).strict();
const writeOp=z.object({approvalRequestId,op:z.literal('write'),path:z.string().min(1).max(2048),content:z.string().max(262144),expectedSha256:z.union([z.literal('absent'),z.string().regex(/^[a-f0-9]{64}$/)]),createParents:z.boolean().optional()}).strict();
const patchOp=z.object({approvalRequestId,op:z.literal('patch'),path:z.string().min(1).max(2048),target:z.string().min(1).max(65536),replacement:z.string().max(131072),replaceAll:z.boolean().optional(),expectedSha256:z.string().regex(/^[a-f0-9]{64}$/)}).strict();
const execOp=z.object({approvalRequestId,op:z.literal('exec'),executable:nativeExecutableSchema,args:z.array(z.string().max(20000)).max(64).default([]),timeoutSec:z.number().int().min(1).max(3600).optional(),cleanup:z.literal('tvauto-tradingview').optional()}).strict();
const trashOp=z.object({approvalRequestId,op:z.literal('trash'),paths:z.array(z.string().min(1).max(2048)).min(1).max(200)}).strict();
const cleanCacheOp=z.object({approvalRequestId,op:z.literal('clean_cache'),paths:z.array(z.string().min(1).max(2048)).min(1).max(50)}).strict();
const pipelineStepSchema=z.discriminatedUnion('op',[read,listDir,mkdirOp,copyOp,moveOp,writeOp,patchOp,execOp,trashOp,cleanCacheOp]);
export const nativeRequestSchema=z.discriminatedUnion('op',[
  read,
  listDir,
  mkdirOp,
  copyOp,
  moveOp,
  writeOp,
  patchOp,
  execOp,
  z.object({approvalRequestId,op:z.literal('batch'),items:z.array(read).min(1).max(16)}).strict(),
  z.object({approvalRequestId,op:z.literal('pipeline'),steps:z.array(pipelineStepSchema).min(1).max(16),stopOnError:z.boolean().default(true),subroot:z.string().min(1).max(2048).optional()}).strict(),
  trashOp,
  cleanCacheOp,
]);

export type NativeRequest = z.infer<typeof nativeRequestSchema>;
