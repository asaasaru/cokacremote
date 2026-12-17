import { describe, it, expect } from "vitest";
import { projectNativeReadObservation } from "../src/native-receipt-observer.js";
const identity={requestId:"native-1",digest:"b".repeat(64),subject:"synthetic-principal",device:"synthetic-device"};
const binding={transportRequestId:"native-1",subjectId:identity.subject,deviceId:identity.device,projectId:"synthetic-project",actionDigest:"b".repeat(64)};
const response={completionScope:"operation",request:{requestId:binding.transportRequestId,subjectId:binding.subjectId,deviceId:binding.deviceId,projectId:binding.projectId,actionDigest:binding.actionDigest,backend:"agentcore.native",capability:"host.read",status:"completed",result:{testsPassed:true}}};
describe("read-only native observation projection",()=>{
  it("recognizes only the bound successful read operation",()=>expect(projectNativeReadObservation(identity,binding,response).state).toBe("succeeded"));
  it.each(["requestId","subjectId","deviceId","projectId","actionDigest","backend","capability"] as const)("rejects mismatched %s",key=>{
    expect(projectNativeReadObservation(identity,binding,{...response,request:{...response.request,[key]:"other"}}).state).toBe("uncertain");
  });
  it("does not claim task completion or success without verified operation evidence",()=>{
    expect(projectNativeReadObservation(identity,binding,{...response,completionScope:"task"}).state).toBe("uncertain");
    expect(projectNativeReadObservation(identity,binding,{...response,request:{...response.request,result:{}}}).state).toBe("uncertain");
  });
  it.each(["queued","leased"] as const)("preserves pending %s",status=>{
    expect(projectNativeReadObservation(identity,binding,{...response,request:{...response.request,status}}).state).toBe("running");
  });
  it.each(["blocked","expired","cancelled","unknown"] as const)("does not turn %s into a replay or success",status=>{
    expect(projectNativeReadObservation(identity,binding,{...response,request:{...response.request,status}}).state).toBe("uncertain");
  });
  it("rejects mismatched candidate subject/device or absent response",()=>{
    expect(projectNativeReadObservation({...identity,subject:"other"},binding,response).state).toBe("uncertain");
    expect(projectNativeReadObservation({...identity,requestId:"other"},binding,response).state).toBe("uncertain");
    expect(projectNativeReadObservation({...identity,digest:"a".repeat(64)},binding,response).state).toBe("uncertain");
    expect(projectNativeReadObservation(identity,binding,undefined).state).toBe("uncertain");
  });
});
