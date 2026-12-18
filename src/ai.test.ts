import {describe,it,expect} from "vitest";
import {analyzeFinding} from "./ai";
import type {Env,Identity} from "./types";

const env={AI:undefined,AI_MODEL:undefined} as unknown as Env;
const identity:Identity={email:"tester@example.com",sub:"test-sub",role:"analyst",userId:"user-1",tenantId:"tenant-1"};

describe("safe evidence triage",()=>{
 it("uses a deterministic rules engine when no model is configured",async()=>{
  const result=await analyzeFinding(env,identity,{title:"Missing Content-Security-Policy",description:"The response did not include Content-Security-Policy",severity:"unknown",evidence:{header:"content-security-policy",observed:false}});
  expect(result.severity).toBe("medium");
  expect(result.engine).toBe("rules-v1");
  expect(result.confidence).toBeLessThanOrEqual(1);
  expect(result.recommendations.length).toBeGreaterThan(0);
 });
 it("does not upgrade an unknown issue to critical based on empty evidence",async()=>{
  const result=await analyzeFinding(env,identity,{title:"Unclassified observation",description:"No supporting evidence",severity:"unknown",evidence:{}});
  expect(result.severity).toBe("unknown");
 });
});
