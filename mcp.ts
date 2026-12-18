import type { Env, Identity } from "./types";
import { listTools, callTool } from "./tools";
import { audit } from "./security";

const response = (id: unknown, result: unknown, status = 200) =>
  new Response(JSON.stringify({ jsonrpc:"2.0", id, result }), {
    status, headers:{ "content-type":"application/json; charset=utf-8", "cache-control":"no-store" }
  });
const error = (id: unknown, code: number, message: string) =>
  new Response(JSON.stringify({ jsonrpc:"2.0", id, error:{code,message} }), {
    status:200, headers:{ "content-type":"application/json; charset=utf-8", "cache-control":"no-store" }
  });

export async function handleMcp(request: Request, env: Env, identity: Identity) {
  if (request.method !== "POST") return new Response("Method Not Allowed", {status:405});
  let body: any;
  try { body = await request.json(); } catch { return error(null,-32700,"Parse error"); }
  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") return error(body?.id ?? null,-32600,"Invalid Request");
  const id = body.id ?? null;
  if (body.method === "initialize") {
    return response(id, {
      protocolVersion: body.params?.protocolVersion || "2025-03-26",
      capabilities:{ tools:{} },
      serverInfo:{ name:"dutuna-hexstrike-ai", version:"0.1.0" }
    });
  }
  if (body.method === "notifications/initialized") return new Response(null,{status:202});
  if (body.method === "ping") return response(id,{});
  if (body.method === "tools/list") return response(id,{tools:listTools()});
  if (body.method === "tools/call") {
    const name = String(body.params?.name || "");
    try {
      const result = await callTool(env, identity, name, body.params?.arguments || {});
      return response(id,{ content:[{type:"text",text:JSON.stringify(result)}], isError:false });
    } catch (e) {
      await audit(env, identity, "mcp_tool_call", "tool", name, "error",
        { error: e instanceof Error ? e.message : "unknown_error" });
      return response(id,{ content:[{type:"text",text:e instanceof Error ? e.message : "tool_failed"}], isError:true });
    }
  }
  return error(id,-32601,"Method not found");
}
