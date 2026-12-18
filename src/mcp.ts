import type {Env,Identity} from "./types";
import {listTools,callTool} from "./tools";
import {audit} from "./security";
const response=(id:unknown,result:unknown)=>new Response(JSON.stringify({jsonrpc:"2.0",id,result}),{headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const error=(id:unknown,code:number,message:string)=>new Response(JSON.stringify({jsonrpc:"2.0",id,error:{code,message}}),{headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
export async function handleMcp(request:Request,env:Env,identity:Identity){
 if(request.method!=="POST")return new Response("Method Not Allowed",{status:405,headers:{allow:"POST"}});
 let body:unknown;try{body=await request.json();}catch{return error(null,-32700,"Parse error");}
 const rpc=body as {jsonrpc?:string;method?:string;id?:unknown;params?:Record<string,unknown>};
 if(!rpc||rpc.jsonrpc!=="2.0"||typeof rpc.method!=="string")return error(rpc?.id??null,-32600,"Invalid Request");
 const id=rpc.id??null;
 if(rpc.method==="initialize")return response(id,{protocolVersion:rpc.params?.protocolVersion||"2025-03-26",capabilities:{tools:{}},serverInfo:{name:"dutuna-hexstrike-ai",version:"0.2.0"}});
 if(rpc.method==="notifications/initialized")return new Response(null,{status:202});
 if(rpc.method==="ping")return response(id,{});
 if(rpc.method==="tools/list")return response(id,{tools:await listTools(env,identity)});
 if(rpc.method==="tools/call"){
  const name=String(rpc.params?.name||"");
  try{const result=await callTool(env,identity,name,(rpc.params?.arguments||{}) as Record<string,unknown>);return response(id,{content:[{type:"text",text:JSON.stringify(result)}],isError:false});}
  catch(e){await audit(env,identity,"mcp_tool_call","tool",name,"error",{error:e instanceof Error?e.message:"unknown_error"});return response(id,{content:[{type:"text",text:e instanceof Error?e.message:"tool_failed"}],isError:true});}
 }
 return error(id,-32601,"Method not found");
}
