import { readFile } from "node:fs/promises";
import { webcrypto } from "node:crypto";
const file=process.argv[2];
const privateValue=process.env.DUTUNA_TOOL_PRIVATE_KEY_PKCS8;
if(!file||!privateValue){
 console.error("Usage: DUTUNA_TOOL_PRIVATE_KEY_PKCS8=<offline-private-key> node scripts/sign-tool-manifest.mjs manifest.json");
 process.exit(2);
}
const manifest=JSON.parse(await readFile(file,"utf8"));
const privateKey=await webcrypto.subtle.importKey("pkcs8",Buffer.from(privateValue,"base64"),{name:"Ed25519"},false,["sign"]);
const signature=Buffer.from(await webcrypto.subtle.sign({name:"Ed25519"},privateKey,new TextEncoder().encode(JSON.stringify(manifest)))).toString("base64");
console.log(JSON.stringify({manifest,signature},null,2));
