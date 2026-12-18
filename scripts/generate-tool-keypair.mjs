import { webcrypto } from "node:crypto";
const pair = await webcrypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
const publicKey = Buffer.from(await webcrypto.subtle.exportKey("raw",pair.publicKey)).toString("base64");
const privateKey = Buffer.from(await webcrypto.subtle.exportKey("pkcs8",pair.privateKey)).toString("base64");
console.log(JSON.stringify({
  warning:"Keep private_key_pkcs8_base64 offline. Never commit it or upload it to the Worker.",
  public_key_raw_base64:publicKey,
  private_key_pkcs8_base64:privateKey
},null,2));
