// node load/sigv4.test.mjs: the k6 signer must match botocore byte for byte.
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { sign } from "./sigv4.js";

const crypto = {
  sha256Hex: (d) => createHash("sha256").update(d, "utf8").digest("hex"),
  hmac: (k, d) => createHmac("sha256", k).update(d, "utf8").digest(),
  hmacHex: (k, d) => createHmac("sha256", k).update(d, "utf8").digest("hex"),
};
const { vectors } = JSON.parse(readFileSync(new URL("../contracts/sigv4-vectors.json", import.meta.url)));
for (const v of vectors) {
  const d = v.amz_date;
  const when = new Date(`${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}T${d.slice(9, 11)}:${d.slice(11, 13)}:${d.slice(13, 15)}Z`);
  const creds = { accessKeyId: v.access_key, secretAccessKey: v.secret_key, sessionToken: v.session_token };
  const h = sign(crypto, creds, v.region, v.service, v.method, v.url, v.body, v.content_type, when);
  assert.equal(h.authorization, v.expected_authorization, v.name);
  console.log(`ok ${v.name}`);
}
