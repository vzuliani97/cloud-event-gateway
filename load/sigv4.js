// SigV4 for API Gateway (execute-api), shared by the k6 load test and its Node unit test.
// The crypto functions are injected so the same code runs under k6 (k6/crypto) and Node (node:crypto),
// and is checked against the botocore vectors in contracts/sigv4-vectors.json.

function encodeSegment(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

function canonicalPath(path) {
  if (!path) return "/";
  return path.split("/").map(encodeSegment).join("/");
}

function canonicalQuery(query) {
  if (!query) return "";
  return query
    .split("&")
    .map((pair) => {
      const i = pair.indexOf("=");
      const k = i < 0 ? pair : pair.slice(0, i);
      const v = i < 0 ? "" : pair.slice(i + 1);
      return [encodeSegment(decodeURIComponent(k)), encodeSegment(decodeURIComponent(v))];
    })
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => k + "=" + v)
    .join("&");
}

function splitUrl(url) {
  const m = /^https:\/\/([^/?#]+)([^?#]*)(?:\?([^#]*))?$/.exec(url);
  if (!m) throw new Error("only https URLs are signed");
  let host = m[1];
  if (host.endsWith(":443")) host = host.slice(0, -4);
  return { host, path: m[2], query: m[3] || "" };
}

export function amzDate(d) {
  return d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

// crypto: { sha256Hex(stringOrBytes), hmac(key, string) -> key bytes, hmacHex(key, string) }
export function sign(crypto, creds, region, service, method, url, body, contentType, now) {
  const { host, path, query } = splitUrl(url);
  const date = amzDate(now);
  const day = date.slice(0, 8);
  const headers = { host: host, "x-amz-date": date };
  if (contentType) headers["content-type"] = contentType;
  if (creds.sessionToken) headers["x-amz-security-token"] = creds.sessionToken;
  const names = Object.keys(headers).sort();
  const canonicalHeaders = names.map((n) => n + ":" + String(headers[n]).trim() + "\n").join("");
  const signedHeaders = names.join(";");
  const canonicalRequest = [
    method,
    canonicalPath(path),
    canonicalQuery(query),
    canonicalHeaders,
    signedHeaders,
    crypto.sha256Hex(body || ""),
  ].join("\n");
  const scope = `${day}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", date, scope, crypto.sha256Hex(canonicalRequest)].join("\n");
  let key = "AWS4" + creds.secretAccessKey;
  for (const part of [day, region, service, "aws4_request"]) key = crypto.hmac(key, part);
  const signature = crypto.hmacHex(key, stringToSign);
  const out = {};
  for (const n of names) if (n !== "host") out[n] = headers[n];
  out.authorization =
    `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${scope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return out;
}
