// k6 load test for the deployed gateway: SigV4-signed submits at a fixed arrival rate, then a
// verification pass that reads every document back and records the server-side end-to-end time.
// Bounded on purpose (default 5 req/s for 60 s): this measures latency, it is not a capacity test.
//
//   k6 run -e API_URL=... -e AWS_REGION=... -e AWS_ACCESS_KEY_ID=... -e AWS_SECRET_ACCESS_KEY=... \
//          -e AWS_SESSION_TOKEN=... -e DOCS=docs.json load/gateway.js
import http from "k6/http";
import crypto from "k6/crypto";
import exec from "k6/execution";
import { check, sleep } from "k6";
import { SharedArray } from "k6/data";
import { Counter, Rate, Trend } from "k6/metrics";
import { sign } from "./sigv4.js";

const RATE = Number(__ENV.RATE || 5);
const DURATION_S = Number(__ENV.DURATION_S || 60);
const TOTAL = RATE * DURATION_S;
const API = __ENV.API_URL;
const REGION = __ENV.AWS_REGION;
const CREDS = {
  accessKeyId: __ENV.AWS_ACCESS_KEY_ID,
  secretAccessKey: __ENV.AWS_SECRET_ACCESS_KEY,
  sessionToken: __ENV.AWS_SESSION_TOKEN,
};

const docs = new SharedArray("docs", () =>
  open(__ENV.DOCS || "docs.json")
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l)),
);

const toBuffer = (r) => (r instanceof ArrayBuffer ? r : new Uint8Array(r).buffer);
const k6crypto = {
  sha256Hex: (d) => crypto.sha256(d, "hex"),
  hmac: (k, d) => toBuffer(crypto.hmac("sha256", k, d, "binary")),
  hmacHex: (k, d) => crypto.hmac("sha256", k, d, "hex"),
};

const submitMs = new Trend("submit_ms", true);
const e2eMs = new Trend("e2e_ms", true);
const submitOk = new Rate("submit_ok");
const verified = new Counter("documents_verified");
const notTerminal = new Counter("documents_not_terminal");

export const options = {
  scenarios: {
    submit: {
      executor: "constant-arrival-rate",
      exec: "submit",
      rate: RATE,
      timeUnit: "1s",
      duration: `${DURATION_S}s`,
      preAllocatedVUs: 10,
      maxVUs: 20,
    },
    verify: {
      executor: "shared-iterations",
      exec: "verify",
      vus: 5,
      iterations: TOTAL,
      startTime: `${DURATION_S + 15}s`,
      maxDuration: "5m",
    },
  },
  thresholds: {
    submit_ok: ["rate>0.99"],
    "submit_ms{scenario:submit}": ["p(95)<1500"],
    documents_not_terminal: ["count<1"],
  },
  summaryTrendStats: ["min", "med", "p(90)", "p(95)", "p(99)", "max", "count"],
};

function signed(method, url, body) {
  const headers = sign(k6crypto, CREDS, REGION, "execute-api", method, url, body, body ? "application/json" : null, new Date());
  if (body) headers["content-type"] = "application/json";
  return headers;
}

export function submit() {
  const doc = docs[exec.scenario.iterationInTest % docs.length];
  const url = `${API}/documents`;
  const body = JSON.stringify(doc);
  const res = http.post(url, body, { headers: signed("POST", url, body), tags: { name: "POST /documents" } });
  submitMs.add(res.timings.duration);
  const ok = res.status === 202 || res.status === 200;
  submitOk.add(ok);
  check(res, { "submit accepted (202/200)": () => ok });
}

export function verify() {
  const doc = docs[exec.scenario.iterationInTest % docs.length];
  const url = `${API}/documents/${doc.document_id}`;
  for (let i = 0; i < 90; i++) {
    const res = http.get(url, {
      headers: signed("GET", url, ""),
      tags: { name: "GET /documents/{id}" },
      responseCallback: http.expectedStatuses(200, 404),
    });
    if (res.status === 200) {
      const b = res.json();
      if (b.status === "VERIFIED" || b.status === "REJECTED") {
        if (b.status === "VERIFIED") verified.add(1);
        if (b.finalized_at_ms && b.created_at_ms) e2eMs.add(b.finalized_at_ms - b.created_at_ms);
        return;
      }
    }
    sleep(1);
  }
  notTerminal.add(1);
}

export function handleSummary(data) {
  return { "reports/k6-summary.json": JSON.stringify(data, null, 2) };
}
