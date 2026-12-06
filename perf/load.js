// HTTP acceptance load test (SigV4-signed). Measures the API only; end-to-end
// processing latency comes from tools/live.py bulk, which reads finalized_at_ms.
//
//   eval "$(aws configure export-credentials --format env)"   # producer role session
//   k6 run -e API_URL=https://<id>.execute-api.us-east-1.amazonaws.com -e RATE=10 -e DURATION=60s perf/load.js
//
// Cost note: each iteration is one API call, one Lambda, one S3 PUT and a few
// DynamoDB writes. 10 req/s for 60 s is 600 documents; keep runs short.
import http from 'k6/http';
import crypto from 'k6/crypto';
import { check } from 'k6';
import exec from 'k6/execution';
import { Counter } from 'k6/metrics';
import { AWSConfig, Endpoint, SignatureV4 } from 'https://jslib.k6.io/aws/0.14.0/signature.js';

const API = __ENV.API_URL;
const run = Math.random().toString(36).slice(2, 10);
const duplicates = new Counter('duplicate_responses');

export const options = {
  scenarios: {
    accept: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE || 5),
      timeUnit: '1s',
      duration: __ENV.DURATION || '30s',
      preAllocatedVUs: 10,
      maxVUs: 30,
    },
  },
  // No latency promise before a baseline exists; only correctness gates.
  thresholds: {
    checks: ['rate>0.99'],
    'http_req_failed{expected_response:true}': ['rate<0.01'],
  },
  summaryTrendStats: ['p(50)', 'p(95)', 'p(99)', 'avg', 'max'],
};

const aws = new AWSConfig({
  region: __ENV.AWS_REGION || 'us-east-1',
  accessKeyId: __ENV.AWS_ACCESS_KEY_ID,
  secretAccessKey: __ENV.AWS_SECRET_ACCESS_KEY,
  sessionToken: __ENV.AWS_SESSION_TOKEN,
});
const signer = new SignatureV4({
  service: 'execute-api',
  region: aws.region,
  credentials: {
    accessKeyId: aws.accessKeyId,
    secretAccessKey: aws.secretAccessKey,
    sessionToken: aws.sessionToken,
  },
  uriEscapePath: true,
  applyChecksum: false,
});

// Same canonical form as gateway/document.py: sorted keys, no whitespace.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

function invoice(id) {
  const qty = 1 + (id % 4);
  const unit = 150000 + (id % 97) * 100;
  const doc = {
    schema_version: 1,
    document_id: `k6-${run}-${id}`,
    event_id: `evt-k6-${run}-${id}`,
    invoice_number: `SYN-${String(id).padStart(6, '0')}`,
    currency: 'COP',
    issued_at: '2026-12-06',
    lines: [{ description: 'Synthetic item', quantity: qty, unit_price_minor: unit, line_total_minor: qty * unit }],
    total_minor: qty * unit,
  };
  doc.checksum_sha256 = crypto.sha256(canonical(doc), 'hex');
  return JSON.stringify(doc);
}

export default function () {
  // Every 10th iteration resubmits an earlier document: duplicates must return 200.
  const n = exec.scenario.iterationInTest;
  const id = n % 10 === 9 && n > 0 ? n - 5 : n;
  const body = invoice(id);
  const url = new URL(API);
  const signed = signer.sign({
    method: 'POST',
    endpoint: new Endpoint(`${url.protocol}//${url.host}`),
    path: '/documents',
    headers: { 'content-type': 'application/json' },
    body,
  });
  const res = http.post(signed.url, body, {
    headers: signed.headers,
    responseCallback: http.expectedStatuses(200, 202),
  });
  if (res.status === 200) duplicates.add(1);
  check(res, { 'accepted or duplicate': (r) => r.status === 202 || r.status === 200 });
}
