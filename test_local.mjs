// Deterministic local tests for PkgShield Agent API. All upstream and
// facilitator traffic is mocked — no real network, no real payment.
// Run: node test_local.mjs   (exit 1 on any failure)
import assert from "node:assert/strict";
import worker from "./worker.js";

let passed = 0;
function check(name, cond) {
  assert.ok(cond, name);
  passed++;
  console.log(`ok ${passed} - ${name}`);
}

const calls = [];
const facilitatorBodies = [];
const now = Date.now();
const isoDaysAgo = (d) => new Date(now - d * 86400000).toISOString();

function npmPkg({ latest = "1.0.0", created = "2015-01-01T00:00:00.000Z", license = "MIT", maintainers = 5, deprecated = null } = {}) {
  return {
    "dist-tags": { latest },
    time: { created },
    maintainers: Array.from({ length: maintainers }, (_, i) => ({ name: `m${i}` })),
    license,
    versions: { [latest]: { license, ...(deprecated ? { deprecated } : {}) } },
  };
}
const NPM = {
  react: npmPkg({ latest: "19.0.0", created: "2013-05-29T00:00:00.000Z", maintainers: 12 }),
  lodash: npmPkg({ latest: "4.17.21", created: "2012-04-23T00:00:00.000Z", maintainers: 8 }),
  "evil-pkg": npmPkg({ latest: "0.1.0", created: isoDaysAgo(2), license: "GPL-3.0", maintainers: 1 }),
};
const DOWNLOADS = { react: 50000000, lodash: 40000000, "evil-pkg": 12 };
const PYPI = {
  requests: {
    info: { name: "requests", version: "2.32.3", license: "Apache-2.0", author: "Kenneth Reitz", classifiers: [] },
    releases: { "2.32.3": [{ upload_time_iso_8601: "2024-05-29T00:00:00Z" }], "0.2.0": [{ upload_time_iso_8601: "2011-02-14T00:00:00Z" }] },
    urls: [{ upload_time_iso_8601: "2024-05-29T00:00:00Z", yanked: false }],
  },
  flask: {
    info: { name: "flask", version: "3.0.0", license: "BSD-3-Clause", author: "Pallets", classifiers: [] },
    releases: { "3.0.0": [{ upload_time_iso_8601: "2023-09-30T00:00:00Z" }], "0.1": [{ upload_time_iso_8601: "2010-04-06T00:00:00Z" }] },
    urls: [{ upload_time_iso_8601: "2023-09-30T00:00:00Z", yanked: false }],
  },
};
const CRITICAL_VULN = {
  id: "GHSA-xxxx-yyyy-zzzz", summary: "Remote code execution",
  database_specific: { severity: "CRITICAL" },
  affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "0.2.0" }] }] }],
};

function jsonResp(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
}

globalThis.fetch = async (url, opts = {}) => {
  const u = new URL(String(url));
  calls.push(u.href);
  if (u.hostname === "registry.npmjs.org") {
    const name = decodeURIComponent(u.pathname.slice(1));
    if (NPM[name]) return jsonResp(200, NPM[name]);
    if (/^pkg\d+$/.test(name)) return jsonResp(200, npmPkg({}));
    return jsonResp(404, { error: "Not found" });
  }
  if (u.hostname === "api.npmjs.org") {
    const name = decodeURIComponent(u.pathname.split("/").pop());
    return jsonResp(200, { downloads: DOWNLOADS[name] ?? 100000, package: name });
  }
  if (u.hostname === "pypi.org") {
    const name = decodeURIComponent(u.pathname.split("/")[2] || "").toLowerCase();
    if (PYPI[name]) return jsonResp(200, PYPI[name]);
    return jsonResp(404, { message: "Not Found" });
  }
  if (u.hostname === "api.osv.dev" && u.pathname === "/v1/query") {
    const body = JSON.parse(opts.body);
    return jsonResp(200, { vulns: body.package.name === "evil-pkg" ? [CRITICAL_VULN] : [] });
  }
  if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") {
    const body = JSON.parse(opts.body);
    return jsonResp(200, {
      results: body.queries.map((q) =>
        q.package.name === "evil-pkg" ? { vulns: [{ id: CRITICAL_VULN.id }] } : {}),
    });
  }
  if (u.hostname === "facilitator.payai.network" && u.pathname === "/verify") {
    facilitatorBodies.push(JSON.parse(opts.body));
    return jsonResp(200, { isValid: true });
  }
  if (u.hostname === "facilitator.payai.network" && u.pathname === "/settle") {
    facilitatorBodies.push(JSON.parse(opts.body));
    return jsonResp(200, { success: true, transaction: "0xmock" });
  }
  throw new Error(`unexpected fetch in test: ${u.href}`);
};

const TEST_PAY_TO = "0x0000000000000000000000000000000000000001"; // test-only dummy
const env = {
  PAY_TO_ADDRESS: TEST_PAY_TO,
  FACILITATOR_URL: "https://facilitator.payai.network",
  X402_NETWORK: "eip155:8453", // must normalize to "base"
  PUBLIC_BASE_URL: "https://pkgshield.example.test",
  X402_SANDBOX: "true",
};
const BASE = "https://pkgshield.example.test";
async function call(method, path, body, headers = {}, useEnv = env) {
  const resp = await worker.fetch(new Request(BASE + path, {
    method,
    headers: { "Content-Type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  }), useEnv);
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* text endpoints */ }
  return { status: resp.status, headers: resp.headers, data, text };
}
const paid = { "X-PAYMENT": "sandbox-ok" };

// --- free endpoints ---
{
  const r = await call("GET", "/health");
  check("health 200", r.status === 200 && r.data.ok === true);
}
{
  const r = await call("GET", "/v1/catalog");
  check("catalog lists 3 paid tools", r.status === 200 && r.data.tools.length === 3);
  check("catalog prices", r.data.tools.map((t) => t.price_usd).join(",") === "0.01,0.01,0.025");
}
for (const p of ["/.well-known/x402", "/.well-known/agent-card.json", "/openapi.json"]) {
  const r = await call("GET", p);
  check(`discovery ${p} 200`, r.status === 200 && r.data);
}
{
  const r = await call("GET", "/llms.txt");
  check("llms.txt mentions endpoints", r.status === 200 && r.text.includes("/v1/check-package"));
}
{
  const resp = await worker.fetch(new Request(BASE + "/v1/check-package", { method: "OPTIONS" }), env);
  check("CORS preflight allows Idempotency-Key",
    resp.status === 204 && (resp.headers.get("Access-Control-Allow-Headers") || "").includes("Idempotency-Key"));
}

// --- 402 gate ---
{
  const r = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "react" });
  check("unpaid check-package is 402", r.status === 402);
  const a = r.data.accepts[0];
  check("accepts network normalized to base", a.network === "base");
  check("accepts asset is Base USDC", a.asset === "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  check("accepts amount $0.01", a.maxAmountRequired === "10000");
  check("accepts resource absolute URL", a.resource === `${BASE}/v1/check-package`);
  check("accepts payTo from env", a.payTo === TEST_PAY_TO);
  check("accepts extra has no chainId", a.extra.name === "USD Coin" && a.extra.version === "2" && !("chainId" in a.extra));
}
{
  const r = await call("POST", "/v1/audit-manifest",
    { manifest_type: "requirements.txt", content: "requests==2.32.3\n" });
  check("unpaid audit-manifest 402 amount $0.025",
    r.status === 402 && r.data.accepts[0].maxAmountRequired === "25000");
}

// --- unpaid invalid/empty -> 402 challenge; paid invalid -> 400 before settle ---
for (const [label, path, body] of [
  ["bad ecosystem", "/v1/check-package", { ecosystem: "cargo", name: "serde" }],
  ["bad npm name", "/v1/check-package", { ecosystem: "npm", name: "../etc/passwd" }],
  ["bad version", "/v1/check-package", { ecosystem: "npm", name: "react", version: "1.0; rm" }],
  ["empty packages", "/v1/check-slopsquat", { ecosystem: "npm", packages: [] }],
  ["too many packages", "/v1/check-slopsquat", { ecosystem: "npm", packages: Array(21).fill("react") }],
  ["bad manifest type", "/v1/audit-manifest", { manifest_type: "Gemfile", content: "x" }],
  ["invalid package.json", "/v1/audit-manifest", { manifest_type: "package.json", content: "{nope" }],
  ["empty manifest", "/v1/audit-manifest", { manifest_type: "requirements.txt", content: "# nothing\n" }],
]) {
  const unpaid = await call("POST", path, body);
  check(`unpaid invalid input 402 challenge: ${label}`, unpaid.status === 402);
  const r = await call("POST", path, body, paid);
  check(`paid invalid input 400 before settle: ${label}`, r.status === 400);
}

// --- check-package SAFE / BLOCK ---
{
  const r = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "react" }, paid);
  check("sandbox paid react 200", r.status === 200);
  check("react SAFE", r.data.decision === "SAFE" && r.data.exists === true);
  check("react fields", r.data.latest_version === "19.0.0" && r.data.monthly_downloads === 50000000 &&
    r.data.maintainers_count === 12 && r.data.license.spdx === "MIT" && r.data.risk_score < 30);
}
{
  const r = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "reacct" }, paid);
  check("nonexistent lookalike BLOCK", r.status === 200 && r.data.exists === false && r.data.decision === "BLOCK");
  check("slopsquat risk high for reacct",
    r.data.slopsquat_risk.level === "high" &&
    r.data.slopsquat_risk.similar_popular_packages[0].name === "react");
}
{
  const r = await call("POST", "/v1/check-package",
    { ecosystem: "npm", name: "evil-pkg", disallow_licenses: ["GPL"] }, paid);
  check("critical vuln + license violation BLOCK",
    r.data.decision === "BLOCK" && r.data.vulnerabilities.critical === 1 &&
    r.data.license.policy_violation === true && r.data.vulnerabilities.advisories[0].fixed_in === "0.2.0");
}
{
  const r = await call("POST", "/v1/check-package", { ecosystem: "pypi", name: "requests" }, paid);
  check("pypi requests SAFE, downloads null",
    r.data.decision === "SAFE" && r.data.monthly_downloads === null && r.data.latest_version === "2.32.3");
}

// --- slopsquat batch ---
{
  const r = await call("POST", "/v1/check-slopsquat",
    { ecosystem: "npm", packages: ["react", "reacct", "evil-pkg"] }, paid);
  check("slopsquat summary", r.status === 200 && r.data.summary.total === 3 &&
    r.data.summary.safe === 1 && r.data.summary.block === 1 && r.data.summary.caution === 1);
  const reacct = r.data.results.find((x) => x.name === "reacct");
  check("slopsquat closest popular", reacct.closest_popular === "react" && reacct.edit_distance <= 2);
}

// --- manifest audit ---
{
  const content = JSON.stringify({ dependencies: { react: "^19.0.0", lodash: "4.17.21", "evil-pkg": "0.1.0" } });
  const r = await call("POST", "/v1/audit-manifest",
    { manifest_type: "package.json", content, disallow_licenses: ["GPL"] }, paid);
  check("manifest audit 200", r.status === 200 && r.data.summary.total_packages === 3);
  check("manifest summary counts",
    r.data.summary.vulnerable_packages === 1 && r.data.summary.license_violations === 1 &&
    r.data.summary.overall_decision === "BLOCK");
  const evil = r.data.findings.find((f) => f.name === "evil-pkg");
  check("manifest finding action", evil.action === "REMOVE_OR_REPLACE" && evil.highest_severity === "CRITICAL");
  const react = r.data.findings.find((f) => f.name === "react");
  check("manifest clean finding KEEP", react.action === "KEEP" && react.license === "MIT");
}
{
  const r = await call("POST", "/v1/audit-manifest",
    { manifest_type: "requirements.txt", content: "requests==2.32.3\nflask>=3.0\n# comment\n" }, paid);
  check("requirements.txt audit SAFE",
    r.status === 200 && r.data.summary.total_packages === 2 && r.data.summary.overall_decision === "SAFE");
}
{
  const deps = Object.fromEntries(Array.from({ length: 55 }, (_, i) => [`pkg${i}`, "1.0.0"]));
  const r = await call("POST", "/v1/audit-manifest",
    { manifest_type: "package.json", content: JSON.stringify({ dependencies: deps }) }, paid);
  check("manifest truncated at 50", r.data.truncated === true && r.data.summary.total_packages === 50 && r.data.total_parsed === 55);
}

// --- MCP ---
{
  const r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" });
  const names = r.data.result.tools.map((t) => t.name);
  check("MCP tools/list has free + 3 paid tools",
    names.includes("get_service_catalog") && names.includes("check_package_trust") &&
    names.includes("detect_slopsquatting") && names.includes("audit_dependency_manifest"));
}
{
  const r = await call("POST", "/mcp",
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_service_catalog", arguments: {} } });
  check("MCP catalog free without payment", r.status === 200 && r.data.result.structuredContent.tools.length === 3);
}
{
  const r = await call("POST", "/mcp",
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "check_package_trust", arguments: { ecosystem: "npm", name: "react" } } });
  check("MCP paid tool unpaid is 402", r.status === 402);
}
{
  const r = await call("POST", "/mcp",
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "check_package_trust", arguments: { ecosystem: "npm", name: "react" } } }, paid);
  check("MCP paid tool sandbox ok",
    r.status === 200 && r.data.result.structuredContent.decision === "SAFE");
}
{
  const r = await call("POST", "/mcp",
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "check_package_trust", arguments: { ecosystem: "nope", name: "x" } } });
  check("MCP unpaid invalid input 402 challenge", r.status === 402);
  const r2 = await call("POST", "/mcp",
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "check_package_trust", arguments: { ecosystem: "nope", name: "x" } } }, paid);
  check("MCP paid invalid input 400 before settle", r2.status === 400);
}

// --- idempotency replay ---
{
  const key = { "Idempotency-Key": "test-key-1" };
  const before = calls.filter((c) => c.includes("registry.npmjs.org/react")).length;
  const r1 = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "react" }, { ...paid, ...key });
  const mid = calls.filter((c) => c.includes("registry.npmjs.org/react")).length;
  const r2 = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "react" }, key); // no payment on replay
  const after = calls.filter((c) => c.includes("registry.npmjs.org/react")).length;
  check("idempotent first call hits upstream", r1.status === 200 && mid === before + 1);
  check("idempotent replay served from cache",
    r2.status === 200 && r2.headers.get("X-Idempotent-Replay") === "true" && after === mid);
}

// --- real facilitator flow (mocked) + network normalization ---
{
  const prodEnv = { ...env, X402_SANDBOX: "false" };
  const header = Buffer.from(JSON.stringify({ network: "base-mainnet", payload: { signature: "0xmock" } })).toString("base64");
  const r = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "lodash" },
    { "X-PAYMENT": header }, prodEnv);
  check("facilitator verify+settle flow 200", r.status === 200 && r.data.decision === "SAFE");
  check("facilitator called verify and settle", facilitatorBodies.length === 2);
  check("payment payload network normalized to base",
    facilitatorBodies[0].paymentPayload.network === "base" &&
    facilitatorBodies[0].paymentRequirements.network === "base");
}
{
  const prodEnv = { ...env, X402_SANDBOX: "false", PAY_TO_ADDRESS: "" };
  const r = await call("POST", "/v1/check-package", { ecosystem: "npm", name: "react" }, paid, prodEnv);
  check("fail-closed without PAY_TO_ADDRESS", r.status === 500);
}

console.log(`\nAll ${passed} checks passed.`);
