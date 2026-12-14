"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { handleRequest, TOOLS } = require("../src/mcp-server");

const fakeCheck = async (name) => ({
  name,
  version: null,
  verdict: "BLOCK",
  score: 100,
  findings: [
    { level: "block", code: "NOT_FOUND", points: 100, message: `'${name}' does not exist on npm.` },
  ],
  alternatives: ["requests", "request"],
});
const deps = {
  checkPackage: fakeCheck,
  suggestForIntent: () => ["zod", "joi", "validator"],
  searchPackages: async () => [],
};

test("initialize returns protocol version and server info", async () => {
  const res = await handleRequest(
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } },
    deps
  );
  assert.equal(res.id, 1);
  assert.equal(res.result.protocolVersion, "2024-11-05");
  assert.equal(res.result.serverInfo.name, "depguard");
});

test("tools/list exposes check_package and suggest_package with schemas", async () => {
  const res = await handleRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, deps);
  const names = res.result.tools.map((t) => t.name);
  assert.deepEqual(names, ["check_package", "suggest_package"]);
  for (const tool of TOOLS) assert.equal(tool.inputSchema.type, "object");
});

test("tools/call check_package returns BLOCK verdict an agent must not install", async () => {
  const res = await handleRequest(
    {
      jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "check_package", arguments: { name: "reqeusts", intent: "make http requests" } },
    },
    deps
  );
  const payload = res.result.structuredContent;
  assert.equal(payload.verdict, "BLOCK");
  assert.equal(payload.safeToSuggestInstall, false);
  assert.deepEqual(payload.alternatives, ["requests", "request"]);
  assert.match(payload.advice, /Do NOT suggest/);
});

test("tools/call suggest_package returns known-good packages", async () => {
  const res = await handleRequest(
    {
      jsonrpc: "2.0", id: 4, method: "tools/call",
      params: { name: "suggest_package", arguments: { intent: "validate emails" } },
    },
    deps
  );
  assert.deepEqual(res.result.structuredContent.knownGood, ["zod", "joi", "validator"]);
});

test("notifications get no reply and unknown methods error cleanly", async () => {
  assert.equal(
    await handleRequest({ jsonrpc: "2.0", method: "notifications/initialized" }, deps),
    null
  );
  const res = await handleRequest({ jsonrpc: "2.0", id: 5, method: "nope/nope" }, deps);
  assert.equal(res.error.code, -32601);
});

test("tools/call check_package reuses 24h cache on repeated calls", async () => {
  let calls = 0;
  const mem = new Map();
  const cachedDeps = {
    checkPackage: async (name) => {
      calls++;
      return { name, version: "1.0.0", verdict: "ALLOW", score: 0, findings: [], alternatives: [] };
    },
    cache: { get: (k) => mem.get(k) || null, set: (k, v) => mem.set(k, v) },
  };
  const req = { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "check_package", arguments: { name: "express" } } };
  const first = await handleRequest(req, cachedDeps);
  const second = await handleRequest(req, cachedDeps);
  assert.equal(calls, 1);
  assert.equal(first.result.structuredContent.cached, false);
  assert.equal(second.result.structuredContent.cached, true);
});
