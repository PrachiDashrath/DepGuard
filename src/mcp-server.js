"use strict";
// DepGuard MCP server (stdio transport, zero dependencies).
//
// MCP is the standard plug AI coding tools (Claude, Cursor, VS Code, ...)
// use to call outside tools. This server lets an AI agent ask DepGuard
// "is this package real, safe, and the RIGHT one?" BEFORE it suggests an
// install command to a human — catching hallucinated package names at the
// moment the AI invents them, not after they reach a terminal.
//
// Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout, as specified
// for MCP stdio servers. Nothing but protocol messages may go to stdout;
// diagnostics go to stderr.
const readline = require("readline");
const { checkPackage } = require("./checks");
const { suggestForIntent } = require("./intent");
const { searchPackages } = require("./registry");
const { loadPolicy } = require("./policy");
const cache = require("./cache");
const audit = require("./audit");

const SERVER_INFO = { name: "depguard", version: "0.2.0" };
const DEFAULT_PROTOCOL = "2024-11-05";

const TOOLS = [
  {
    name: "check_package",
    description:
      "Check an npm package BEFORE suggesting or running `npm install`. " +
      "Returns a verdict (ALLOW / WARN / BLOCK), a 0-100 risk score, plain-language " +
      "reasons, and safer/right alternatives. Catches AI-hallucinated names that do " +
      "not exist, typosquats of popular packages, known malware/vulnerabilities, " +
      "dangerous install scripts, maintainer-takeover signals, and — when `intent` " +
      "is given — real packages that are the WRONG package for the stated need. " +
      "If the verdict is BLOCK, do not suggest installing it; use an alternative. " +
      "Installs nothing.",
    inputSchema: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "npm package name, optionally with a version, e.g. \"express\" or \"express@5.3.0\".",
        },
        intent: {
          type: "string",
          description: "What the package is needed for, e.g. \"validate emails\". Enables the right-package check.",
        },
        deep: {
          type: "boolean",
          description: "Also statically scan the package tarball source (never executes it). Default false.",
        },
      },
      required: ["name"],
    },
  },
  {
    name: "suggest_package",
    description:
      "Suggest known-good npm packages for a stated need, e.g. \"validate emails\" " +
      "-> zod, joi, yup, validator. Use this instead of guessing a package name. " +
      "Verify a chosen suggestion with check_package before suggesting an install.",
    inputSchema: {
      type: "object",
      properties: {
        intent: {
          type: "string",
          description: "What the package is needed for, e.g. \"validate emails\".",
        },
      },
      required: ["intent"],
    },
  },
];

function textResult(payload, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    isError,
  };
}

async function callTool(name, args = {}, deps = {}) {
  const check = deps.checkPackage || checkPackage;
  const suggest = deps.suggestForIntent || suggestForIntent;
  const search = deps.searchPackages || searchPackages;
  if (name === "check_package") {
    if (!args.name || typeof args.name !== "string") {
      return textResult({ error: "check_package requires a string `name`." }, true);
    }
    const cacheImpl = deps.cache || (!deps.checkPackage ? cache : null);
    const key = `${args.name}|for=${args.intent || ""}|deep=${!!args.deep}`;
    let result = cacheImpl ? cacheImpl.get(key) : null;
    const cached = !!result;
    if (!result) {
      result = await check(args.name, {
        for: args.intent || undefined,
        deep: !!args.deep,
        policy: loadPolicy(),
      });
      if (cacheImpl) cacheImpl.set(key, result);
    }
    try { audit.log([result], "mcp"); } catch { /* audit must never break a check */ }
    return textResult({
      name: result.name,
      version: result.version,
      verdict: result.verdict,
      score: result.score,
      cached,
      safeToSuggestInstall: result.verdict === "ALLOW",
      reasons: result.findings
        .filter((f) => f.level !== "ok")
        .map((f) => ({ level: f.level, code: f.code, points: f.points, message: f.message })),
      alternatives: result.alternatives || [],
      advice:
        result.verdict === "BLOCK"
          ? "Do NOT suggest installing this package. Suggest an alternative instead."
          : result.verdict === "WARN"
            ? "Warn the user about the reasons above before suggesting an install."
            : "Cleared by DepGuard; safe to suggest installing.",
    });
  }
  if (name === "suggest_package") {
    if (!args.intent || typeof args.intent !== "string") {
      return textResult({ error: "suggest_package requires a string `intent`." }, true);
    }
    const knownGood = suggest(args.intent);
    let registryResults = [];
    try {
      registryResults = (await search(args.intent, 5)).map((p) => ({
        name: p.name, version: p.version, description: p.description,
      }));
    } catch { /* known-good list still stands on its own */ }
    return textResult({ intent: args.intent, knownGood, registryResults });
  }
  return textResult({ error: `Unknown tool: ${name}` }, true);
}

// Pure request handler (exported for tests). Returns a JSON-RPC response
// object, or null for notifications (which get no reply).
async function handleRequest(req, deps = {}) {
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return { jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32600, message: "Invalid Request" } };
  }
  const isNotification = req.id === undefined || req.id === null;
  const reply = (result) => (isNotification ? null : { jsonrpc: "2.0", id: req.id, result });
  const fail = (code, message) =>
    isNotification ? null : { jsonrpc: "2.0", id: req.id, error: { code, message } };

  switch (req.method) {
    case "initialize":
      return reply({
        protocolVersion: req.params?.protocolVersion || DEFAULT_PROTOCOL,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      });
    case "notifications/initialized":
    case "notifications/cancelled":
      return null;
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS });
    case "tools/call": {
      const toolName = req.params?.name;
      if (!TOOLS.some((t) => t.name === toolName)) return fail(-32602, `Unknown tool: ${toolName}`);
      try {
        return reply(await callTool(toolName, req.params?.arguments || {}, deps));
      } catch (e) {
        return reply(textResult({ error: `DepGuard check failed: ${e.message}` }, true));
      }
    }
    default:
      return fail(-32601, `Method not found: ${req.method}`);
  }
}

function start(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, terminal: false });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
      return;
    }
    const res = await handleRequest(req);
    if (res) output.write(JSON.stringify(res) + "\n");
  });
  console.error("DepGuard MCP server ready on stdio (tools: check_package, suggest_package)");
  return rl;
}

if (require.main === module) start();

module.exports = { handleRequest, callTool, TOOLS, SERVER_INFO, start };
