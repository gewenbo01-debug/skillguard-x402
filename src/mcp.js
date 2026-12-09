/**
 * Streamable HTTP & stdio MCP Server for SkillGuard x402.
 */

import { PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { analyzeSkillText, runDeepSkillAudit, runQuickSkillScan } from "./scanner.js";
import { assertSafePublicUrl, normalizeSkillFetchUrl } from "./ssrf.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "scan_skill_url",
    description:
      "Run a free live SSRF-safe security audit on any public SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules, or GitHub URL: checks hidden Unicode, pipe-to-shell RCE, credential exfiltration, webhook beacons, and context bloat.",
    annotations: {
      title: "Live AI Skill & Rules URL Scanner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", maxLength: 2048, description: "Public HTTPS URL of SKILL.md, CLAUDE.md, AGENTS.md, or .cursorrules" },
      },
      required: ["url"],
    },
  },
  {
    name: "analyze_skill_text",
    description:
      "Analyze raw SKILL.md, CLAUDE.md, AGENTS.md, or .cursorrules markdown offline across 12 supply-chain rules and generate a hardened policy lock snippet.",
    annotations: {
      title: "Offline AI Skill & Rules Text Analyzer",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 200000, description: "Raw Markdown or rules file contents to audit" },
        source: { type: "string", maxLength: 200, description: "Filename or label (optional)" },
      },
      required: ["text"],
    },
  },
  {
    name: "deep_skill_audit",
    description:
      "Deep AI Skill & CLAUDE.md supply-chain audit ($0.01 Base USDC via x402): full 12-rule inspection, supply-chain risk level, and prioritized remediation checklist.",
    annotations: {
      title: "Deep AI Skill Supply-Chain Audit (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", maxLength: 2048, description: "Public HTTPS skill or rule URL to deep-audit" },
      },
      required: ["url"],
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error };
}

export async function handleMcpRequest({ body, headers = {}, baseUrl }) {
  if (!body || typeof body !== "object") {
    return { status: 400, body: jsonRpcError(null, -32600, "Invalid JSON-RPC request") };
  }

  const { id, method, params = {} } = body;

  if (method === "initialize") {
    return {
      status: 200,
      body: jsonRpcResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      }),
    };
  }

  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: jsonRpcResult(id, {}) };
  }

  if (method === "tools/list") {
    return { status: 200, body: jsonRpcResult(id, { tools: TOOL_LIST }) };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "scan_skill_url") {
      try {
        const report = await runQuickSkillScan(args.url);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: err.message }],
          }),
        };
      }
    }

    if (toolName === "analyze_skill_text") {
      try {
        const report = analyzeSkillText(args.text, args.source || "inline-markdown");
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: err.message }],
          }),
        };
      }
    }

    if (toolName === "deep_skill_audit") {
      const resourceUrl = `${baseUrl}/api/deep-audit`;
      const paymentPayload = extractPaymentHeader(headers, params._meta);
      if (!paymentPayload) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  buildPaymentRequiredBody({
                    amountAtomic: PRICING.deepAuditAtomic,
                    resourceUrl,
                    description: "Deep AI skill & rules supply-chain security audit ($0.01 Base USDC)",
                  }),
                  null,
                  2
                ),
              },
            ],
          }),
        };
      }

      const settled = await verifyAndSettleX402({
        paymentPayload,
        amountAtomic: PRICING.deepAuditAtomic,
        resourceUrl,
        description: "Deep AI skill & rules supply-chain security audit ($0.01 Base USDC)",
        preVerifyFn: async () => {
          await assertSafePublicUrl(args.url);
          await assertSafePublicUrl(normalizeSkillFetchUrl(args.url));
        },
      });
      if (!settled.ok) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: settled.reason }],
          }),
        };
      }

      const report = await runDeepSkillAudit(args.url);
      return {
        status: 200,
        body: jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify({ ...report, paidBy: settled.payer }, null, 2) }],
          structuredContent: { ...report, paidBy: settled.payer },
        }),
      };
    }

    return { status: 404, body: jsonRpcError(id, -32601, `Unknown tool: ${toolName}`) };
  }

  return { status: 404, body: jsonRpcError(id, -32601, `Method not found: ${method}`) };
}
