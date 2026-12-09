/**
 * Machine-readable discovery documents for SkillGuard x402.
 */

import { PAY_TO_ADDRESS, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION, SKILL_GUIDES } from "./config.js";

export function buildX402Discovery(baseUrl) {
  return {
    version: 2,
    service: SERVICE_ID,
    name: SERVICE_NAME,
    network: "eip155:8453",
    payTo: PAY_TO_ADDRESS,
    resources: [`${baseUrl}/api/deep-audit`],
    endpoints: [
      {
        path: "/api/deep-audit",
        method: "GET",
        priceUsd: "0.01",
        amountAtomic: PRICING.deepAuditAtomic,
        description:
          "Deep SKILL.md, CLAUDE.md, AGENTS.md & .cursorrules supply-chain security audit (prompt injection, credential exfiltration, pipe-to-shell RCE, base64 obfuscation, and prioritized checklist).",
      },
    ],
    freeEndpoints: ["/api/health", "/api/scan", "/api/scan-text", "/api/kit-manifest", "/mcp"],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "SSRF-safe AI Skill, CLAUDE.md, AGENTS.md & .cursorrules Security Auditor detecting prompt injections, zero-width Unicode overrides, pipe-to-shell RCE, credential exfiltration, and webhook beacons.",
      "x-guidance":
        "Use FREE GET /api/scan?url=... or POST /api/scan-text for instant 12-rule supply-chain scoring. Use PAID GET /api/deep-audit?url=... ($0.01 Base USDC via x402) for prioritized remediation reports.",
      contact: {
        name: "GeWenbo (gewenbo.eth)",
        url: "https://psyverse.fun/payment",
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { operationId: "healthCheck", summary: "Service health", security: [], responses: { 200: { description: "OK" } } },
      },
      "/api/scan": {
        get: {
          operationId: "scanSkillUrl",
          summary: "Free live SSRF-safe SKILL.md / CLAUDE.md / .cursorrules URL scan",
          security: [],
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Security scorecard + hardened lock snippet" } },
        },
      },
      "/api/scan-text": {
        post: {
          operationId: "scanSkillText",
          summary: "Free offline scan of raw SKILL.md / CLAUDE.md / .cursorrules text",
          security: [],
          responses: { 200: { description: "Security scorecard + hardened lock snippet" } },
        },
      },
      "/api/deep-audit": {
        get: {
          operationId: "deepSkillAudit",
          summary: "Deep AI skill & rules supply-chain audit ($0.01 Base USDC via x402)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.01", currency: "USD" },
          },
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: {
            200: { description: "Deep supply-chain audit report" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/verify-tx": {
        post: {
          operationId: "verifyKitOrder",
          summary: "Verify 5-chain USDC/USDT txHash ($19+) and issue ZIP download token",
          security: [],
          responses: { 200: { description: "Kit token issued" } },
        },
      },
    },
  };
}

export function buildMcpDiscovery(baseUrl) {
  return {
    mcpVersion: "2024-11-05",
    name: SERVICE_NAME,
    serverId: SERVICE_ID,
    version: SERVICE_VERSION,
    transport: "streamable-http",
    endpoint: `${baseUrl}/mcp`,
    openapi: `${baseUrl}/openapi.json`,
    x402: `${baseUrl}/.well-known/x402.json`,
    tools: ["scan_skill_url", "analyze_skill_text", "deep_skill_audit"],
  };
}

export function buildLlmsTxt(baseUrl) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Audit SKILL.md, CLAUDE.md, AGENTS.md, and .cursorrules for hidden prompt injection, zero-width Unicode, pipe-to-shell RCE, and credential exfiltration.",
    "",
    "## Free Endpoints",
    `- Web Scanner UI: ${baseUrl}/`,
    `- Shareable Audit Report: ${baseUrl}/report?url=https://raw.githubusercontent.com/gewenbo01-debug/skillguard-x402/main/README.md`,
    `- Embeddable Safety Badge (SVG): ${baseUrl}/badge.svg?url=https://raw.githubusercontent.com/gewenbo01-debug/skillguard-x402/main/README.md`,
    `- Live URL Scan API: ${baseUrl}/api/scan?url=https://raw.githubusercontent.com/gewenbo01-debug/skillguard-x402/main/README.md`,
    `- Offline Text Scan API: POST ${baseUrl}/api/scan-text`,
    `- Remote MCP (Streamable HTTP): ${baseUrl}/mcp`,
    `- MCP Discovery: ${baseUrl}/.well-known/mcp.json`,
    `- OpenAPI Spec: ${baseUrl}/openapi.json`,
    "",
    "## Paid Endpoints (x402 Base USDC)",
    `- Deep Skill Supply-Chain Audit ($0.01 USDC): ${baseUrl}/api/deep-audit?url=https://raw.githubusercontent.com/gewenbo01-debug/skillguard-x402/main/README.md`,
    "",
    "## SkillGuard Hardening Kit ($19 USDC/USDT on 5 chains or PayPal)",
    `- Bundle Manifest: ${baseUrl}/api/kit-manifest`,
    `- On-Chain Verify: POST ${baseUrl}/api/verify-tx`,
    `- Sovereign Payment Portal: https://psyverse.fun/payment`,
    "",
    "## Security Guides",
    ...SKILL_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
  ].join("\n");
}

export function buildSitemapXml(baseUrl) {
  const urls = [`${baseUrl}/`, `${baseUrl}/report`, ...SKILL_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`)];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((u) => `  <url><loc>${u}</loc><changefreq>weekly</changefreq></url>`),
    "</urlset>",
  ].join("\n");
}

export function buildRobotsTxt(baseUrl) {
  return [
    "User-agent: *",
    "Allow: /",
    "User-agent: GPTBot",
    "Allow: /",
    "User-agent: ClaudeBot",
    "Allow: /",
    "User-agent: PerplexityBot",
    "Allow: /",
    `Sitemap: ${baseUrl}/sitemap.xml`,
    "",
  ].join("\n");
}
