#!/usr/bin/env node
/**
 * Local stdio MCP server & zero-dependency CLI for SkillGuard x402.
 */
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import { runQuickSkillScan, scanLocalSkillDirectory } from "../src/scanner.js";

const DEFAULT_BASE_URL = "https://skillguard.psyverse.fun";

function runStdioMcp() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let body;
    try {
      body = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
      );
      return;
    }
    if (body && typeof body.method === "string" && body.method.startsWith("notifications/") && body.id === undefined) {
      return;
    }
    const out = await handleMcpRequest({ body, headers: {}, baseUrl: DEFAULT_BASE_URL });
    if (body && body.id !== undefined) {
      process.stdout.write(JSON.stringify(out.body) + "\n");
    }
  });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--stdio") || (args.length === 0 && !process.stdin.isTTY)) {
    runStdioMcp();
    return;
  }

  if (args.includes("--scan")) {
    const targetUrl = args[args.indexOf("--scan") + 1];
    if (!targetUrl) {
      console.error("Usage: skillguard-x402 --scan <https://github.com/.../SKILL.md>");
      process.exit(1);
    }
    const report = await runQuickSkillScan(targetUrl);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (args.includes("--scan-dir")) {
    const dir = args[args.indexOf("--scan-dir") + 1] || ".";
    const report = scanLocalSkillDirectory(dir);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(
    `SkillGuard x402 CLI\n` +
      `Usage:\n` +
      `  npx -y github:gewenbo01-debug/skillguard-x402 --stdio\n` +
      `  npx -y github:gewenbo01-debug/skillguard-x402 --scan https://github.com/gewenbo01-debug/skillguard-x402/blob/main/README.md\n` +
      `  npx -y github:gewenbo01-debug/skillguard-x402 --scan-dir .\n` +
      `Live Scanner: ${DEFAULT_BASE_URL}\n`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
