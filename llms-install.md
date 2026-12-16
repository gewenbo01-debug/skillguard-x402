# Installing SkillGuard x402 in Cline

SkillGuard x402 audits `SKILL.md`, `.clinerules`, `CLAUDE.md`, `AGENTS.md`, and `.cursorrules` for hidden prompt injection, zero-width Unicode overrides, `curl | bash` RCE, and credential/wallet exfiltration.

**Zero API keys and zero external dependencies required** (Node.js 20+).

## Option 1 — Remote Streamable HTTP (Recommended, Zero Local Install)

Add this entry to your Cline MCP settings (`cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "skillguard-x402": {
      "url": "https://skillguard.psyverse.fun/mcp",
      "type": "streamableHttp"
    }
  }
}
```

## Option 2 — Local stdio MCP (100% Offline, Zero Dependencies)

```json
{
  "mcpServers": {
    "skillguard-x402": {
      "command": "npx",
      "args": ["-y", "github:gewenbo01-debug/skillguard-x402", "--stdio"],
      "disabled": false,
      "autoApprove": ["scan_skill_url", "analyze_skill_text"]
    }
  }
}
```

## Verification

Run locally in terminal to confirm exit code `0`:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | npx -y github:gewenbo01-debug/skillguard-x402 --stdio
```

Available read-only tools:
- `scan_skill_url` (Free) — SSRF-safe audit of any public GitHub/Markdown rules URL
- `analyze_skill_text` (Free) — Offline audit of pasted rules content + hardened policy snippet
- `deep_skill_audit` (Optional `$0.01` Base USDC via x402) — Full 12-rule supply-chain deep audit
