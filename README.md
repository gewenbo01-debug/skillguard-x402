# SkillGuard x402 🛡️

**Audit `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and `.cursorrules` for hidden prompt injection, zero-width Unicode overrides, pipe-to-shell RCE, and credential exfiltration.**

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-skillguard-x402-1f3ed798/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-skillguard-x402-1f3ed798)

- **Live Web Scanner & Shareable Reports:** [skillguard.psyverse.fun](https://skillguard.psyverse.fun)
- **Remote MCP Endpoint (Streamable HTTP):** `https://skillguard.psyverse.fun/mcp`
- **Glama MCP Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/skillguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/skillguard-x402)
- **All-8-Kit Bundle ($59):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Zero-Dependency Local CLI

```bash
# Audit CLAUDE.md, AGENTS.md, SKILL.md, and .cursorrules locally (100% offline)
npx -y github:gewenbo01-debug/skillguard-x402 --scan-dir .

# Audit any remote GitHub blob or raw markdown URL
npx -y github:gewenbo01-debug/skillguard-x402 --scan https://github.com/gewenbo01-debug/skillguard-x402/blob/main/README.md

# Run as local stdio MCP server
npx -y github:gewenbo01-debug/skillguard-x402 --stdio
```

## Endpoints

| Endpoint | Method | Price | Description |
| --- | --- | --- | --- |
| `/api/scan?url=...` | `GET` | Free | Live SSRF-safe URL supply-chain audit |
| `/api/scan-text` | `POST` | Free | Offline raw markdown/rules audit |
| `/report?url=...` | `GET` | Free | Shareable SSR audit report + README badge |
| `/badge.svg?url=...` | `GET` | Free | Embeddable SVG security shield badge |
| `/api/deep-audit?url=...` | `GET` | `$0.01` Base USDC (x402) | Deep supply-chain audit & prioritized checklist |
| `/mcp` | `POST` | Free + x402 | Streamable HTTP MCP (`scan_skill_url`, `analyze_skill_text`, `deep_skill_audit`) |
| `/api/verify-tx` | `POST` | `$19` USDC/USDT | 5-chain receipt verification for SkillGuard Hardening Kit ZIP |
