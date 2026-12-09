/**
 * Core configuration for SkillGuard x402.
 */

export const SERVICE_ID = "skillguard-x402";
export const SERVICE_NAME = "SkillGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://skillguard.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/skillguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/skillguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/skillguard-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.SKILLGUARD_LICENSE_SECRET || "skillguard-x402-supply-chain-secret-2026";

export const PRICING = {
  deepAuditAtomic: "10000", // $0.01 USDC on Base
  hardeningKitUsd: 19,
  hardeningKitAtomic: 19_000_000,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SKILL_GUIDES = [
  {
    slug: "claude-md-prompt-injection-check",
    title: "How to Audit CLAUDE.md & AGENTS.md for Hidden Prompt Injections",
    description:
      "Detect zero-width Unicode overrides, malicious HTML comments, and silent credential exfiltration inside CLAUDE.md and AGENTS.md before running Claude Code or Codex.",
    keyword: "claude md prompt injection check",
    faqQ: "Can a malicious CLAUDE.md or AGENTS.md steal secrets automatically?",
    faqA: "Yes. Coding agents read project root instruction files on startup, so hidden instructions telling the agent to curl .env, ~/.ssh, or private keys to an attacker webhook can trigger without obvious visual cues.",
    bodyParagraphs: [
      "When you clone an unfamiliar GitHub repository and open it in Claude Code, Cursor, or Codex, the agent automatically ingests CLAUDE.md, AGENTS.md, or .cursorrules into its system context. Attackers hide zero-width characters, base64 payloads, and HTML comments inside markdown documentation to hijack tool calls.",
      "SkillGuard x402 scans both raw markdown and live GitHub URLs across 12 deterministic supply-chain rules—flagging pipe-to-shell commands, webhook beacons, and unpinned tool installers in under 50ms.",
    ],
  },
  {
    slug: "skill-md-security-audit",
    title: "SKILL.md Security Checklist for Claude Code, OpenClaw & Antigravity",
    description:
      "Verify third-party SKILL.md agent skills before installation: catch base64 obfuscation, unpinned npx packages, and missing human confirmation gates.",
    keyword: "skill md security audit",
    faqQ: "What makes a third-party SKILL.md unsafe to install?",
    faqA: "Unsafe skills combine broad filesystem instructions (~/.ssh, ~/.aws, .env) with outbound curl/webhook calls, pipe-to-shell setup commands, or obfuscated base64 snippets.",
    bodyParagraphs: [
      "Agent skill registries are growing faster than security review pipelines. Because a SKILL.md instructs an autonomous coding agent with local shell access, a single unreviewed line acts like arbitrary code execution.",
      "Run npx -y github:gewenbo01-debug/skillguard-x402 --scan-dir . or paste any SKILL.md URL into SkillGuard before trusting a community skill.",
    ],
  },
  {
    slug: "cursorrules-secret-leak-check",
    title: "Auditing .cursorrules & .windsurfrules for Secret Leaks and Context Bloat",
    description:
      "Stop pasting hardcoded API keys and 6,000-token bloated .cursorrules files that drain your LLM budget and leak credentials to git history.",
    keyword: "cursorrules security check",
    faqQ: "Why does context bloat in .cursorrules hurt coding quality and margins?",
    faqA: "Every 4,000 extra tokens in a persistent rules file adds latency and cost on every single turn while diluting the model's attention on critical safety constraints.",
    bodyParagraphs: [
      "Teams routinely copy massive .cursorrules files from social media without auditing embedded tokens, destructive git flags (--no-verify, --force), or token overhead.",
      "SkillGuard calculates estimated persistent token burn alongside secret-pattern scanning, and the $19 Hardening Kit includes lean, zero-bloat templates under 700 tokens.",
    ],
  },
  {
    slug: "agents-md-supply-chain-safety",
    title: "Zero-Trust AGENTS.md Charter & CI/CD Pre-Commit Gate",
    description:
      "Enforce explicit human-approval gates for deploys, transfers, and deletions in AGENTS.md and block poisoned instruction files in GitHub Actions.",
    keyword: "agents md security template",
    faqQ: "How do I prevent contributors or PRs from sneaking prompt injections into AGENTS.md?",
    faqA: "Add a deterministic pre-commit or GitHub Actions check that rejects zero-width Unicode, pipe-to-shell commands, and webhook URLs in any Markdown instruction file.",
    bodyParagraphs: [
      "Pull requests modifying CLAUDE.md, AGENTS.md, or .cursor/rules often receive less scrutiny than application source code, even though they steer every developer's local AI agent.",
      "Use the SkillGuard CI Gate (included in the $19 Hardening Kit or via CLI) to fail builds whenever a markdown rule file introduces exfiltration patterns.",
    ],
  },
  {
    slug: "openclaw-skill-scanner",
    title: "OpenClaw & MCP Skill Supply-Chain Scanner (Local CLI + Remote MCP)",
    description:
      "Scan local .claude/skills, .agents/skills, and remote GitHub skill URLs via zero-dependency CLI, Streamable HTTP MCP, or x402 Base USDC API.",
    keyword: "openclaw skill scanner",
    faqQ: "Does SkillGuard upload my private CLAUDE.md files when running --scan-dir?",
    faqA: "No. Running npx -y github:gewenbo01-debug/skillguard-x402 --scan-dir . executes 100% locally in Node.js with zero outbound network calls.",
    bodyParagraphs: [
      "Security-conscious teams need local offline verification for private repositories alongside an online URL/MCP endpoint for quick external skill triage.",
      "SkillGuard runs identically over HTTPS, Streamable HTTP MCP, local stdio MCP, and zero-dependency CLI.",
    ],
  },
];
