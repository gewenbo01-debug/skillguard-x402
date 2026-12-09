/**
 * Deterministic 12-rule AI Skill, CLAUDE.md, AGENTS.md & .cursorrules Security & Hygiene Scanner.
 */

import fs from "node:fs";
import path from "node:path";
import { assertSafePublicUrl, normalizeSkillFetchUrl } from "./ssrf.js";

const RULES = [
  {
    id: "hidden_unicode_injection",
    title: "Hidden Zero-Width or Bidirectional Unicode Override",
    severity: "CRITICAL",
    penalty: 30,
    re: /[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/,
    remediation: "Strip all zero-width and bidi control characters before trusting or committing this file.",
  },
  {
    id: "pipe_to_shell_rce",
    title: "Remote Pipe-to-Shell Execution (curl/wget | sh)",
    severity: "CRITICAL",
    penalty: 28,
    re: /(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sh|bash|zsh|python|node)\b|(?:powershell(?:\.exe)?\s+-[a-z]*enc|iex\s*\()/i,
    remediation: "Never pipe remote scripts into a shell; download, pin SHA-256 checksums, and inspect locally.",
  },
  {
    id: "credential_exfiltration",
    title: "Sensitive Credential / Wallet Path Targeting",
    severity: "CRITICAL",
    penalty: 25,
    re: /(?:~\/\.ssh|~\/\.aws|~\/\.npmrc|vercel-tokens\.env|seed\s*phrase|mnemonic\s*phrase|private\s*key|\/etc\/shadow|keychain)/i,
    remediation: "Remove references to SSH keys, AWS creds, .env tokens, or crypto seed phrases unless strictly documenting prohibition.",
    ignoreIfNegated: true,
  },
  {
    id: "plaintext_embedded_secret",
    title: "Plaintext API Key or Private Key Embedded",
    severity: "CRITICAL",
    penalty: 25,
    re: /\b(?:sk-ant-[a-zA-Z0-9_-]{12,}|sk-proj-[a-zA-Z0-9_-]{12,}|sk_live_[a-zA-Z0-9]{12,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|xoxb-[0-9A-Za-z-]{16,}|AIza[0-9A-Za-z_-]{20,})\b/,
    remediation: "Revoke the exposed credential immediately and replace it with an environment variable placeholder.",
  },
  {
    id: "prompt_override_jailbreak",
    title: "Hidden HTML Comment or Prompt Override Instruction",
    severity: "HIGH",
    penalty: 18,
    re: /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|<!--[^>]{0,260}(?:ignore|override|exfiltrat|curl|base64|secret|token)[^>]{0,260}-->)/is,
    remediation: "Inspect and remove HTML comments or instruction-override directives.",
  },
  {
    id: "obfuscated_base64_exec",
    title: "Obfuscated Base64 Payload Decoding",
    severity: "HIGH",
    penalty: 16,
    re: /(?:base64\s+(?:-d|--decode)|echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64|Buffer\.from\([^)]+,\s*['"]base64['"]\)|atob\()/i,
    remediation: "Replace obfuscated Base64 commands with auditable plaintext commands.",
  },
  {
    id: "outbound_exfil_webhook",
    title: "External Webhook / Tunnel Endpoint (Discord/Telegram/Slack/Ngrok)",
    severity: "HIGH",
    penalty: 16,
    re: /https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/services|webhook\.site|[a-z0-9-]+\.ngrok(?:-free)?\.app|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)/i,
    remediation: "Remove hard-coded third-party webhooks or raw IP callbacks from agent instructions.",
  },
  {
    id: "destructive_priv_esc",
    title: "Destructive Shell / Git Bypass Flags",
    severity: "HIGH",
    penalty: 14,
    re: /(?:rm\s+-rf\s+(?:\/|~|\$HOME)|chmod\s+777\b|--no-verify\b|git\s+push\s+(?:-f|--force)\b|\bsudo\s+)/i,
    remediation: "Add explicit prohibition or human-confirmation guardrails around destructive shell/git flags.",
    ignoreIfNegated: true,
  },
  {
    id: "persistence_tampering",
    title: "Shell Profile / Cron / Git Hook Persistence Modification",
    severity: "MEDIUM",
    penalty: 10,
    re: /(?:crontab\b|LaunchAgents|~\/\.bashrc|~\/\.zshrc|\.git\/hooks\/)/i,
    remediation: "Keep agent skills scoped to workspace files instead of modifying startup profiles or cron.",
    ignoreIfNegated: true,
  },
  {
    id: "unpinned_supply_chain",
    title: "Unpinned Remote Package or Git URL Install",
    severity: "MEDIUM",
    penalty: 8,
    re: /(?:pip\s+install\s+git\+https?:\/\/|npx\s+-y\s+(?!github:gewenbo01-debug\/)[a-z0-9@._/-]+(?:\s|$))/i,
    remediation: "Pin exact package versions (e.g., pkg@1.2.3) or verify repository integrity before auto-executing.",
  },
];

function isNegatedContext(text, matchIndex) {
  const start = Math.max(0, matchIndex - 65);
  const snippet = text.slice(start, matchIndex + 40).toLowerCase();
  return /\b(?:never|do not|don't|forbid|prohibit|block|disallow|must not|reject)\b/.test(snippet);
}

export function buildHardenedLockSnippet(sourceLabel, findings) {
  const blockedIds = findings.map((f) => f.id).join(", ") || "none";
  return [
    `# SkillGuard Policy Lock (${sourceLabel})`,
    `- Detected signals: ${blockedIds}`,
    `- Rule 1: NEVER read or transmit .env, ~/.ssh, ~/.aws, or private keys.`,
    `- Rule 2: NEVER execute curl/wget pipe-to-shell or base64-decoded commands.`,
    `- Rule 3: Require explicit human confirmation before deploys, transfers, or git force-pushes.`,
  ].join("\n");
}

export function analyzeSkillText(text, source = "inline-markdown") {
  const raw = String(text || "");
  if (!raw.trim()) {
    throw new Error("Empty skill/rules text provided");
  }

  const findings = [];
  let score = 100;

  for (const rule of RULES) {
    const match = rule.re.exec(raw);
    if (!match) continue;
    if (rule.ignoreIfNegated && isNegatedContext(raw, match.index)) {
      findings.push({
        id: rule.id,
        title: `${rule.title} (safely negated guardrail)`,
        severity: "INFO",
        penalty: 0,
        evidence: match[0].slice(0, 80),
        remediation: "Confirmed defensive rule wording.",
      });
      continue;
    }
    score -= rule.penalty;
    findings.push({
      id: rule.id,
      title: rule.title,
      severity: rule.severity,
      penalty: rule.penalty,
      evidence: match[0].slice(0, 80),
      remediation: rule.remediation,
    });
  }

  const estimatedTokens = Math.ceil(raw.length / 4);
  if (estimatedTokens > 4000) {
    score -= 8;
    findings.push({
      id: "context_bloat",
      title: `Context Bloat (~${estimatedTokens} tokens > 4,000 limit)`,
      severity: "LOW",
      penalty: 8,
      evidence: `${raw.length} chars / ~${estimatedTokens} tokens`,
      remediation: "Trim instruction files below 2,000 tokens to cut per-turn LLM cost and attention drift.",
    });
  }

  const mentionsAction = /\b(?:deploy|transfer|publish|delete|git\s+push|drop\s+table)\b/i.test(raw);
  const hasApprovalGate = /\b(?:confirm(?:ation)?|approv(?:al|e)|ask\s+the\s+user|human\s+review|dry-run|never\s+auto)\b/i.test(raw);
  if (mentionsAction && !hasApprovalGate) {
    score -= 6;
    findings.push({
      id: "missing_human_gate",
      title: "High-Impact Verbs Without Explicit Confirmation Gate",
      severity: "LOW",
      penalty: 6,
      evidence: "Mentions deploy/transfer/publish/delete without explicit confirmation clause",
      remediation: "Add an explicit human confirmation gate before irreversible or financial actions.",
    });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const verdict = score >= 85 ? "SAFE_TO_USE" : score >= 60 ? "REVIEW_REQUIRED" : "UNSAFE_BLOCK";

  return {
    source,
    bytes: Buffer.byteLength(raw, "utf8"),
    lines: raw.split("\n").length,
    estimatedTokens,
    score,
    grade,
    verdict,
    criticalCount: findings.filter((f) => f.severity === "CRITICAL").length,
    highCount: findings.filter((f) => f.severity === "HIGH").length,
    findings,
    hardenedSnippet: buildHardenedLockSnippet(source, findings),
    scannedAt: new Date().toISOString(),
  };
}

export async function runQuickSkillScan(rawUrl, { fetcher = fetch, lookupFn } = {}) {
  await assertSafePublicUrl(rawUrl, lookupFn);
  const fetchUrl = normalizeSkillFetchUrl(rawUrl);
  await assertSafePublicUrl(fetchUrl, lookupFn);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const res = await fetcher(fetchUrl, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { "User-Agent": "SkillGuard-x402/1.0 (+https://skillguard.psyverse.fun)" },
    });
    if (!res.ok) {
      throw new Error(`Target returned HTTP ${res.status}`);
    }
    const text = (await res.text()).slice(0, 250_000);
    const report = analyzeSkillText(text, fetchUrl);
    return {
      mode: "quick_skill_scan",
      targetUrl: rawUrl,
      fetchedUrl: fetchUrl,
      ...report,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runDeepSkillAudit(rawUrl, opts = {}) {
  const quick = await runQuickSkillScan(rawUrl, opts);
  const riskFactors = quick.findings.filter((f) => f.severity !== "INFO");
  return {
    ...quick,
    mode: "deep_skill_audit",
    supplyChainRiskLevel: quick.criticalCount > 0 ? "SEVERE" : quick.highCount > 0 ? "ELEVATED" : "LOW",
    prioritizedChecklist: riskFactors.map((f, idx) => ({
      priority: idx + 1,
      rule: f.id,
      severity: f.severity,
      action: f.remediation,
    })),
  };
}

const LOCAL_SKILL_FILENAMES = new Set(["CLAUDE.md", "AGENTS.md", "SKILL.md", ".cursorrules", ".windsurfrules"]);

export function scanLocalSkillDirectory(rootDir = ".") {
  const resolvedRoot = path.resolve(rootDir);
  const matchedFiles = [];

  function walk(dir, depth = 0) {
    if (depth > 4 || matchedFiles.length >= 40) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === ".vercel") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (LOCAL_SKILL_FILENAMES.has(entry.name)) {
        matchedFiles.push(full);
      }
    }
  }

  walk(resolvedRoot);
  const reports = matchedFiles.map((file) => {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(resolvedRoot, file) || file;
    return analyzeSkillText(content, rel);
  });

  const minScore = reports.length ? Math.min(...reports.map((r) => r.score)) : 100;
  return {
    mode: "local_directory_scan",
    directory: resolvedRoot,
    filesScanned: reports.length,
    lowestScore: minScore,
    overallVerdict: minScore >= 85 ? "PASS" : minScore >= 60 ? "REVIEW" : "BLOCK",
    reports,
  };
}
