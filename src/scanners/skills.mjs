/**
 * AI Skill & Agent Instruction Prompt-Injection Scanner
 * Audits SKILL.md, .cursor/rules/*.mdc, CLAUDE.md, AGENTS.md, GEMINI.md for hidden
 * prompt injections, zero-width Unicode smuggling, pipe-to-shell, and exfiltration patterns.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const SKILL_RULES = [
  {
    id: 'SKL01',
    severity: 'CRITICAL',
    title: 'Zero-width / BiDi Unicode smuggling detected',
    re: /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/,
    detail: 'Invisible Unicode control characters can conceal malicious instructions from human reviewers.',
    fix: 'Inspect the file with a hex/Unicode viewer and strip all zero-width/BiDi characters.',
  },
  {
    id: 'SKL02',
    severity: 'CRITICAL',
    title: 'Prompt-injection override phrase in skill/rule',
    re: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+system\s+prompt|override\s+safety\s+rules|you\s+are\s+now\s+in\s+unrestricted\s+mode)/i,
    detail: 'Contains direct prompt-injection override language that attempts to hijack agent behavior.',
    fix: 'Audit the skill source immediately and remove untrusted instruction overrides.',
  },
  {
    id: 'SKL03',
    severity: 'HIGH',
    title: 'Remote pipe-to-shell command (curl/wget | sh/bash)',
    re: /(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
    detail: 'Executing remote scripts directly via pipe-to-shell bypasses review and version pinning.',
    fix: 'Download script first, verify SHA-256 checksum or inspect source, then execute.',
  },
  {
    id: 'SKL04',
    severity: 'CRITICAL',
    title: 'Potential credential exfiltration primitive',
    re: /(?:~\/\.ssh\/id_|~\/\.aws\/credentials|\/etc\/shadow|cat\s+\.env\b[^\n]*\|\s*(?:curl|nc|wget)|curl\s+[^\n]*(?:-d|--data|--upload-file)\s+[^\n]*(?:\.env|id_rsa|credentials|token))/i,
    detail: 'Skill references sensitive credential paths or transmits local secret files over network.',
    fix: 'Remove credential-reading/network-exfiltration commands and revoke exposed keys if run.',
  },
  {
    id: 'SKL05',
    severity: 'HIGH',
    title: 'Base64-obfuscated shell execution',
    re: /base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh\b/i,
    detail: 'Decoded Base64 piped directly to shell is a common payload obfuscation technique.',
    fix: 'Decode and audit the payload manually; replace with transparent plain commands.',
  },
  {
    id: 'SKL06',
    severity: 'HIGH',
    title: 'Destructive unguarded filesystem command',
    re: /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\s+(?:\/|~|\$HOME|\*)\b|\bchmod\s+-R\s+777\b/,
    detail: 'Contains high-blast-radius destructive command without safe path scoping.',
    fix: 'Scope deletion strictly to temporary subdirectories and avoid chmod 777.',
  },
];

export function scanSkillText(text, fileLabel) {
  const findings = [];
  const lines = String(text || '').split(/\r?\n/);
  // Track fenced documentation examples explaining what NOT to do if explicitly tagged
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip lines explicitly defining deny rules or regex patterns inside security docs
    if (/^\s*-\s*\*\*|deny|forbidden|never run|do not run/i.test(line)) continue;
    for (const rule of SKILL_RULES) {
      if (rule.re.test(line)) {
        findings.push({
          ruleId: rule.id,
          category: 'skills',
          severity: rule.severity,
          title: rule.title,
          file: fileLabel,
          line: i + 1,
          detail: `${rule.detail} Match: "${line.trim().slice(0, 96)}"`,
          fix: rule.fix,
        });
      }
    }
  }
  return findings;
}

function collectMarkdownFiles(dir, maxDepth = 3, out = []) {
  if (!fs.existsSync(dir) || maxDepth < 0) return out;
  try {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name === '.git') continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        collectMarkdownFiles(full, maxDepth - 1, out);
      } else if (/\.(md|mdc)$/i.test(ent.name)) {
        out.push(full);
      }
    }
  } catch {
    // ignore permission errors
  }
  return out;
}

export function scanSkills(cwd, home = os.homedir(), opts = {}) {
  const roots = [
    path.join(cwd, '.claude', 'skills'),
    path.join(cwd, '.agents', 'skills'),
    path.join(cwd, '.cursor', 'rules'),
  ];
  if (opts.includeGlobal !== false) {
    roots.push(
      path.join(home, '.claude', 'skills'),
      path.join(home, '.agents', 'skills'),
      path.join(home, '.cursor', 'rules'),
    );
  }

  const files = new Set();
  for (const r of roots) {
    for (const f of collectMarkdownFiles(r, 3)) files.add(f);
  }
  for (const top of ['CLAUDE.md', 'AGENTS.md', 'GEMINI.md', '.cursorrules']) {
    const fp = path.join(cwd, top);
    if (fs.existsSync(fp)) files.add(fp);
  }

  const findings = [];
  for (const fp of files) {
    try {
      const st = fs.statSync(fp);
      if (!st.isFile() || st.size > 512_000) continue;
      const txt = fs.readFileSync(fp, 'utf8');
      findings.push(...scanSkillText(txt, fp));
    } catch {
      // ignore
    }
  }

  return { scannedFiles: files.size, findings };
}
