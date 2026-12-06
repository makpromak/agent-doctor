/**
 * Secret & .env Exposure Scanner (never prints raw secret values — strictly masks matches).
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const SECRET_PATTERNS = [
  { id: 'SEC01', name: 'Anthropic API Key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'SEC02', name: 'OpenAI API Key', re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g },
  { id: 'SEC03', name: 'GitHub Personal Access Token', re: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { id: 'SEC04', name: 'Google / Gemini API Key', re: /\bAIzaSy[A-Za-z0-9_-]{28,}\b/g },
  { id: 'SEC05', name: 'xAI / Grok API Key', re: /\bxai-[A-Za-z0-9_-]{24,}\b/g },
  { id: 'SEC06', name: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: 'SEC07', name: 'Telegram Bot Token', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b/g },
];

export function maskSecret(raw) {
  const s = String(raw || '');
  if (s.length <= 10) return '****';
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

export function scanTextForSecrets(text, fileLabel) {
  const findings = [];
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip obvious placeholders and example templates
    if (/your[_-]?api[_-]?key|example|placeholder|xxxx|<token>|\$\{[A-Z0-9_]+\}/i.test(line)) continue;
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(line);
      if (m) {
        findings.push({
          ruleId: pat.id,
          category: 'secrets',
          severity: 'CRITICAL',
          title: `Exposed ${pat.name}`,
          file: fileLabel,
          line: i + 1,
          detail: `Detected live-looking token (${maskSecret(m[0])}) in config/workspace file.`,
          fix: `Move secret into a gitignored .env (chmod 600) and reference via environment variable.`,
        });
      }
    }
  }
  return findings;
}

export function scanWorkspaceSecrets(cwd) {
  const findings = [];
  const checked = [];

  // 1. Check .env* files in workspace root for POSIX permissions & git tracking
  if (fs.existsSync(cwd)) {
    for (const name of fs.readdirSync(cwd)) {
      if (!/^\.env(\..+)?$/.test(name) || /\.example$|\.sample$|\.template$/i.test(name)) continue;
      const full = path.join(cwd, name);
      try {
        const st = fs.statSync(full);
        if (!st.isFile()) continue;
        checked.push(full);
        if (process.platform !== 'win32') {
          const mode = st.mode & 0o777;
          if ((mode & 0o077) !== 0) {
            findings.push({
              ruleId: 'ENV01',
              category: 'secrets',
              severity: 'HIGH',
              title: `Overly permissive ${name} file mode (${mode.toString(8)})`,
              file: full,
              detail: `${name} is readable by group/others on disk (mode 0${mode.toString(8)}).`,
              fix: `chmod 600 "${full}"`,
            });
          }
        }
      } catch {
        // ignore unreadable
      }
    }
  }

  // 2. Check if git is tracking any .env file (excluding .env.example)
  if (fs.existsSync(path.join(cwd, '.git'))) {
    try {
      const tracked = execFileSync('git', ['-C', cwd, 'ls-files'], { encoding: 'utf8', timeout: 4000 })
        .split(/\r?\n/)
        .filter(Boolean);
      for (const rel of tracked) {
        const base = path.basename(rel);
        if (/^\.env(\..+)?$/.test(base) && !/\.example$|\.sample$|\.template$/i.test(base)) {
          findings.push({
            ruleId: 'ENV02',
            category: 'secrets',
            severity: 'CRITICAL',
            title: `Secret file tracked by git: ${rel}`,
            file: path.join(cwd, rel),
            detail: `${rel} is committed to git index and at high risk of leaking on push.`,
            fix: `git rm --cached "${rel}" && echo "${base}" >> .gitignore`,
          });
        }
      }
    } catch {
      // git not available
    }
  }

  // 3. Scan workspace agent config files (not .env itself, since secrets belong in .env)
  const agentConfigCandidates = [
    '.mcp.json',
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.cursor/mcp.json',
    'CLAUDE.md',
    'AGENTS.md',
    'GEMINI.md',
  ];
  for (const rel of agentConfigCandidates) {
    const full = path.join(cwd, rel);
    if (!fs.existsSync(full)) continue;
    try {
      const st = fs.statSync(full);
      if (!st.isFile() || st.size > 512_000) continue;
      checked.push(full);
      const txt = fs.readFileSync(full, 'utf8');
      findings.push(...scanTextForSecrets(txt, full));
    } catch {
      // ignore
    }
  }

  return { checkedCount: checked.length, findings };
}
