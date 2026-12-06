/**
 * Scoring, ANSI Terminal Dashboard & SARIF 2.1.0 Formatter for agent-doctor
 */
const PENALTY = { CRITICAL: 25, HIGH: 12, WARN: 4 };

export function computeScore(findings) {
  let score = 100;
  const counts = { CRITICAL: 0, HIGH: 0, WARN: 0 };
  for (const f of findings) {
    const sev = f.severity || 'WARN';
    if (counts[sev] != null) counts[sev]++;
    score -= PENALTY[sev] || 0;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade, counts };
}

export function formatTerminal(report, opts = {}) {
  const c = opts.noColor
    ? { b: '', r: '', g: '', y: '', red: '', cyan: '', dim: '', mag: '' }
    : {
        b: '\x1b[1m',
        r: '\x1b[0m',
        g: '\x1b[32m',
        y: '\x1b[33m',
        red: '\x1b[31m',
        cyan: '\x1b[36m',
        dim: '\x1b[2m',
        mag: '\x1b[35m',
      };

  const { score, grade, counts } = report.summary;
  const scoreColor = score >= 85 ? c.g : score >= 60 ? c.y : c.red;
  const lines = [];
  lines.push('');
  lines.push(`${c.cyan}${c.b}┌────────────────────────────────────────────────────────────────────┐${c.r}`);
  lines.push(`${c.cyan}${c.b}│  AGENT DOCTOR v1.0 — AI Coding Agent Security & Runtime Auditor   │${c.r}`);
  lines.push(`${c.cyan}${c.b}└────────────────────────────────────────────────────────────────────┘${c.r}`);
  lines.push(
    `  ${c.b}Health Score:${c.r} ${scoreColor}${c.b}${score}/100 (Grade ${grade})${c.r}  |  ` +
      `${c.red}CRITICAL: ${counts.CRITICAL}${c.r}  ${c.y}HIGH: ${counts.HIGH}${c.r}  ${c.cyan}WARN: ${counts.WARN}${c.r}`,
  );
  lines.push(
    `  ${c.dim}Scanned: ${report.stats.secretFilesChecked} secret/env files · ${report.stats.mcpConfigs} MCP configs (${report.stats.mcpServers} servers) · ${report.stats.skillFiles} skills/rules · ${report.telemetry.platform}/${report.telemetry.arch}${c.r}`,
  );
  if (report.telemetry.freeDiskGb != null) {
    lines.push(
      `  ${c.dim}Disk free: ${report.telemetry.freeDiskGb} GB` +
        (report.telemetry.telegramVersion ? ` · Telegram macOS: ${report.telemetry.telegramVersion}${report.telemetry.telegramMacAppStore ? ' (App Store)' : ' (Direct)'}` : '') +
        (report.telemetry.dockerVersion ? ` · ${report.telemetry.dockerVersion}` : '') +
        `${c.r}`,
    );
  }
  lines.push('');

  if (!report.findings.length) {
    lines.push(`  ${c.g}${c.b}✓ ALL CHECKS PASSED — Zero critical leaks, injections, or runtime traps found.${c.r}`);
    lines.push('');
    return lines.join('\n');
  }

  const order = { CRITICAL: 0, HIGH: 1, WARN: 2 };
  const sorted = [...report.findings].sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));

  for (const f of sorted) {
    const col = f.severity === 'CRITICAL' ? c.red : f.severity === 'HIGH' ? c.y : c.cyan;
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    lines.push(`  ${col}${c.b}[${f.severity}] ${f.ruleId}${c.r} ${c.b}${f.title}${c.r}`);
    lines.push(`    ${c.dim}Where:${c.r} ${loc}`);
    lines.push(`    ${c.dim}Why:  ${c.r} ${f.detail}`);
    if (opts.fixHints !== false && f.fix) {
      lines.push(`    ${c.g}Fix:  ${c.r} ${f.fix}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function formatSarif(report) {
  const levelMap = { CRITICAL: 'error', HIGH: 'error', WARN: 'warning' };
  const ruleMap = new Map();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        help: { text: f.fix || f.detail },
      });
    }
  }
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'agent-doctor',
            version: '1.0.0',
            informationUri: 'https://github.com/makpromak/agent-doctor',
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || 'warning',
          message: { text: `${f.title} — ${f.detail}${f.fix ? ` Fix: ${f.fix}` : ''}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: String(f.file || 'workspace') },
                ...(f.line ? { region: { startLine: f.line } } : {}),
              },
            },
          ],
        })),
      },
    ],
  };
}
