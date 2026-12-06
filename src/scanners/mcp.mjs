/**
 * MCP Supply-Chain & Config Auditor
 * Discovers MCP server configs across Claude Code, Claude Desktop, Cursor, Antigravity & workspace .mcp.json.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanTextForSecrets } from './secrets.mjs';

export function defaultMcpPaths(cwd, home = os.homedir()) {
  const paths = [
    path.join(cwd, '.mcp.json'),
    path.join(cwd, '.cursor', 'mcp.json'),
    path.join(home, '.claude.json'),
    path.join(home, '.cursor', 'mcp.json'),
    path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
    path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    path.join(home, '.config', 'Claude', 'claude_desktop_config.json'),
  ];
  return [...new Set(paths)];
}

export function auditMcpObject(jsonObj, fileLabel) {
  const findings = [];
  const servers = jsonObj?.mcpServers && typeof jsonObj.mcpServers === 'object' ? jsonObj.mcpServers : {};
  let serverCount = 0;

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    serverCount++;
    const cmd = String(cfg.command || '');
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const joined = `${cmd} ${args.join(' ')}`;

    // MCP01: Unpinned npx -y / bunx supply-chain rug-pull risk
    if (/^(?:npx|bunx|pnpx)$/.test(path.basename(cmd))) {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      const hasPinnedVersion = pkgArg && /@[0-9]+\.[0-9]+/.test(pkgArg.replace(/^@[^/]+\//, ''));
      if (pkgArg && !hasPinnedVersion) {
        findings.push({
          ruleId: 'MCP01',
          category: 'mcp',
          severity: 'WARN',
          title: `Unpinned dynamic MCP package "${name}" (${pkgArg})`,
          file: fileLabel,
          detail: `Running "${joined.slice(0, 90)}" auto-fetches latest npm tag on start (supply-chain rug-pull surface).`,
          fix: `Pin an exact audited version (e.g. "${pkgArg.replace(/@(?:latest|next|canary)$/i, '')}@1.2.3") or install locally in a locked project.`,
        });
      }
    }

    // MCP02: Plaintext secrets inside MCP env/args
    const envBlock = cfg.env && typeof cfg.env === 'object' ? JSON.stringify(cfg.env, null, 2) : '';
    const argsBlock = args.join('\n');
    const secHits = scanTextForSecrets(`${envBlock}\n${argsBlock}`, `${fileLabel} [mcp:${name}]`);
    for (const h of secHits) {
      findings.push({
        ...h,
        ruleId: 'MCP02',
        category: 'mcp',
        title: `Plaintext secret in MCP server "${name}" (${h.title})`,
      });
    }

    // MCP03: Overly broad root filesystem access
    if (args.some((a) => a === '/' || a === os.homedir() || a === '~')) {
      findings.push({
        ruleId: 'MCP03',
        category: 'mcp',
        severity: 'HIGH',
        title: `Overly broad filesystem root in MCP server "${name}"`,
        file: fileLabel,
        detail: `Server "${name}" exposes root or full home directory via args (${args.join(' ')}).`,
        fix: `Restrict filesystem MCP roots strictly to dedicated project folders.`,
      });
    }

    // MCP04: Plain HTTP remote MCP endpoint (non-localhost)
    const remoteUrl = String(cfg.url || cfg.serverUrl || '');
    if (/^http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])/i.test(remoteUrl)) {
      findings.push({
        ruleId: 'MCP04',
        category: 'mcp',
        severity: 'HIGH',
        title: `Unencrypted remote HTTP MCP server "${name}"`,
        file: fileLabel,
        detail: `Remote MCP URL "${remoteUrl}" uses plaintext HTTP instead of HTTPS.`,
        fix: `Switch endpoint to https:// or tunnel securely over SSH/Tailscale.`,
      });
    }
  }

  return { serverCount, findings };
}

export function scanMcpConfigs(cwd, home = os.homedir()) {
  const files = defaultMcpPaths(cwd, home).filter((p) => fs.existsSync(p));
  const findings = [];
  let totalServers = 0;

  for (const fp of files) {
    try {
      const raw = fs.readFileSync(fp, 'utf8');
      const parsed = JSON.parse(raw);
      const res = auditMcpObject(parsed, fp);
      totalServers += res.serverCount;
      findings.push(...res.findings);
    } catch (err) {
      findings.push({
        ruleId: 'MCP05',
        category: 'mcp',
        severity: 'WARN',
        title: `Invalid JSON in MCP config`,
        file: fp,
        detail: `Failed to parse ${path.basename(fp)}: ${err.message}`,
        fix: `Validate JSON syntax in "${fp}".`,
      });
    }
  }

  return { configCount: files.length, serverCount: totalServers, findings };
}
