/**
 * Core orchestrator & zero-dependency MCP Stdio Server (JSON-RPC 2.0) for agent-doctor
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanWorkspaceSecrets } from './scanners/secrets.mjs';
import { scanMcpConfigs } from './scanners/mcp.mjs';
import { scanSkills, scanSkillText } from './scanners/skills.mjs';
import { checkRuntimeHealth } from './scanners/runtime.mjs';
import { computeScore, formatSarif, formatTerminal } from './scanners/format.mjs';

export function runDoctor(opts = {}) {
  const cwd = path.resolve(opts.cwd || process.cwd());
  const home = opts.home || os.homedir();

  const sec = scanWorkspaceSecrets(cwd);
  const mcp = opts.skipMcp ? { configCount: 0, serverCount: 0, findings: [] } : scanMcpConfigs(cwd, home);
  const skl = scanSkills(cwd, home, { includeGlobal: opts.includeGlobal !== false });
  const run = opts.skipRuntime
    ? { telemetry: { platform: process.platform, arch: process.arch, node: process.version }, findings: [] }
    : checkRuntimeHealth({ cwd, telegramAppPath: opts.telegramAppPath, dictatorAppPath: opts.dictatorAppPath });

  const findings = [...sec.findings, ...mcp.findings, ...skl.findings, ...run.findings];
  const summary = computeScore(findings);

  return {
    tool: 'agent-doctor',
    version: '1.0.0',
    cwd,
    timestamp: new Date().toISOString(),
    summary,
    stats: {
      secretFilesChecked: sec.checkedCount,
      mcpConfigs: mcp.configCount,
      mcpServers: mcp.serverCount,
      skillFiles: skl.scannedFiles,
    },
    telemetry: run.telemetry,
    findings,
  };
}

/** Handle a single MCP JSON-RPC 2.0 message (exported for unit tests too). */
export function handleMcpRequest(msg) {
  const { id, method, params } = msg || {};
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'agent-doctor', version: '1.0.0' },
      },
    };
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'run_agent_doctor',
            description:
              'Audit a project workspace & local AI agent setup for leaked secrets, MCP rug-pull risks, skill prompt injections, Docker CVE-2026-136998 & Telegram Dictator traps. Never returns raw secret values.',
            inputSchema: {
              type: 'object',
              properties: {
                cwd: { type: 'string', description: 'Workspace directory to audit (defaults to current working dir)' },
                includeGlobal: { type: 'boolean', description: 'Include global ~/.claude / ~/.cursor / ~/.agents skills' },
              },
            },
          },
          {
            name: 'scan_skill_file',
            description:
              'Scan a single SKILL.md, .mdc, or agent markdown instruction file for hidden prompt injections, zero-width Unicode smuggling, pipe-to-shell, or credential exfiltration.',
            inputSchema: {
              type: 'object',
              required: ['filePath'],
              properties: {
                filePath: { type: 'string', description: 'Path to SKILL.md or agent instruction file' },
              },
            },
          },
        ],
      },
    };
  }
  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (toolName === 'run_agent_doctor') {
      const report = runDoctor({ cwd: args.cwd || process.cwd(), includeGlobal: args.includeGlobal ?? false });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        },
      };
    }
    if (toolName === 'scan_skill_file') {
      const fp = path.resolve(String(args.filePath || ''));
      if (!fs.existsSync(fp)) {
        return {
          jsonrpc: '2.0',
          id,
          result: { isError: true, content: [{ type: 'text', text: `File not found: ${fp}` }] },
        };
      }
      const hits = scanSkillText(fs.readFileSync(fp, 'utf8'), fp);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ file: fp, pass: hits.length === 0, findings: hits }, null, 2) }],
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Unknown tool: ${toolName}` },
    };
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startMcpStdioServer() {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buf += chunk;
    const lines = buf.split('\n');
    buf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const msg = JSON.parse(trimmed);
        const resp = handleMcpRequest(msg);
        if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
      } catch (err) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } }) + '\n',
        );
      }
    }
  });
}

export { formatSarif, formatTerminal, computeScore };
