#!/usr/bin/env node
import { formatSarif, formatTerminal, runDoctor, startMcpStdioServer } from '../src/index.mjs';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log(`agent-doctor v1.0.0 — Security & Runtime Auditor + MCP Server for AI Coding Agents

Usage:
  agent-doctor [options]

Options:
  --cwd <path>      Target project workspace (default: current directory)
  --json            Output machine-readable JSON report
  --sarif           Output SARIF 2.1.0 report (GitHub Code Scanning compatible)
  --strict          Exit with code 1 if any CRITICAL or HIGH finding exists
  --local-only      Scan only workspace skills (skip global ~/.claude / ~/.cursor)
  --no-color        Disable ANSI terminal colors
  --mcp             Start as a zero-dependency JSON-RPC 2.0 MCP stdio server
  -h, --help        Show this help message
`);
  process.exit(0);
}

if (args.includes('--mcp')) {
  startMcpStdioServer();
} else {
  const cwdIdx = args.indexOf('--cwd');
  const cwd = cwdIdx >= 0 && args[cwdIdx + 1] ? args[cwdIdx + 1] : process.cwd();
  const report = runDoctor({
    cwd,
    includeGlobal: !args.includes('--local-only'),
  });

  if (args.includes('--sarif')) {
    console.log(JSON.stringify(formatSarif(report), null, 2));
  } else if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatTerminal(report, { noColor: args.includes('--no-color') }));
  }

  if (args.includes('--strict') && (report.summary.counts.CRITICAL > 0 || report.summary.counts.HIGH > 0)) {
    process.exit(1);
  }
}
