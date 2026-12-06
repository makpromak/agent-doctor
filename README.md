# Agent Doctor — Security, MCP & Skill Injection Auditor for AI Coding Agents

[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-26A5E4?style=for-the-badge)](#60-second-quickstart)
[![Node 20+](https://img.shields.io/badge/Node.js-20%2B-339933?style=for-the-badge&logo=node.js&logoColor=white)](#60-second-quickstart)
[![MCP Ready](https://img.shields.io/badge/MCP_Server-Built_In-0EA5E9?style=for-the-badge)](#run-as-an-mcp-server-claude-code--cursor--antigravity)

**Zero-dependency security scanner, runtime health doctor, and built-in MCP server for Claude Code, Cursor, Codex, Google Antigravity, and Telegram Dictator.**

Run **1 command** to audit your local AI agent stack in 2 seconds — catches leaked `.env` secrets, unpinned `npx` MCP supply-chain rug-pulls, hidden prompt injections inside `SKILL.md` / `.mdc` rules, Docker Sandboxes `CVE-2026-136998` exposure, and macOS Telegram Dictator pairing traps. Exports **ANSI terminal reports**, **JSON**, and **GitHub Code Scanning SARIF 2.1.0**.

> Built in production by **[Makariy Ivonchik (@MakaryProAI)](https://www.youtube.com/@MakaryProAI)** — zero fluff, zero external npm packages, never prints raw secret values.

---

## Why This Exists

Modern AI developers run **3–5 coding agents** side by side with dozens of community skills and MCP servers. Recent 2026 audits exposed four silent failure modes happening on real dev machines right now:
1. **Poisoned AI Skills & Rules (`SKL01–SKL06`):** Public `SKILL.md` and `.mdc` rule files containing hidden zero-width Unicode smuggling, prompt-injection overrides, or `curl | bash` payloads.
2. **MCP Supply-Chain Rug-Pulls & Plaintext Keys (`MCP01–MCP04`):** `npx -y` unpinned packages auto-updating silently, plaintext API keys hardcoded in `mcp.json`, or root `/` filesystem exposure.
3. **Host Secret & Docker Sandbox Leaks (`SEC01–SEC07`, `ENV01–ENV02`, `CVE01`):** World-readable `.env` files (`chmod 644`), accidentally git-tracked `.env` secrets, and Docker Sandboxes `CVE-2026-136998` proxy credential leakage.
4. **Local Agent Runtime Traps (`RUN01–RUN02`, `TG01–TG02`):** Mac App Store Telegram (`_MASReceipt`) breaking Dictator pairing, `< 8.59 GB` APFS VM halts, and orphaned headless Chrome browsers silently burning gigabytes of RAM.

---

## 60-Second Quickstart (Zero Install Required)

```bash
git clone https://github.com/makpromak/agent-doctor.git
node agent-doctor/bin/agent-doctor.mjs --cwd /path/to/your-project
```

### CI / GitHub Code Scanning (SARIF 2.1.0 + Strict Gate)
```bash
# Fail CI if any CRITICAL or HIGH finding exists
node agent-doctor/bin/agent-doctor.mjs --strict --local-only

# Export SARIF 2.1.0 directly for GitHub Security tab
node agent-doctor/bin/agent-doctor.mjs --sarif --local-only > agent-doctor.sarif
```

---

## Run as an MCP Server (Claude Code / Cursor / Antigravity)

Let your coding agent **audit its own workspace and third-party skills BEFORE running them** via built-in JSON-RPC 2.0 MCP stdio mode (`--mcp`):

### Claude Code (1 Command)
```bash
claude mcp add agent-doctor node /absolute/path/to/agent-doctor/bin/agent-doctor.mjs --mcp
```

### Cursor / Antigravity / Claude Desktop (`mcp.json`)
```json
{
  "mcpServers": {
    "agent-doctor": {
      "command": "node",
      "args": ["/absolute/path/to/agent-doctor/bin/agent-doctor.mjs", "--mcp"]
    }
  }
}
```

Exposed MCP tools:
- **`run_agent_doctor`** — Audits workspace secrets, MCP configs, installed skills, and runtime health; returns masked JSON findings + `0–100` score.
- **`scan_skill_file`** — Inspects any third-party `SKILL.md` or `.mdc` file before you install it into `~/.claude/skills` or `.cursor/rules`.

---

## Complete Rule Reference (19 Automated Checks)

| Rule ID | Category | Severity | What It Detects |
| :--- | :--- | :---: | :--- |
| `SEC01–SEC07` | Secrets | `CRITICAL` | Hardcoded Anthropic, OpenAI, GitHub, Gemini, xAI, AWS & Telegram keys in agent configs (strictly masked output) |
| `ENV01` | Secrets | `HIGH` | World/group-readable `.env*` permissions (`chmod != 600`) |
| `ENV02` | Secrets | `CRITICAL` | `.env*` secret file tracked in `git` index |
| `MCP01` | MCP Supply Chain | `WARN` | Unpinned `npx -y` / `bunx` package without explicit `@version` |
| `MCP02` | MCP Supply Chain | `CRITICAL` | Plaintext API keys inside MCP `env` or `args` |
| `MCP03` | MCP Supply Chain | `HIGH` | Overly broad filesystem MCP root (`/` or `~`) |
| `MCP04` | MCP Supply Chain | `HIGH` | Unencrypted remote `http://` MCP server (non-localhost) |
| `SKL01` | Skill Security | `CRITICAL` | Invisible zero-width / BiDi Unicode smuggling in `SKILL.md` / `.mdc` |
| `SKL02` | Skill Security | `CRITICAL` | Direct prompt-injection override phrases inside agent rules |
| `SKL03` | Skill Security | `HIGH` | Remote pipe-to-shell (`curl \| bash`, `wget \| sh`) |
| `SKL04` | Skill Security | `CRITICAL` | Credential path reads (`~/.ssh`, `~/.aws`, `.env`) piped to network |
| `SKL05` | Skill Security | `HIGH` | Base64-obfuscated shell execution |
| `SKL06` | Skill Security | `HIGH` | Destructive unguarded `rm -rf` or `chmod -R 777` |
| `CVE01` | Runtime | `HIGH` | Docker Sandboxes `CVE-2026-136998` live AI key + proxy env exposure |
| `TG01–TG02` | Runtime (macOS) | `HIGH` | Mac App Store Telegram (`_MASReceipt`) or `< 13.2.0` breaking Dictator |
| `RUN01–RUN02` | Runtime | `WARN/HIGH` | Disk `< 10 GB` (breaks local VMs like Dictator `8.59 GB`) & `>24h` zombie headless Chrome processes |

---

## Companion Open-Source AI Systems & Deep-Dives

- **YouTube Deep-Dives (`@MakaryProAI`):** [Telegram Dictator Full Guide](https://youtu.be/InK64pPOjAo) · [Telegram Serverless & Cocoon 2027](https://youtu.be/hA0UAv4uyLE) · [Docker CVE-2026-136998 & Grok Build](https://youtu.be/w22ww6SHWZI)
- **More Free MIT Kits:** [`telegram-ai-agent-starter`](https://github.com/makpromak/telegram-ai-agent-starter) · [`remotion-agent-factory`](https://github.com/makpromak/remotion-agent-factory) · [`claude-code-3-skills`](https://github.com/makpromak/claude-code-3-skills) · [`claude-5-agent-debate-team`](https://github.com/makpromak/claude-5-agent-debate-team)
- **Builder Community:** https://t.me/MAKARYYOUTUBE

---

## License
MIT — Star this repo if `agent-doctor` caught a real leak or rug-pull risk in your setup!
