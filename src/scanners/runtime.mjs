/**
 * Local AI Agent Runtime & CVE Guard
 * Checks Docker Sandboxes CVE-2026-136998 surface, Telegram Dictator macOS traps
 * (_MASReceipt Mac App Store pairing block + 8.59 GB APFS VM gate), and zombie headless browsers.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

function safeExec(cmd, args, timeout = 3000) {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch {
    return null;
  }
}

export function compareSemver(a, b) {
  const pa = String(a || '0').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b || '0').split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d;
  }
  return 0;
}

export function checkRuntimeHealth(opts = {}) {
  const findings = [];
  const telemetry = {
    platform: process.platform,
    arch: process.arch,
    node: process.version,
    freeDiskGb: null,
    dockerVersion: null,
    telegramVersion: null,
    telegramMacAppStore: false,
    dictatorInstalled: false,
    zombieHeadlessCount: 0,
  };

  // 1. Free disk space check (critical for local Linux VMs like Telegram Dictator 8.59 GB floor & Docker images)
  const dfOut = safeExec('df', ['-k', opts.cwd || process.cwd()]);
  if (dfOut) {
    const lines = dfOut.split(/\r?\n/);
    if (lines.length >= 2) {
      const cols = lines[1].trim().split(/\s+/);
      const availKb = parseInt(cols[3], 10);
      if (Number.isFinite(availKb)) {
        const gb = Number((availKb / (1024 * 1024)).toFixed(2));
        telemetry.freeDiskGb = gb;
        if (gb < 10.0) {
          findings.push({
            ruleId: 'RUN01',
            category: 'runtime',
            severity: gb < 8.6 ? 'HIGH' : 'WARN',
            title: `Low free disk space (${gb} GB available)`,
            file: opts.cwd || process.cwd(),
            detail: `Local AI VMs (Telegram Dictator requires >= 8.59 GB free APFS space) and Docker builds fail below 10 GB.`,
            fix: `Clear build caches / Docker prune to restore at least 15-20 GB free disk space.`,
          });
        }
      }
    }
  }

  // 2. Docker & Docker Sandboxes CVE-2026-136998 (CVSS 8.2 proxy credential leak) check
  const dockerVer = safeExec('docker', ['--version']);
  if (dockerVer) {
    telemetry.dockerVersion = dockerVer;
    const proxyEnv = process.env.HTTP_PROXY || process.env.HTTPS_PROXY || process.env.ALL_PROXY || '';
    const hasAiKeysInEnv = ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GEMINI_API_KEY', 'XAI_API_KEY'].filter(
      (k) => Boolean(process.env[k]),
    );
    if (hasAiKeysInEnv.length > 0 && proxyEnv) {
      findings.push({
        ruleId: 'CVE01',
        category: 'runtime',
        severity: 'HIGH',
        title: `Docker Sandboxes CVE-2026-136998 proxy-leak risk (${hasAiKeysInEnv.length} live AI keys + proxy env)`,
        file: 'process.env',
        detail: `Active shell exports ${hasAiKeysInEnv.join(', ')} alongside proxy env. Older Docker Sandboxes allowed untrusted containers to leak host proxy credentials.`,
        fix: `Upgrade Docker Desktop to latest patched release or use OS Keychain host proxies (like Dictator HarnessCore) instead of exporting raw keys into container envs.`,
      });
    }
  }

  // 3. macOS Telegram Dictator Preflight Checks (catches the 2 real launch traps!)
  if (process.platform === 'darwin') {
    const tgApp = opts.telegramAppPath || '/Applications/Telegram.app';
    const dictatorApp = opts.dictatorAppPath || '/Applications/Dictator.app';
    telemetry.dictatorInstalled = fs.existsSync(dictatorApp);

    if (fs.existsSync(tgApp)) {
      const masReceipt = path.join(tgApp, 'Contents', '_MASReceipt');
      telemetry.telegramMacAppStore = fs.existsSync(masReceipt);
      const plist = path.join(tgApp, 'Contents', 'Info.plist');
      const ver = safeExec('/usr/libexec/PlistBuddy', ['-c', 'Print :CFBundleShortVersionString', plist]);
      telemetry.telegramVersion = ver;

      if (telemetry.telegramMacAppStore) {
        findings.push({
          ruleId: 'TG01',
          category: 'runtime',
          severity: telemetry.dictatorInstalled ? 'HIGH' : 'WARN',
          title: `Mac App Store Telegram detected (_MASReceipt) — breaks Dictator local pairing`,
          file: tgApp,
          detail: `Mac App Store sandbox blocks Telegram Dictator's Apple-signed Unix socket pairing.`,
          fix: `Install direct Telegram for macOS (>= 13.2.0) from https://telegram.org/dl/macos`,
        });
      }
      if (ver && compareSemver(ver, '13.2.0') < 0) {
        findings.push({
          ruleId: 'TG02',
          category: 'runtime',
          severity: telemetry.dictatorInstalled ? 'HIGH' : 'WARN',
          title: `Telegram for macOS ${ver} is below Dictator minimum (13.2.0)`,
          file: tgApp,
          detail: `Dictator requires Telegram macOS >= 13.2.0 for native AI Assistant socket bridge.`,
          fix: `Update Telegram directly from https://telegram.org/dl/macos`,
        });
      }
    }
  }

  // 4. Orphaned headless Chrome / Playwright / Remotion renderer processes check
  if (process.platform !== 'win32') {
    const psOut = safeExec('ps', ['-eo', 'pid,etime,comm,args']);
    if (psOut) {
      let zombies = 0;
      for (const line of psOut.split(/\r?\n/)) {
        if (/chrome-headless-shell|playwright.*chromium/i.test(line) && /\d+-\d{2}:\d{2}:\d{2}/.test(line)) {
          zombies++;
        }
      }
      telemetry.zombieHeadlessCount = zombies;
      if (zombies >= 4) {
        findings.push({
          ruleId: 'RUN02',
          category: 'runtime',
          severity: 'WARN',
          title: `${zombies} long-running (>24h) headless Chrome processes detected`,
          file: 'system-processes',
          detail: `Orphaned Playwright / Remotion headless browsers silently consume gigabytes of RAM.`,
          fix: `Inspect with: ps -eo pid,etime,comm | grep chrome-headless`,
        });
      }
    }
  }

  return { telemetry, findings };
}
