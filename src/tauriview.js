'use strict';
// Offline parser and security auditor for Tauri, Electron Builder, Electron Forge and Capacitor config files.
// Pure JavaScript, zero network or CLI calls.

function stripJsonComments(text) {
  let out = '';
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += c;
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    if (c === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i += 1;
      }
      i += 1;
      continue;
    }
    out += c;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function findLine(lines, needle) {
  if (!needle) return 1;
  const escNeedle = String(needle).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`["']?${escNeedle}["']?\\s*:`);
  for (let i = 0; i < lines.length; i += 1) {
    if (re.test(lines[i])) return i + 1;
  }
  const low = String(needle).toLowerCase();
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].toLowerCase().includes(low)) return i + 1;
  }
  return 1;
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (/^tauri(\..+)?\.conf\.json$/i.test(base)) return 'tauri';
  if (/^electron-builder\.json$/i.test(base)) return 'electron-json';
  if (/^electron-builder\.ya?ml$/i.test(base)) return 'electron-yaml';
  if (/^forge\.config\.(js|ts|cjs|mjs)$/i.test(base)) return 'forge';
  if (/^capacitor\.config\.json$/i.test(base)) return 'capacitor';
  if (/"tauri"\s*:|"identifier"\s*:|"bundle"\s*:/.test(text)) return 'tauri';
  if (/"appId"\s*:|"webDir"\s*:/.test(text)) return 'capacitor';
  if (/packagerConfig|makers|FusesPlugin/i.test(text)) return 'forge';
  if (/^\s*appId\s*:/m.test(text)) return 'electron-yaml';
  return 'tauri';
}

const FORMAT_LABELS = {
  tauri: 'Tauri Config (tauri.conf.json)',
  'electron-json': 'Electron Builder JSON',
  'electron-yaml': 'Electron Builder YAML',
  forge: 'Electron Forge Config',
  capacitor: 'Capacitor Config (capacitor.config.json)',
};

function parseSimpleYaml(text) {
  const lines = text.split(/\r?\n/);
  const entries = [];
  const stack = [];
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.match(/^\s*/)[0].length;
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();

    const listMatch = trimmed.match(/^-\s+(.*)$/);
    if (listMatch) {
      const parent = stack.map((s) => s.key).join('.') || 'root';
      const val = listMatch[1].replace(/\s+#.*$/, '').replace(/^["']|["']$/g, '').trim();
      entries.push({ path: `${parent}[]`, key: stack.length ? stack[stack.length - 1].key : 'item', value: val, line: i + 1, raw: trimmed });
      continue;
    }

    const kvMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (!kvMatch) continue;
    const key = kvMatch[1];
    let val = kvMatch[2].replace(/\s+#.*$/, '').trim();
    const fullPath = stack.length ? `${stack.map((s) => s.key).join('.')}.${key}` : key;
    if (!val) {
      stack.push({ indent, key });
      continue;
    }
    val = val.replace(/^["']|["']$/g, '');
    entries.push({ path: fullPath, key, value: val, line: i + 1, raw: trimmed });
  }
  return entries;
}

function flattenObject(obj, prefix = '', out = []) {
  if (obj === null || typeof obj !== 'object') {
    out.push({ path: prefix || 'value', value: obj });
    return out;
  }
  if (Array.isArray(obj)) {
    if (obj.length === 0) {
      out.push({ path: prefix, value: '[]' });
      return out;
    }
    const allPrimitive = obj.every((x) => x === null || typeof x !== 'object');
    if (allPrimitive) {
      out.push({ path: prefix, value: obj.join(', '), array: obj });
      return out;
    }
    obj.forEach((item, idx) => flattenObject(item, `${prefix}[${idx}]`, out));
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    const next = prefix ? `${prefix}.${k}` : k;
    flattenObject(v, next, out);
  }
  return out;
}

function isSecretKey(keyPath) {
  return /(password|secret|token|apikey|api_key|cscKeyPassword|appleAppSpecificPassword|privkey|privateKey)/i.test(keyPath);
}

function looksHardcodedSecret(val) {
  const s = String(val == null ? '' : val).trim();
  if (!s || s === 'null' || s === 'undefined' || s === 'false' || s === 'true') return false;
  if (/^\$\{?[A-Z0-9_]+\}?$|process\.env\.|\{\{\s*\.Env\./i.test(s)) return false;
  if (/^(changeme|example|placeholder|xxx+)$/i.test(s)) return false;
  return s.length >= 6;
}

function redactIfSecret(keyPath, val) {
  if (!isSecretKey(keyPath)) return String(val == null ? '' : val);
  const s = String(val == null ? '' : val);
  if (/^\$\{?[A-Z0-9_]+\}?$|process\.env\./i.test(s)) return s;
  return s ? '[REDACTED]' : '';
}

function parseDesktopConfig(buf, fileName = 'tauri.conf.json') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  const rows = [];
  const securityItems = [];
  const bundleItems = [];
  const hygieneItems = [];
  const findings = [];
  let rowIdx = 0;

  function addFinding(rule, severity, target, message, line) {
    findings.push({ rule, severity, target, message, line });
    hygieneItems.push({ line, check: rule, target, status: severity, detail: message });
  }

  function addRow({ line, name, scope, kind, badge, value, raw, attrs = {}, rowFindings = [] }) {
    rowIdx += 1;
    const errCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warnCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errCount > 0 ? 'error' : warnCount > 0 ? 'warning' : 'ok';
    rows.push({
      index: rowIdx,
      line: line || 1,
      name,
      scope: scope || format,
      kind,
      badge: badge || kind,
      value: String(value == null ? '' : value),
      security: risk,
      risk,
      errorCount: errCount,
      warningCount: warnCount,
      raw: raw || `${name}: ${value}`,
      attrs,
      findings: rowFindings,
    });
  }

  if (format === 'tauri') {
    let data;
    try {
      data = JSON.parse(stripJsonComments(text));
    } catch (e) {
      throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
    }
    const flat = flattenObject(data);
    const hasCsp = flat.some((f) => /(^|\.)security\.csp$/i.test(f.path));
    if (!hasCsp) {
      addFinding('TAURI_CSP_NULL', 'error', 'security.csp', 'No Content Security Policy (security.csp) is configured; define a strict CSP for production builds.', 1);
    }

    for (const item of flat) {
      const p = item.path;
      const key = p.split('.').pop();
      const line = findLine(lines, key);
      const valStr = redactIfSecret(p, item.value);
      const localFindings = [];

      if (/(^|\.)security\.csp$/i.test(p)) {
        if (item.value === null || item.value === '' || item.value === 'null') {
          const f = { rule: 'TAURI_CSP_NULL', severity: 'error', target: p, message: 'Tauri CSP is disabled (null); scripts and remote origins are unrestricted.', line };
          localFindings.push(f);
          addFinding(f.rule, f.severity, f.target, f.message, line);
        } else if (/'unsafe-eval'|'unsafe-inline'|\*/.test(String(item.value))) {
          const f = { rule: 'TAURI_CSP_UNSAFE', severity: 'warning', target: p, message: 'Tauri CSP allows unsafe-inline, unsafe-eval or wildcard (*); tighten directives before release.', line };
          localFindings.push(f);
          addFinding(f.rule, f.severity, f.target, f.message, line);
        } else {
          hygieneItems.push({ line, check: 'TAURI_CSP_OK', target: p, status: 'ok', detail: 'Strict Content Security Policy configured.' });
        }
        securityItems.push({ line, group: 'CSP', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Tauri webview Content Security Policy' });
        addRow({ line, name: p, scope: 'security', kind: 'security', badge: 'CSP', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
        continue;
      }

      if (/allowlist\.all$|allowlist\.shell\.all$|capabilities|permissions/i.test(p)) {
        if ((/allowlist\.all$|allowlist\.shell\.all$/i.test(p) && item.value === true) || /\*\*/.test(String(item.value))) {
          const f = { rule: 'TAURI_ALLOWLIST_ALL', severity: 'error', target: p, message: 'Overly broad Tauri allowlist/scope enables unrestricted native API or filesystem access.', line };
          localFindings.push(f);
          addFinding(f.rule, f.severity, f.target, f.message, line);
        }
        securityItems.push({ line, group: 'Allowlist', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Tauri native IPC permission' });
        addRow({ line, name: p, scope: 'allowlist', kind: 'security', badge: 'Perms', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
        continue;
      }

      if (/withGlobalTauri/i.test(p)) {
        if (item.value === true) {
          const f = { rule: 'TAURI_GLOBAL_API', severity: 'warning', target: p, message: 'withGlobalTauri is enabled; exposes window.__TAURI__ to all loaded web content.', line };
          localFindings.push(f);
          addFinding(f.rule, f.severity, f.target, f.message, line);
        }
        securityItems.push({ line, group: 'Global API', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Global __TAURI__ injection flag' });
        addRow({ line, name: p, scope: 'security', kind: 'security', badge: 'Global', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
        continue;
      }

      if (/updater.*endpoint|plugins\.updater/i.test(p)) {
        if (/http:\/\//i.test(String(item.value))) {
          const f = { rule: 'TAURI_UPDATER_HTTP', severity: 'error', target: p, message: 'Updater endpoint uses plaintext http:// instead of https://.', line };
          localFindings.push(f);
          addFinding(f.rule, f.severity, f.target, f.message, line);
        }
        bundleItems.push({ line, group: 'Updater', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Tauri auto-updater configuration' });
        addRow({ line, name: p, scope: 'updater', kind: 'bundle', badge: 'Updater', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
        continue;
      }

      if (isSecretKey(p) && looksHardcodedSecret(item.value)) {
        const f = { rule: 'DESKTOP_INLINE_SECRET', severity: 'error', target: p, message: 'Hardcoded secret or signing password detected; use environment variables instead.', line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }

      const isBundle = /(^|\.)(bundle|productName|version|identifier|build|macOS|windows|linux)/i.test(p);
      if (isBundle) {
        bundleItems.push({ line, group: 'Bundle', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Tauri bundle / signing setting' });
        addRow({ line, name: p, scope: 'bundle', kind: 'bundle', badge: 'Bundle', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      } else {
        securityItems.push({ line, group: 'App', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Tauri application setting' });
        addRow({ line, name: p, scope: 'app', kind: 'security', badge: 'Config', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      }
    }
  } else if (format === 'electron-json' || format === 'capacitor') {
    let data;
    try {
      data = JSON.parse(stripJsonComments(text));
    } catch (e) {
      throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
    }
    const flat = flattenObject(data);
    for (const item of flat) {
      const p = item.path;
      const key = p.split('.').pop();
      const line = findLine(lines, key);
      const valStr = redactIfSecret(p, item.value);
      const localFindings = [];

      if (/cleartext|allowMixedContent/i.test(p) && item.value === true) {
        const f = { rule: 'CAPACITOR_CLEARTEXT', severity: 'error', target: p, message: `${p} is enabled; allows unencrypted HTTP traffic in the mobile/desktop webview.`, line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }
      if (/(server\.url|publish.*url)/i.test(p) && /http:\/\//i.test(String(item.value))) {
        const rule = format === 'capacitor' ? 'CAPACITOR_CLEARTEXT' : 'ELECTRON_PUBLISH_HTTP';
        const f = { rule, severity: 'error', target: p, message: 'Plaintext http:// endpoint configured; use https:// in production.', line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }
      if (/^asar$/i.test(key) && item.value === false) {
        const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: p, message: 'asar packaging is disabled; source files are shipped unpacked.', line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }
      if (/hardenedRuntime/i.test(p) && item.value === false) {
        const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: p, message: 'macOS hardenedRuntime is disabled; required for Apple notarization.', line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }
      if (isSecretKey(p) && looksHardcodedSecret(item.value)) {
        const f = { rule: 'DESKTOP_INLINE_SECRET', severity: 'error', target: p, message: 'Hardcoded signing password or token detected; move to CI environment variables.', line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, line);
      }

      const isSec = /(server|security|cleartext|allow|entitlement|hardenedRuntime|identity|nodeIntegration|contextIsolation|sandbox|webSecurity)/i.test(p);
      if (isSec) {
        securityItems.push({ line, group: format === 'capacitor' ? 'WebView' : 'Security', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Runtime / signing security policy' });
        addRow({ line, name: p, scope: 'security', kind: 'security', badge: 'Security', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      } else {
        bundleItems.push({ line, group: 'Bundle', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Bundle / target option' });
        addRow({ line, name: p, scope: 'bundle', kind: 'bundle', badge: 'Bundle', value: valStr, raw: lines[line - 1] || `${p}: ${valStr}`, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      }
    }
  } else if (format === 'electron-yaml') {
    const entries = parseSimpleYaml(text);
    for (const e of entries) {
      const p = e.path;
      const valStr = redactIfSecret(p, e.value);
      const localFindings = [];
      if (/^asar$/i.test(e.key) && /^false$/i.test(e.value)) {
        const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: p, message: 'asar packaging is disabled; source files ship unpacked.', line: e.line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, e.line);
      }
      if (/hardenedRuntime/i.test(p) && /^false$/i.test(e.value)) {
        const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: p, message: 'macOS hardenedRuntime is false; Apple notarization requires hardenedRuntime: true.', line: e.line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, e.line);
      }
      if (/identity$/i.test(e.key) && /^null$/i.test(e.value)) {
        const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: p, message: 'Code signing identity is null; release binary will be unsigned.', line: e.line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, e.line);
      }
      if (/publish/i.test(p) && /http:\/\//i.test(e.value)) {
        const f = { rule: 'ELECTRON_PUBLISH_HTTP', severity: 'error', target: p, message: 'Auto-updater publish URL uses plaintext http:// instead of https://.', line: e.line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, e.line);
      }
      if (isSecretKey(p) && looksHardcodedSecret(e.value)) {
        const f = { rule: 'DESKTOP_INLINE_SECRET', severity: 'error', target: p, message: 'Hardcoded signing secret or token detected in electron-builder YAML.', line: e.line };
        localFindings.push(f);
        addFinding(f.rule, f.severity, f.target, f.message, e.line);
      }
      const isSec = /(hardenedRuntime|entitlement|identity|sign|notarize|gatekeeper|asar)/i.test(p);
      if (isSec) {
        securityItems.push({ line: e.line, group: 'Signing', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Electron Builder signing / packaging policy' });
        addRow({ line: e.line, name: p, scope: 'signing', kind: 'security', badge: 'Signing', value: valStr, raw: e.raw, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      } else {
        bundleItems.push({ line: e.line, group: 'Target', name: p, value: valStr, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Electron Builder target / publish option' });
        addRow({ line: e.line, name: p, scope: 'bundle', kind: 'bundle', badge: 'Bundle', value: valStr, raw: e.raw, attrs: { path: p, value: valStr }, rowFindings: localFindings });
      }
    }
  } else {
    // Electron Forge JS/TS config static extraction
    const patterns = [
      { re: /\bnodeIntegration\s*:\s*(true|false)/g, name: 'webPreferences.nodeIntegration', kind: 'security', badge: 'Security' },
      { re: /\bcontextIsolation\s*:\s*(true|false)/g, name: 'webPreferences.contextIsolation', kind: 'security', badge: 'Security' },
      { re: /\bwebSecurity\s*:\s*(true|false)/g, name: 'webPreferences.webSecurity', kind: 'security', badge: 'Security' },
      { re: /\bsandbox\s*:\s*(true|false)/g, name: 'webPreferences.sandbox', kind: 'security', badge: 'Security' },
      { re: /\basar\s*:\s*(true|false)/g, name: 'packagerConfig.asar', kind: 'security', badge: 'Signing' },
      { re: /\[FuseV1Options\.(\w+)\]\s*:\s*(true|false)/g, name: 'Fuse', kind: 'security', badge: 'Fuse' },
      { re: /\bname\s*:\s*['"](@electron-forge\/[^'"]+)['"]/g, name: 'forge.plugin', kind: 'bundle', badge: 'Maker' },
      { re: /\b(osxSign|osxNotarize|icon|appBundleId)\s*:\s*([^,\n}]+)/g, name: 'packager', kind: 'bundle', badge: 'Bundle' },
    ];
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i];
      for (const pat of patterns) {
        pat.re.lastIndex = 0;
        let m;
        while ((m = pat.re.exec(ln)) !== null) {
          const line = i + 1;
          const isFuse = pat.name === 'Fuse';
          const isPack = pat.name === 'packager';
          const entryName = isFuse ? `FuseV1Options.${m[1]}` : isPack ? `packagerConfig.${m[1]}` : pat.name;
          const val = isFuse ? m[2] : isPack ? m[2].trim() : m[1];
          const localFindings = [];
          if (entryName === 'webPreferences.nodeIntegration' && val === 'true') {
            const f = { rule: 'ELECTRON_NODE_INTEGRATION', severity: 'error', target: entryName, message: 'nodeIntegration is true; renderer code gets direct Node.js access.', line };
            localFindings.push(f);
            addFinding(f.rule, f.severity, f.target, f.message, line);
          }
          if (entryName === 'webPreferences.contextIsolation' && val === 'false') {
            const f = { rule: 'ELECTRON_NO_CONTEXT_ISOLATION', severity: 'error', target: entryName, message: 'contextIsolation is false; preload scripts share globals with untrusted page scripts.', line };
            localFindings.push(f);
            addFinding(f.rule, f.severity, f.target, f.message, line);
          }
          if ((entryName === 'webPreferences.webSecurity' || entryName === 'webPreferences.sandbox') && val === 'false') {
            const f = { rule: 'ELECTRON_WEB_SECURITY_OFF', severity: 'error', target: entryName, message: `${entryName} is disabled; weakens Electron renderer sandbox isolation.`, line };
            localFindings.push(f);
            addFinding(f.rule, f.severity, f.target, f.message, line);
          }
          if (entryName === 'FuseV1Options.RunAsNode' && val === 'true') {
            const f = { rule: 'ELECTRON_FUSE_RUN_AS_NODE', severity: 'warning', target: entryName, message: 'RunAsNode fuse is enabled; allows ELECTRON_RUN_AS_NODE code execution.', line };
            localFindings.push(f);
            addFinding(f.rule, f.severity, f.target, f.message, line);
          }
          if (entryName === 'packagerConfig.asar' && val === 'false') {
            const f = { rule: 'ELECTRON_UNSIGNED_BUILD', severity: 'warning', target: entryName, message: 'asar packaging is disabled in packagerConfig.', line };
            localFindings.push(f);
            addFinding(f.rule, f.severity, f.target, f.message, line);
          }
          if (pat.kind === 'security') {
            securityItems.push({ line, group: pat.badge, name: entryName, value: val, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Electron Forge security setting' });
          } else {
            bundleItems.push({ line, group: pat.badge, name: entryName, value: val, status: localFindings[0] ? localFindings[0].severity : 'ok', detail: 'Electron Forge maker / packager' });
          }
          addRow({ line, name: entryName, scope: pat.kind, kind: pat.kind, badge: pat.badge, value: val, raw: ln.trim(), attrs: { key: entryName, value: val }, rowFindings: localFindings });
        }
      }
    }
  }

  if (!hygieneItems.length) {
    hygieneItems.push({ line: 1, check: 'DESKTOP_BASELINE', target: fileName, status: 'ok', detail: 'No static security or signing issues flagged.' });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format: FORMAT_LABELS[format] || format, formatId: format },
    totalLines: lines.length,
    rows,
    securityItems,
    bundleItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      securityCount: securityItems.length,
      bundleCount: bundleItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Desktop App Security & Signing Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- **Files audited:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName} (${p.meta.format})`, '');
    out.push(`Entries: ${p.stats.rowCount} | Security: ${p.stats.securityCount} | Bundle: ${p.stats.bundleCount} | Findings: ${p.findings.length}`, '');
    if (p.findings.length) {
      out.push('| Line | Severity | Rule | Target | Message |');
      out.push('|---:|---|---|---|---|');
      for (const f of p.findings) {
        out.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
      out.push('');
    } else {
      out.push('No static findings.', '');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [r.name, r.value]));
  const rightMap = new Map(rightParsed.rows.map((r) => [r.name, r.value]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const out = [
    `# Desktop Config Diff: ${leftName} vs ${rightName}`,
    '',
    `| Key | ${leftName} | ${rightName} | Change |`,
    '|---|---|---|---|',
  ];
  let changes = 0;
  for (const k of keys) {
    const a = leftMap.has(k) ? leftMap.get(k) : '—';
    const b = rightMap.has(k) ? rightMap.get(k) : '—';
    if (a === b) continue;
    changes += 1;
    const kind = !leftMap.has(k) ? 'Added' : !rightMap.has(k) ? 'Removed' : 'Changed';
    out.push(`| \`${k}\` | \`${a}\` | \`${b}\` | ${kind} |`);
  }
  if (!changes) out.push('| *(none)* | — | — | Identical |');
  out.push('', `Total differences: ${changes}`);
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,kind,scope,name,value,status'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.scope, r.name, r.value, r.risk].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Desktop Config Inventory: ${fileName}`,
    '',
    `Format: **${parsed.meta.format}** · Entries: ${parsed.stats.rowCount} · Findings: ${parsed.findings.length}`,
    '',
    '| Line | Type | Scope | Key | Value | Status |',
    '|---:|---|---|---|---|---|',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.badge} | ${r.scope} | \`${r.name}\` | \`${r.value}\` | ${r.risk} |`);
  }
  return `${out.join('\n')}\n`;
}

module.exports = {
  parseDesktopConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
