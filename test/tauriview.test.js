'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseDesktopConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/tauriview');
const { DesktopViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleTauri = fs.readFileSync(path.join(__dirname, '..', 'samples', 'tauri.conf.json'));
const sampleElectron = fs.readFileSync(path.join(__dirname, '..', 'samples', 'electron-builder.yml'));

test('parses tauri.conf.json and flags unsafe CSP, global Tauri and HTTP updater', () => {
  const parsed = parseDesktopConfig(sampleTauri, 'tauri.conf.json');
  assert.equal(parsed.meta.formatId, 'tauri');
  assert.ok(parsed.rows.length >= 6);
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('TAURI_CSP_UNSAFE'));
  assert.ok(rules.includes('TAURI_GLOBAL_API'));
  assert.ok(rules.includes('TAURI_UPDATER_HTTP'));
});

test('flags null CSP and allowlist.all in tauri.conf.json', () => {
  const raw = JSON.stringify({
    tauri: {
      security: { csp: null },
      allowlist: { all: true },
    },
  });
  const parsed = parseDesktopConfig(Buffer.from(raw), 'tauri.conf.json');
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('TAURI_CSP_NULL'));
  assert.ok(rules.includes('TAURI_ALLOWLIST_ALL'));
});

test('parses electron-builder.yml cleanly and flags unsigned/HTTP configs', () => {
  const clean = parseDesktopConfig(sampleElectron, 'electron-builder.yml');
  assert.equal(clean.meta.formatId, 'electron-yaml');
  assert.equal(clean.findings.length, 0);

  const risky = parseDesktopConfig(Buffer.from('appId: com.test\nasar: false\nmac:\n  hardenedRuntime: false\npublish:\n  url: http://bad.local/app\n'), 'electron-builder.yml');
  const rules = risky.findings.map((f) => f.rule);
  assert.ok(rules.includes('ELECTRON_UNSIGNED_BUILD'));
  assert.ok(rules.includes('ELECTRON_PUBLISH_HTTP'));
});

test('parses forge.config.js and flags nodeIntegration and contextIsolation', () => {
  const forge = `module.exports = {
    packagerConfig: { asar: false },
    webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false },
    plugins: [{ name: '@electron-forge/plugin-fuses', config: { [FuseV1Options.RunAsNode]: true } }]
  };`;
  const parsed = parseDesktopConfig(Buffer.from(forge), 'forge.config.js');
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('ELECTRON_NODE_INTEGRATION'));
  assert.ok(rules.includes('ELECTRON_NO_CONTEXT_ISOLATION'));
  assert.ok(rules.includes('ELECTRON_WEB_SECURITY_OFF'));
  assert.ok(rules.includes('ELECTRON_FUSE_RUN_AS_NODE'));
});

test('parses capacitor.config.json and flags cleartext HTTP', () => {
  const cap = JSON.stringify({ appId: 'com.demo.app', webDir: 'dist', server: { url: 'http://10.0.0.2:3000', cleartext: true } });
  const parsed = parseDesktopConfig(Buffer.from(cap), 'capacitor.config.json');
  assert.equal(parsed.meta.formatId, 'capacitor');
  assert.ok(parsed.findings.some((f) => f.rule === 'CAPACITOR_CLEARTEXT'));
});

test('view model filters, paginates, and builds audit/diff/inventory exports', () => {
  const parsed = parseDesktopConfig(sampleTauri, 'tauri.conf.json');
  const vm = new DesktopViewModel(parsed, 'tauri.conf.json', sampleTauri.length);
  assert.ok(vm.totalCount() >= 6);
  const fCount = vm.setFilter({ kind: 'findings' });
  assert.ok(fCount >= 2);
  assert.ok(vm.detail(1));

  const md = buildAuditMarkdown([{ fileName: 'tauri.conf.json', parsed }]);
  assert.ok(md.includes('TAURI_UPDATER_HTTP'));
  const diff = buildDiffMarkdown('tauri.conf.json', parsed, 'electron-builder.yml', parseDesktopConfig(sampleElectron, 'electron-builder.yml'));
  assert.ok(diff.includes('Total differences:'));
  assert.ok(buildInventoryCsv(parsed).startsWith('line,kind,scope,name,value,status'));
  assert.ok(buildInventoryMarkdown(parsed, 'tauri.conf.json').includes('Desktop Config Inventory'));
});

test('editorHtml enforces strict CSP nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'tauri.conf.json', nonce: 'abc123' });
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("script-src 'nonce-abc123'"));
  assert.ok(csp('vscode-webview://x', 'n1').includes("nonce-n1"));
});
