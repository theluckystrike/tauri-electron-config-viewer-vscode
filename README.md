# Tauri & Electron Config View for VS Code

Inspect `tauri.conf.json`, `electron-builder.yml`, `electron-builder.json`, `forge.config.js` and `capacitor.config.json` files offline without running Cargo, Node, Electron Forge or signing in to any cloud account. Desktop and hybrid app repositories frequently ship with `csp: null`, wildcard `allowlist.all: true`, `nodeIntegration: true`, `contextIsolation: false`, plaintext `http://` updater URLs, unsigned macOS bundles, or `cleartext: true` webviews. This extension parses those manifests locally in plain JavaScript with zero network or CLI calls.

![Tauri & Electron Config View showing CSP policy, bundle targets and security findings](images/screenshot.png)

## Works in VS Code, Cursor, Windsurf and VSCodium

Install from Open VSX in Cursor, Windsurf, VSCodium, Positron or any VS Code-compatible editor. Everything runs locally on your machine with no telemetry and no Rust or Electron toolchain required.

## What it opens

- `tauri.conf.json` and `tauri.*.conf.json`: Content Security Policy (`csp`), v1 `allowlist` and v2 `capabilities` / permissions, `withGlobalTauri`, window configs, bundle targets (`dmg`, `nsis`, `msi`, `deb`, `appimage`), code signing, and updater endpoints.
- `electron-builder.yml`, `electron-builder.yaml`, and `electron-builder.json`: `appId`, `productName`, `mac`/`win`/`linux` targets, `asar`, `hardenedRuntime`, `notarize`, `entitlements`, signing identities, and `publish` update providers.
- `forge.config.js` and `forge.config.ts`: packager config, Electron Fuses (`RunAsNode`, `OnlyLoadAppFromAsar`, `EnableCookieEncryption`), `makers`, `publishers`, and `webPreferences` security flags.
- `capacitor.config.json`: `appId`, `webDir`, `server.url`, `server.cleartext`, `allowNavigation`, and Android/iOS security settings.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`Tauri Config`, `Electron Builder YAML/JSON`, `Electron Forge Config`, or `Capacitor Config`), line count, total entries, security policies, bundle targets, hygiene checks, and static findings.
- Entries table: lists every CSP directive, allowlist permission, bundle target, updater endpoint, signing option, or fuse with scope, value, and finding status.
- Security & Perms view: shows CSP rules, allowlist scopes, `nodeIntegration`, `contextIsolation`, `sandbox`, Electron Fuses, and Capacitor cleartext settings side by side.
- Bundle & Signing view: lists target installers, app identifiers, updater URLs, public keys, notarization, and code-signing settings.
- Hygiene Audit view: flags `csp: null`, `unsafe-eval`/`unsafe-inline`, `allowlist.all: true`, `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`, `asar: false`, plaintext `http://` updaters, `cleartext: true`, and inline signing passwords.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown desktop security and signing audit for one file or a folder, compare two desktop configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Desktop apps spread critical security boundaries, auto-updater endpoints, code-signing identities and OS installer targets across deeply nested JSON, YAML and JS config files. Reading raw manifests makes it easy to miss `csp: null`, `contextIsolation: false` or an `http://` update URL before a release. A local viewer puts security policies, bundle targets and signing checks in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-tauri-electron-config-viewer/](https://vscode.zovo.one/extensions/zovo-tauri-electron-config-viewer/), browse all Open VSX tools at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
