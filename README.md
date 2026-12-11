# `vite-scanner`

Detection-only triage for `Vite` `CVE-2026-140097` (`CVSS 4.0 9.1`, `GHSA-p4f5-76q4-ffq7`), the dev-server remote code execution `Unit 42` caught being exploited live on `10 Dec 2026`.

## `the flaw`

`Vite`'s resolver plugin has two virtual modules, `__vite-browser-external:<suffix>` and `__vite-optional-peer-dep:<suffix>`, that embed the module ID straight from the request URL into generated `JavaScript` without escaping backticks or quotes. One unauthenticated `GET` to a network-exposed dev server breaks out of the template literal, and `Vite` trusts the result as its own code. Two primitives fall out of that:

- **File read:** inject `import '/@fs/<path>'` and the file joins the module graph, so a follow-up `GET /@fs/<path>` that would normally return `403 Restricted` returns the file instead. `.env` files, keys, tokens.
- **Code execution:** `Vite` uses `eval` on the server to extract `import.meta.glob(...)` and `new Worker(...)` arguments. `globalThis.process.getBuiltinModule("node:child_process").execSync(...)` reaches `Node.js` command execution in the dev-server process.

Only dev servers exposed to the network are affected: `--host` or `server.host` set, or a reverse proxy forwarding public traffic at `127.0.0.1:5173`. Static production bundles from `vite build` and the `vite preview` server are not affected.

- Advisory published `10 Nov 2026` (`GHSA-p4f5-76q4-ffq7`), fixes shipped `9 Nov 2026`, `CVE` published `30 Nov 2026`.
- Public proof of concept `30 Nov 2026`. `VulnCheck` canaries recorded exploitation attempts from `1 Dec 2026`.
- `Unit 42` (`Palo Alto Networks`) published live exploitation on `10 Dec 2026`: requests from `185.189.160.75`, a `Rust` loader (`cellbudget.exe`) posing as a battery utility, decrypted in memory to a customised `Havoc Demon` implant beaconing to `verify.windows-upgrade.app/api/v1/pods`.
- Not in `CISA KEV` as of `10 Dec 2026`. `VulnCheck KEV` lists it as exploited.

## `what it does`

Grades a project by the signal that decides the verdict: the exact installed `vite` / `vite-plus` version in a lockfile or in `node_modules`, against the per-line fix table. No payloads, no exploit traffic, no requests to the injection paths. Four modes:

- `--local [dir]` grades every `vite` / `vite-plus` version in `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and `bun.lock`, plus the installed version in `node_modules`, and scans `vite.config.*`, `package.json` scripts, `Dockerfile`s and compose files for network-exposure settings.
- `--url <base>` fingerprints a live dev server with plain `GET`s only: `GET /` for the `/@vite/client` marker, `GET /__vite_ping` as a second chance. The dev server does not disclose its version, so this mode proves exposure and tells you to grade the project locally.
- `--log` / `--log-dir` hunts access logs (plain and `.gz`) for the `Unit 42` indicators: the two virtual-module paths, `getBuiltinModule`, both campaign IPs, the `C2` domain and the `cellbudget` loader name.
- `--inventory-json` grades a whole fleet of projects and URLs from one `JSON` file.

## `the traps`

- `^7.3.0` in `package.json` proves nothing. The range admits both vulnerable and patched builds; only the lockfile pin or the installed version decides. The scanner grades the range as `RANGE` and refuses to call the project clean on it alone.
- `4.5.14` and `5.4.21` are the latest `4.x` / `5.x` releases and both are still vulnerable. Those lines never got a patch; the only fix is an upgrade to `>= 6.4.6`.
- `8.0.5` is not patched. It fixed the older `server.fs.deny` bypass (`CVE-2026-39364`) but this flaw needs `8.1.7`. Same story for `8.2.4` (needs `8.2.5`) and `8.3.6` (needs `8.3.7`).
- `8.1.7` fixes `8.1.x`, not `8.0.x`. Each `8.x` sub-line has its own fix: `8.1.7`, `8.2.5`, `8.3.7`.
- A beta of a fixed version is still vulnerable: `6.4.6-beta.1`, `7.3.8-beta.1` and `8.3.7-beta.1` all grade `VULNERABLE`. The fix is the release.
- `localhost` in `vite.config.ts` does not save you from a proxy. If `nginx` / `Caddy` / `Traefik` forwards public traffic to `127.0.0.1:5173`, the dev server is exposed anyway; the scanner flags `5173` forwarding as an exposure signal.
- `vite-plus` is a separate package with its own fix (`1.5.1`). A patched `vite` next to a vulnerable `vite-plus` still grades `VULNERABLE`.
- `8.4.0-beta.1` is patched for this `CVE` but carries the sibling `CVE-2026-140098` (`6.9`, `safeModulePaths` bypass), fixed in `8.4.0-beta.2`. The scanner flags it as a note.

## `usage`

```bash
# grade this project (lockfiles + installed version + exposure config)
python3 vite_scanner.py --local

# grade one version
python3 vite_scanner.py --version 7.3.1
python3 vite_scanner.py --version vite-plus@1.5.0

# fingerprint a live dev server (plain GETs only, version stays unknown)
python3 vite_scanner.py --url http://192.0.2.10:5173

# hunt access logs for the Unit 42 campaign indicators
python3 vite_scanner.py --log /var/log/nginx/access.log
python3 vite_scanner.py --log-dir /var/log/nginx

# grade a fleet from JSON
python3 vite_scanner.py --inventory-json fleet.json --json

# print the fix table
python3 vite_scanner.py --list
```

Exit codes: `0` clean / not a Vite dev server, `1` vulnerable or exposed, `2` unknown (unparseable version, unreachable host, or a declared range with no lockfile to grade), `3` usage error.

## `fixed versions` (`CVE-2026-140097`)

From the vendor advisory `GHSA-p4f5-76q4-ffq7`, read `11 Dec 2026`, corroborated across the `CVE` record, `NVD` and the `VulnCheck` / `cve-security.com` entries. Fix commits: `4b429101` (`PR #24044`, `resolve.ts` / `esbuildDepPlugin.ts`); `Vite 8` fixed in `Rolldown PR #11585`.

| `vite` line | fixed in |
| --- | --- |
| `4.0.0` – `5.4.21` | no patch on the line, upgrade to `>= 6.4.6` |
| `6.0.0` – `6.4.5` | `6.4.6` |
| `7.0.0` – `7.3.7` | `7.3.8` |
| `8.0.0` – `8.1.6` | `8.1.7` |
| `8.2.0` – `8.2.4` | `8.2.5` |
| `8.3.0` – `8.3.6` | `8.3.7` |
| `>= 8.3.7` | patched |

| `vite-plus` | fixed in |
| --- | --- |
| `< 1.5.1` | `1.5.1` |

`--url` cannot grade a version: a real `Vite 7.3.1` dev server was verified on `11 Dec 2026` to serve `/@vite/client` in its root page and to answer `/__vite_ping` with the `SPA` fallback page, not `pong`, and to disclose no version anywhere in headers or body.

## `indicators` (`Unit 42`, `10 Dec 2026`)

| indicator | role |
| --- | --- |
| `185.189.160.75` | exploitation source, `1/min` `ALIVE` watchdog |
| `167.254.242.39:80` | staging host (`cellbudget.exe`, `80.exe`, `GodPotato`) |
| `verify.windows-upgrade.app/api/v1/pods` | `Havoc Demon` `C2`, `30s` beacon |
| `ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0` | `cellbudget.exe` `SHA-256` |
| `896689365589de4b65c11ceb1519fcc47dea3618b26d60f8e9da062e9306a4f2` | stage-2 shellcode `SHA-256` |
| `__vite-browser-external:` / `__vite-optional-peer-dep:` / `getBuiltinModule` | injection markers in access logs |

If any of these show up in logs for a host that ran an unpatched dev server between `30 Nov` and `10 Dec 2026`, assume the files on that box were readable and rotate anything stored there (`.env` secrets, `SSH` keys, cloud credentials, `npm` tokens) before patching.

## `caveats`

- Score disagreement: the `CNA` (`GitHub_M`) scores this `CVSS 4.0 9.1`; `Tenable` lists `CVSS 3.1 10.0`. The scanner grades the patch, not the score, so the disagreement changes no verdict.
- The advisory is missing from the `GitHub Advisory Database` as of `1 Dec 2026` (`github/advisory-database#12192`), so `Dependabot` never alerted on it; `NVD` carries no `CPE` config yet and the `OSV` record lists `git` commit ranges instead of `npm` versions, which is why lockfile grading by `npm` version is the check that actually works.
- `yarn.lock` parsing covers `v1` and `berry` (`v3`/`v4`) formats. `bun.lockb` is binary and is not parsed; use the text `bun.lock` instead.
- A `vite` version patched for this `CVE` is also past the `CVE-2026-39364` fix (`7.3.2` / `8.0.5`), since the `140097` fixes sit higher on every line.

## `tests`

```bash
python3 -m unittest discover -s tests -v
```

`38` tests: the full fix table per line (including the `4.x`/`5.x` no-fix trap, the `8.0.5` trap, and beta-of-a-fix), `package-lock` / `pnpm` / `yarn` / `bun` parsing, exposure detection (`host: true`, `0.0.0.0`, loopback, `--host` in scripts and `Dockerfile`s, proxy to `5173`), mock-server `--url` probes (including the real `Vite 7.3.1` `SPA`-fallback `/__vite_ping` behaviour), and log hunting on plain and gzipped logs.

## `thanks to`

- The `Vite` maintainers for the advisory, the fix (`PR #24044` / `Rolldown PR #11585`) and the public proof of concept.
- `Palo Alto Networks Unit 42` for the `10 Dec 2026` exploitation report and the campaign indicators.
- `VulnCheck` for the `KEV` listing and canary sightings, and the reporter of `github/advisory-database#12192` for documenting why `Dependabot` stayed silent.

## `disclaimer`

Detection only, for defensive use. This tool grades versions, fingerprints exposure with plain `GET`s and hunts logs. It never sends payloads, never requests an injection path, never completes a login and never writes to the target. Do not point it at systems you do not own or have permission to test. Educational and authorised defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
