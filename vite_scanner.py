#!/usr/bin/env python3
"""vite-scanner: detection-only triage for Vite CVE-2026-140097.

Grades installed `vite` / `vite-plus` versions in lockfiles and installed
packages against the GHSA-p4f5-76q4-ffq7 fix table, flags network-exposed
dev-server configs (`--host` / `server.host` / reverse proxy), fingerprints
a live dev server with plain GETs only, and hunts access logs for the
Unit 42 campaign indicators.

Detection-only: it never requests `/@id/__vite-browser-external:` or any
other injection path, never sends payloads, never completes a login, and
never writes to the target. Standard library only, Python 3.8+.
"""

import argparse
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.request

VERSION = "1.0.0"
CVE = "CVE-2026-140097"
GHSA = "GHSA-p4f5-76q4-ffq7"

# (lower bound inclusive, upper bound exclusive, fixed version or None)
# None on a band means that band is already patched.
VITE_RANGES = [
    ((6, 0, 0), (6, 4, 6), (6, 4, 6)),
    ((6, 4, 6), (7, 0, 0), None),  # patched band, fixed is None on purpose
    ((7, 0, 0), (7, 3, 8), (7, 3, 8)),
    ((7, 3, 8), (8, 0, 0), None),
    ((8, 0, 0), (8, 1, 7), (8, 1, 7)),
    ((8, 1, 7), (8, 2, 0), None),
    ((8, 2, 0), (8, 2, 5), (8, 2, 5)),
    ((8, 2, 5), (8, 3, 0), None),
    ((8, 3, 0), (8, 3, 7), (8, 3, 7)),
]
VITE_PLUS_FIXED = (1, 5, 1)
MIN_AFFECTED = (4, 0, 0)
UPGRADE_TARGET = "6.4.6"

# Unit 42 campaign indicators (Dec 10 2026 report) + advisory PoC markers.
LOG_PATTERNS = [
    ("__vite-browser-external:", re.compile(r"__vite-browser-external:")),
    ("__vite-optional-peer-dep:", re.compile(r"__vite-optional-peer-dep:")),
    ("getBuiltinModule", re.compile(r"getBuiltinModule")),
    ("attacker-ip-185.189.160.75", re.compile(r"185\.189\.160\.75")),
    ("staging-ip-167.254.242.39", re.compile(r"167\.254\.242\.39")),
    ("c2-verify.windows-upgrade.app", re.compile(r"verify\.windows-upgrade\.app")),
    ("cellbudget-loader", re.compile(r"cellbudget", re.I)),
]

# Sibling flaw on the 8.4 beta line: CVE-2026-140098 (6.9), fixed 8.4.0-beta.2.
SIBLING_BETA = (8, 4, 0, "beta", 1)

EXIT_CLEAN = 0
EXIT_VULNERABLE = 1
EXIT_UNKNOWN = 2
EXIT_USAGE = 3


def parse_version(raw):
    """Parse a version string into (tuple, prerelease) or None.

    Accepts `7.3.8`, `v7.3.8`, `^7.3.0`, `>=7.3.8`, `npm:vite@7.3.8`,
    `7.3.8-beta.1`. Rejects `*`, `latest`, `workspace:*`, bare ranges.
    """
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s in ("*", "latest"):
        return None
    if s.startswith("workspace:") or s.startswith("npm:"):
        # npm:vite@7.3.8 -> keep the part after the last @
        if s.startswith("npm:"):
            s = s.rsplit("@", 1)[-1]
        else:
            return None
    s = s.lstrip("vV")
    s = re.sub(r"^[~^>=< ]+", "", s)
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?", s)
    if not m:
        return None
    nums = tuple(int(x) for x in m.groups()[:3])
    pre = m.group(4)
    return (nums, pre)


def _ver_str(t):
    return ".".join(str(x) for x in t)


def _is_prerelease(parsed):
    return parsed[1] is not None


def _base_tuple(parsed):
    return parsed[0]


def grade_vite(raw):
    """Grade one `vite` version string.

    Returns dict with verdict: VULNERABLE | PATCHED | NOT-AFFECTED | UNKNOWN.
    """
    parsed = parse_version(raw)
    if parsed is None:
        return {"package": "vite", "version": raw, "verdict": "UNKNOWN",
                "fixed": None, "note": "could not parse version"}
    nums, pre = parsed
    if nums < MIN_AFFECTED:
        return {"package": "vite", "version": raw, "verdict": "NOT-AFFECTED",
                "fixed": None,
                "note": "predates 4.0.0, before the vulnerable virtual-module code"}
    if nums < (6, 0, 0):
        # 4.x and 5.x never got a patch: the latest releases (4.5.14, 5.4.21)
        # are still vulnerable. The only fix is an upgrade to >= 6.4.6.
        return {"package": "vite", "version": raw, "verdict": "VULNERABLE",
                "fixed": None,
                "note": "no patch on 4.x/5.x; upgrade to >= 6.4.6"}
    # A prerelease of a fixed version is still vulnerable (fix is the release).
    for low, high, fixed in VITE_RANGES:
        if low <= nums < high:
            if fixed is None:
                if pre is not None and nums == low:
                    # e.g. 6.4.6-beta.1: the beta predates the 6.4.6 release.
                    return {"package": "vite", "version": raw, "verdict": "VULNERABLE",
                            "fixed": _ver_str(low), "note": None}
                note = None
                if nums == (8, 4, 0) and pre == "beta.1":
                    note = ("also affected by sibling CVE-2026-140098 "
                            "(safeModulePaths bypass), fixed in 8.4.0-beta.2")
                return {"package": "vite", "version": raw, "verdict": "PATCHED",
                        "fixed": None, "note": note}
            return {"package": "vite", "version": raw, "verdict": "VULNERABLE",
                    "fixed": _ver_str(fixed),
                    "note": None}
    # Above every vulnerable band (>= 8.3.7, or >= 6.4.6-style patched bands
    # already handled above). Anything >= 8.3.7 is patched for this CVE.
    if nums >= (8, 3, 7):
        if pre is not None and nums == (8, 3, 7):
            return {"package": "vite", "version": raw, "verdict": "VULNERABLE",
                    "fixed": "8.3.7", "note": None}
        note = None
        if nums == (8, 4, 0) and pre == "beta.1":
            note = ("also affected by sibling CVE-2026-140098 "
                    "(safeModulePaths bypass), fixed in 8.4.0-beta.2")
        return {"package": "vite", "version": raw, "verdict": "PATCHED",
                "fixed": None, "note": note}
    return {"package": "vite", "version": raw, "verdict": "UNKNOWN",
            "fixed": None, "note": "version falls outside the known fix table"}


def grade_vite_plus(raw):
    """Grade one `vite-plus` version string."""
    parsed = parse_version(raw)
    if parsed is None:
        return {"package": "vite-plus", "version": raw, "verdict": "UNKNOWN",
                "fixed": None, "note": "could not parse version"}
    nums, pre = parsed
    if nums < VITE_PLUS_FIXED or (nums == VITE_PLUS_FIXED and pre is not None):
        return {"package": "vite-plus", "version": raw, "verdict": "VULNERABLE",
                "fixed": _ver_str(VITE_PLUS_FIXED), "note": None}
    return {"package": "vite-plus", "version": raw, "verdict": "PATCHED",
            "fixed": None, "note": None}


def grade_package(package, raw):
    if package == "vite-plus":
        return grade_vite_plus(raw)
    return grade_vite(raw)


# ---------------------------------------------------------------- lockfiles

def _collect_lockfile_versions(path):
    """Return list of (package, version, source) found in one lockfile."""
    found = []
    name = os.path.basename(path)
    try:
        if name == "package-lock.json":
            with open(path, encoding="utf-8", errors="ignore") as fh:
                data = json.load(fh)
            for key, meta in (data.get("packages") or {}).items():
                if not isinstance(meta, dict) or "version" not in meta:
                    continue
                for pkg in ("vite", "vite-plus"):
                    if key == "node_modules/%s" % pkg or \
                            key.endswith("/node_modules/%s" % pkg):
                        found.append((pkg, meta["version"], path))
            for pkg, meta in (data.get("dependencies") or {}).items():
                if pkg in ("vite", "vite-plus") and isinstance(meta, dict) \
                        and "version" in meta:
                    found.append((pkg, meta["version"], path))
        elif name in ("pnpm-lock.yaml", "bun.lock"):
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
            for pkg in ("vite-plus", "vite"):
                for ver in sorted(set(re.findall(
                        r"(?:^|[\s/'\"])%s@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
                        % re.escape(pkg), text, re.M))):
                    found.append((pkg, ver, path))
        elif name == "yarn.lock":
            with open(path, encoding="utf-8", errors="ignore") as fh:
                lines = fh.read().splitlines()
            # yarn v1: `vite@^7.0.0:` block, `  version "7.3.1"` inside it.
            # yarn v3/v4 berry: `vite@npm:7.3.5:` with `  version: 7.3.5`.
            current = None
            for line in lines:
                m = re.match(r'^"?[^"\n]*\b(vite-plus|vite)@[^"\n]*"?:\s*$', line)
                if m:
                    current = m.group(1)
                    continue
                if current:
                    vm = re.match(
                        r'^\s+version:?\s+["\']?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["\']?\s*$',
                        line)
                    if vm:
                        found.append((current, vm.group(1), path))
                        current = None
                    elif line and not line.startswith((" ", "\t")):
                        current = None
    except (OSError, ValueError, json.JSONDecodeError):
        pass
    return found


def _installed_version(root, package):
    """Version from node_modules/<package>/package.json, if installed."""
    path = os.path.join(root, "node_modules", package, "package.json")
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return json.load(fh).get("version")
    except (OSError, ValueError):
        return None


def _declared_ranges(root):
    """Declared vite ranges from the project package.json (informational)."""
    path = os.path.join(root, "package.json")
    out = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return out
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for pkg, spec in (data.get(section) or {}).items():
            if pkg in ("vite", "vite-plus"):
                out.append((pkg, str(spec), section))
    return out


# ---------------------------------------------------------------- exposure

HOST_EXPOSED_RE = re.compile(
    r"host\s*:\s*(?:true|['\"]0\.0\.0\.0['\"]|['\"][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}['\"])"
)
HOST_LOCAL_RE = re.compile(
    r"host\s*:\s*['\"](?:localhost|127\.0\.0\.1|::1)['\"]"
)
HOST_FLAG_RE = re.compile(r"--host\b[\"',\s=]*([^\s\"',\]\}]+)?")


def _scan_text_for_exposure(text, source):
    """Return list of (source, kind, detail) exposure signals in one blob.

    kind is "exposed" or "localhost"; the caller decides the verdict from
    kinds, never from substring matches on the detail text.
    """
    signals = []
    if HOST_EXPOSED_RE.search(text):
        signals.append((source, "exposed",
                        "server.host is non-loopback (0.0.0.0 / true / hostname)"))
    elif HOST_LOCAL_RE.search(text):
        signals.append((source, "localhost", "server.host is loopback-only"))
    for m in HOST_FLAG_RE.finditer(text):
        val = (m.group(1) or "").strip("\"'")
        if val in ("127.0.0.1", "localhost", "::1"):
            signals.append((source, "localhost", "--host %s (loopback)" % val))
        else:
            signals.append((source, "exposed",
                            "--host flag present (%s)" % (val or "no value = 0.0.0.0")))
    return signals


def scan_exposure(root):
    """Scan a project tree for dev-server network-exposure signals.

    Returns (exposure, signals) where exposure is EXPOSED | LOCALHOST-ONLY |
    UNKNOWN. A reverse proxy forwarding to port 5173 counts as exposure
    only when it forwards to a dev server; reported as a signal either way.
    """
    signals = []
    proxy_hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in ("node_modules", ".git", "dist", "build")]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            try:
                if fn.startswith("vite.config."):
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        signals += _scan_text_for_exposure(fh.read(), rel)
                elif fn == "package.json":
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        data = json.load(fh)
                    for script in (data.get("scripts") or {}).values():
                        signals += _scan_text_for_exposure(str(script), "%s script" % rel)
                elif fn in ("Dockerfile",) or fn.startswith("Dockerfile.") \
                        or fn.startswith("docker-compose") or fn.startswith("compose"):
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        signals += _scan_text_for_exposure(fh.read(), rel)
                elif fn in ("nginx.conf", "Caddyfile") or fn.endswith(".conf"):
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                    if "5173" in text:
                        proxy_hits.append(rel)
            except (OSError, ValueError):
                continue
    exposed = any(kind == "exposed" for _, kind, _ in signals)
    localhost_only = any(kind == "localhost" for _, kind, _ in signals)
    if exposed:
        exposure = "EXPOSED"
    elif localhost_only and not proxy_hits:
        exposure = "LOCALHOST-ONLY"
    elif proxy_hits:
        exposure = "EXPOSED"
        signals.append((", ".join(proxy_hits), "exposed",
                        "reverse proxy forwards to Vite dev port 5173"))
    else:
        exposure = "UNKNOWN"
    return exposure, signals


# ---------------------------------------------------------------- local scan

def scan_project(root):
    """Grade every vite/vite-plus version found under one project dir."""
    findings = []
    seen = set()
    lockfiles = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in ("node_modules", ".git", "dist", "build")]
        for fn in filenames:
            if fn in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                      "bun.lock"):
                lockfiles.append(os.path.join(dirpath, fn))
    for lf in sorted(lockfiles):
        for pkg, ver, src in _collect_lockfile_versions(lf):
            key = (pkg, ver, src)
            if key in seen:
                continue
            seen.add(key)
            f = grade_package(pkg, ver)
            f["source"] = os.path.relpath(src, root)
            f["kind"] = "lockfile"
            findings.append(f)
    for pkg in ("vite", "vite-plus"):
        ver = _installed_version(root, pkg)
        if ver:
            key = (pkg, ver, "node_modules")
            if key not in seen:
                seen.add(key)
                f = grade_package(pkg, ver)
                f["source"] = "node_modules/%s/package.json" % pkg
                f["kind"] = "installed"
                findings.append(f)
    for pkg, spec, section in _declared_ranges(root):
        f = {"package": pkg, "version": spec, "verdict": "RANGE",
             "fixed": None,
             "note": ("declared range in %s; only the lockfile / installed "
                      "version decides the verdict" % section),
             "source": "package.json (%s)" % section, "kind": "declared-range"}
        findings.append(f)
    exposure, signals = scan_exposure(root)
    return findings, exposure, signals


# ---------------------------------------------------------------- remote

def probe_url(base):
    """Plain-GET fingerprint of a Vite dev server. No payloads, no injection.

    GET / looks for the `/@vite/client` script tag Vite injects into served
    pages; GET /__vite_ping (the client's HMR heartbeat) is a second chance
    for servers whose root page carries no marker. On a real Vite 7.3.1
    dev server, `/__vite_ping` returns the SPA fallback page rather than
    `pong`, so the probe accepts either `pong` or a body carrying the
    `/@vite/client` marker. Neither request carries a version, and Vite
    does not disclose one, so the version verdict is always UNKNOWN here.
    """
    base = base.rstrip("/")
    result = {"url": base, "verdict": "UNKNOWN", "version": None,
              "evidence": []}
    headers = {"User-Agent": "vite-scanner/%s (detection-only)" % VERSION}
    try:
        req = urllib.request.Request(base + "/", headers=headers)
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read(200000).decode("utf-8", "ignore")
            status = resp.status
    except urllib.error.HTTPError as e:
        status, body = e.code, ""
        try:
            body = e.read(200000).decode("utf-8", "ignore")
        except Exception:
            body = ""
    except Exception as exc:
        result["verdict"] = "UNREACHABLE"
        result["evidence"].append("GET / failed: %s" % exc)
        return result
    if "/@vite/client" in body:
        result["verdict"] = "VITE-DEV-SERVER"
        result["evidence"].append("GET / (%d) serves /@vite/client" % status)
    else:
        try:
            req = urllib.request.Request(base + "/__vite_ping", headers=headers)
            with urllib.request.urlopen(req, timeout=8) as resp:
                ping = resp.read(200000).decode("utf-8", "ignore")
            if ping.strip() == "pong" or "/@vite/client" in ping:
                result["verdict"] = "VITE-DEV-SERVER"
                result["evidence"].append(
                    "GET /__vite_ping confirms a Vite dev server")
        except Exception:
            pass
    if result["verdict"] == "UNKNOWN":
        result["verdict"] = "NOT-A-VITE-DEV-SERVER"
        result["evidence"].append("GET / (%d) shows no Vite dev-server marker" % status)
    result["evidence"].append(
        "dev server does not disclose its version; grade the project locally")
    return result


# ---------------------------------------------------------------- log hunt

def hunt_log(path):
    """Count Unit 42 / PoC indicators in one log file (plain or .gz)."""
    counts = {name: 0 for name, _ in LOG_PATTERNS}
    samples = {name: [] for name, _ in LOG_PATTERNS}
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.rstrip("\n")
                for name, pat in LOG_PATTERNS:
                    if pat.search(line):
                        counts[name] += 1
                        if len(samples[name]) < 5:
                            samples[name].append(line[:300])
    except OSError as exc:
        return {"log": path, "error": str(exc), "counts": counts, "samples": samples}
    return {"log": path, "counts": counts, "samples": samples}


def hunt_log_dir(directory):
    out = []
    for dirpath, dirnames, filenames in os.walk(directory):
        for fn in sorted(filenames):
            if fn.endswith((".log", ".log.gz", ".txt")) or "access" in fn:
                out.append(hunt_log(os.path.join(dirpath, fn)))
    return out


# ---------------------------------------------------------------- output

def overall_verdict(findings, exposure=None):
    if any(f["verdict"] == "VULNERABLE" for f in findings):
        if exposure == "EXPOSED":
            return "VULNERABLE-AND-EXPOSED"
        return "VULNERABLE"
    if any(f["verdict"] in ("PATCHED", "NOT-AFFECTED") for f in findings):
        return "CLEAN"
    if any(f["verdict"] in ("UNKNOWN", "RANGE") for f in findings):
        # A declared range alone never decides anything: the lockfile or the
        # installed version has to be graded before calling it clean.
        return "UNKNOWN"
    return "CLEAN"


def print_findings(findings, exposure=None, signals=None, as_json=False):
    if as_json:
        print(json.dumps({
            "tool": "vite-scanner", "version": VERSION, "cve": CVE,
            "ghsa": GHSA, "exposure": exposure,
            "exposure_signals": [{"source": s, "kind": k, "detail": d}
                                 for s, k, d in (signals or [])],
            "findings": findings,
            "verdict": overall_verdict(findings, exposure),
        }, indent=2))
        return
    for f in findings:
        line = "[%s] %s %s" % (f["verdict"], f["package"], f["version"])
        if f.get("source"):
            line += "  (%s, %s)" % (f["kind"], f["source"])
        if f.get("fixed"):
            line += "  -> patch: %s" % f["fixed"]
        if f.get("note"):
            line += "  -- %s" % f["note"]
        print(line)
    if exposure is not None:
        print("exposure: %s" % exposure)
        for src, kind, detail in (signals or []):
            print("  - %s: %s" % (src, detail))
    print("verdict: %s" % overall_verdict(findings, exposure))


def print_fix_table():
    print("vite (CVE-2026-140097, GHSA-p4f5-76q4-ffq7):")
    print("  4.0.0 - 5.4.21  VULNERABLE  (no patch on 4.x/5.x; upgrade to >= 6.4.6)")
    print("  6.0.0 - 6.4.5   VULNERABLE  -> 6.4.6")
    print("  6.4.6 - 6.9.x   PATCHED")
    print("  7.0.0 - 7.3.7   VULNERABLE  -> 7.3.8")
    print("  7.3.8 - 7.9.x   PATCHED")
    print("  8.0.0 - 8.1.6   VULNERABLE  -> 8.1.7")
    print("  8.1.7 - 8.1.x   PATCHED")
    print("  8.2.0 - 8.2.4   VULNERABLE  -> 8.2.5")
    print("  8.2.5 - 8.2.x   PATCHED")
    print("  8.3.0 - 8.3.6   VULNERABLE  -> 8.3.7")
    print("  >= 8.3.7        PATCHED")
    print("vite-plus:")
    print("  < 1.5.1         VULNERABLE  -> 1.5.1")
    print("  >= 1.5.1        PATCHED")
    print("  < 4.0.0         NOT-AFFECTED (predates the vulnerable code)")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="vite_scanner.py",
        description="Detection-only triage for Vite %s (%s). "
                    "Never sends payloads." % (CVE, GHSA))
    ap.add_argument("--local", nargs="?", const=".", metavar="DIR",
                    help="grade a project dir (default: current dir)")
    ap.add_argument("--version", metavar="SPEC",
                    help="grade one version, e.g. 7.3.8 or vite-plus@1.5.0")
    ap.add_argument("--url", metavar="BASE",
                    help="fingerprint a live dev server with plain GETs only")
    ap.add_argument("--log", metavar="FILE", help="hunt one access log for IOCs")
    ap.add_argument("--log-dir", metavar="DIR", help="hunt every log under DIR")
    ap.add_argument("--inventory-json", metavar="FILE",
                    help="grade a fleet: [{\"name\":..,\"path\":..} or {\"name\":..,\"url\":..}]")
    ap.add_argument("--list", action="store_true", help="print the fix table")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    if args.list:
        print_fix_table()
        return EXIT_CLEAN

    if args.version:
        spec = args.version
        pkg = "vite-plus" if spec.startswith("vite-plus@") else "vite"
        raw = spec.split("@", 1)[1] if "@" in spec and pkg == "vite-plus" \
            else spec.split("@", 1)[-1] if spec.startswith("vite@") else spec
        f = grade_package(pkg, raw)
        print_findings([f], as_json=args.json)
        return EXIT_VULNERABLE if f["verdict"] == "VULNERABLE" else \
            EXIT_UNKNOWN if f["verdict"] == "UNKNOWN" else EXIT_CLEAN

    if args.url:
        r = probe_url(args.url)
        if args.json:
            print(json.dumps({"tool": "vite-scanner", "version": VERSION,
                              "cve": CVE, "ghsa": GHSA, "probe": r}, indent=2))
        else:
            print("[%s] %s" % (r["verdict"], r["url"]))
            for ev in r["evidence"]:
                print("  - %s" % ev)
        if r["verdict"] == "VITE-DEV-SERVER":
            return EXIT_VULNERABLE
        if r["verdict"] == "UNREACHABLE":
            return EXIT_UNKNOWN
        return EXIT_CLEAN

    if args.log or args.log_dir:
        results = [hunt_log(args.log)] if args.log else hunt_log_dir(args.log_dir)
        total = sum(sum(r["counts"].values()) for r in results)
        if args.json:
            print(json.dumps({"tool": "vite-scanner", "version": VERSION,
                              "cve": CVE, "ghsa": GHSA,
                              "total_indicator_hits": total,
                              "logs": results}, indent=2))
        else:
            for r in results:
                print("%s:" % r["log"])
                if r.get("error"):
                    print("  error: %s" % r["error"])
                    continue
                for name, count in r["counts"].items():
                    if count:
                        print("  %s: %d hit(s)" % (name, count))
                        for s in r["samples"][name]:
                            print("    %s" % s)
                if not any(r["counts"].values()):
                    print("  no indicators found")
            print("total indicator hits: %d" % total)
        return EXIT_VULNERABLE if total else EXIT_CLEAN

    if args.inventory_json:
        try:
            with open(args.inventory_json, encoding="utf-8") as fh:
                items = json.load(fh)
        except (OSError, ValueError) as exc:
            print("error reading inventory: %s" % exc, file=sys.stderr)
            return EXIT_USAGE
        all_findings = []
        worst = EXIT_CLEAN
        for item in items:
            name = item.get("name", "?")
            if "path" in item:
                findings, exposure, signals = scan_project(item["path"])
                v = overall_verdict(findings, exposure)
                print("== %s (path %s): %s" % (name, item["path"], v))
                print_findings(findings, exposure, signals, as_json=False)
                all_findings += findings
            elif "url" in item:
                r = probe_url(item["url"])
                print("== %s (url %s): %s" % (name, item["url"], r["verdict"]))
                for ev in r["evidence"]:
                    print("  - %s" % ev)
                if r["verdict"] == "VITE-DEV-SERVER":
                    worst = EXIT_VULNERABLE
                continue
            if any(f["verdict"] == "VULNERABLE" for f in findings):
                worst = EXIT_VULNERABLE
            elif worst == EXIT_CLEAN and \
                    any(f["verdict"] == "UNKNOWN" for f in findings):
                worst = EXIT_UNKNOWN
        if args.json:
            print(json.dumps({"tool": "vite-scanner", "version": VERSION,
                              "cve": CVE, "ghsa": GHSA,
                              "findings": all_findings}, indent=2))
        return worst

    if args.local is not None:
        findings, exposure, signals = scan_project(args.local)
        print_findings(findings, exposure, signals, as_json=args.json)
        v = overall_verdict(findings, exposure)
        if v in ("VULNERABLE", "VULNERABLE-AND-EXPOSED"):
            return EXIT_VULNERABLE
        if v == "UNKNOWN":
            return EXIT_UNKNOWN
        return EXIT_CLEAN

    ap.print_help()
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
