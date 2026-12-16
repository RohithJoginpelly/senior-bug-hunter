#!/usr/bin/env python3
"""
recon.py — all-in-one reconnaissance for AUTHORIZED security testing.

A safe, stdlib-first recon tool for bug hunters, SOC analysts, and home-lab work.
It maps a target's attack surface so a human can decide what to test. It does NOT
exploit, send attack payloads, brute-force, or perform denial-of-service.

  Subcommands:
    web    HTTP(S) headers, security-header analysis, tech fingerprint, robots/sitemap
    net    TCP connect scan of common ports (service discovery)
    tls    TLS certificate and protocol posture
    dns    A / AAAA / MX / TXT / NS records
    cloud  Public S3-style bucket exposure check
    all    web + net + tls + dns for a single host

Only run this against systems you own or are explicitly authorized to test.

Author: starter tool shipped with the 'senior-bug-hunter' skill.
License: MIT. Use responsibly and legally.
"""

import argparse
import concurrent.futures
import json
import os
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import urllib.request
    import urllib.error
    _HAVE_URLLIB = True
except Exception:  # pragma: no cover
    _HAVE_URLLIB = False

# dnspython is optional; A/AAAA work without it via the stdlib resolver.
try:
    import dns.resolver  # type: ignore
    _HAVE_DNSPYTHON = True
except Exception:
    _HAVE_DNSPYTHON = False


# --------------------------------------------------------------------------- #
# Authorization gate
# --------------------------------------------------------------------------- #

BANNER = r"""
  ____  ___  ___ ___  _ __
 |  _ \| __|/ __/ _ \| '_ \     recon.py  —  authorized reconnaissance only
 | |_) | _|| (_| (_) | | | |    maps attack surface; does not exploit
 |  _ <|___|\___\___/|_| |_|
 |_| \_\                        * use only on targets you are allowed to test *
"""

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS — forces HTTPS; absence allows downgrade/MITM.",
    "content-security-policy": "CSP — primary defense against XSS/data injection.",
    "x-frame-options": "Clickjacking protection (legacy; CSP frame-ancestors preferred).",
    "x-content-type-options": "Stops MIME-sniffing; should be 'nosniff'.",
    "referrer-policy": "Controls Referer leakage to other origins.",
    "permissions-policy": "Restricts powerful browser features (camera, geolocation, ...).",
}

INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]

# A small, well-known top-ports list. TCP connect only, never SYN/stealth.
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3000: "dev-http", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 5601: "kibana", 5900: "vnc", 5985: "winrm", 6379: "redis",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9200: "elasticsearch",
    9300: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

# Light, well-known paths. Only probed when --probe-paths is explicitly set.
COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/.git/HEAD", "/.env", "/admin", "/login", "/server-status", "/phpinfo.php",
]

DEFAULT_TIMEOUT = 5
USER_AGENT = "recon.py/1.0 (authorized security testing)"


def require_authorization(args) -> None:
    """Refuse to run until the operator confirms authorization."""
    if getattr(args, "authorized", False):
        return
    sys.stderr.write(BANNER + "\n")
    sys.stderr.write(
        "You must be authorized to test the target.\n"
        "Pass --authorized to assert you have permission, or type YES to continue.\n> "
    )
    sys.stderr.flush()
    try:
        answer = input().strip()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer != "YES":
        sys.stderr.write("Authorization not confirmed. Exiting.\n")
        sys.exit(2)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def normalize_url(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        return "https://" + target
    return target


def host_from_target(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]


def http_fetch(url: str, timeout: int = DEFAULT_TIMEOUT, method: str = "GET"):
    """Fetch a URL with the stdlib. Returns (status, headers_dict, body_bytes) or raises."""
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(65536) if method == "GET" else b""
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in (e.headers or {}).items()}
        return e.code, headers, b""


# --------------------------------------------------------------------------- #
# web
# --------------------------------------------------------------------------- #

def scan_web(target: str, probe_paths: bool = False, timeout: int = DEFAULT_TIMEOUT) -> dict:
    url = normalize_url(target)
    out = {"target": url, "reachable": False, "findings": []}
    if not _HAVE_URLLIB:
        out["error"] = "urllib unavailable"
        return out

    try:
        status, headers, body = http_fetch(url, timeout=timeout)
    except Exception as e:
        # Fall back to http:// if https:// failed to connect.
        if url.startswith("https://"):
            try:
                url = "http://" + url[len("https://"):]
                status, headers, body = http_fetch(url, timeout=timeout)
            except Exception as e2:
                out["error"] = f"{type(e).__name__}: {e} / fallback: {e2}"
                return out
        else:
            out["error"] = f"{type(e).__name__}: {e}"
            return out

    out["reachable"] = True
    out["final_url"] = url
    out["status"] = status
    out["server"] = headers.get("server")

    # Title (cheap parse, no external deps)
    title = None
    try:
        text = body.decode("utf-8", "ignore")
        lo = text.lower()
        if "<title>" in lo:
            start = lo.index("<title>") + 7
            end = lo.index("</title>", start)
            title = text[start:end].strip()[:120]
    except Exception:
        pass
    out["title"] = title

    # Missing security headers
    missing = [h for h in SECURITY_HEADERS if h not in headers]
    for h in missing:
        out["findings"].append({
            "type": "missing-security-header", "severity": "low",
            "detail": f"{h} not set — {SECURITY_HEADERS[h]}",
        })

    # Information-disclosure headers
    for h in INFO_LEAK_HEADERS:
        if h in headers:
            out["findings"].append({
                "type": "info-disclosure-header", "severity": "info",
                "detail": f"{h}: {headers[h]}",
            })

    # Cookie flags
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        lc = set_cookie.lower()
        for flag, note in (("secure", "no Secure flag"),
                           ("httponly", "no HttpOnly flag"),
                           ("samesite", "no SameSite attribute")):
            if flag not in lc:
                out["findings"].append({
                    "type": "cookie-flag", "severity": "low",
                    "detail": f"Set-Cookie: {note}",
                })

    # Tech fingerprint (very light)
    tech = []
    if headers.get("server"):
        tech.append(headers["server"])
    if headers.get("x-powered-by"):
        tech.append(headers["x-powered-by"])
    if "x-generator" in headers:
        tech.append(headers["x-generator"])
    out["tech"] = tech

    # robots.txt / sitemap.xml presence
    base = f"{urlparse(url).scheme}://{urlparse(url).hostname}"
    for path in ("/robots.txt", "/sitemap.xml"):
        try:
            s, _, _ = http_fetch(base + path, timeout=timeout)
            if s == 200:
                out["findings"].append({
                    "type": "discovery", "severity": "info",
                    "detail": f"{path} present",
                })
        except Exception:
            pass

    # Optional, explicit, limited path probing
    if probe_paths:
        found = []
        for path in COMMON_PATHS:
            try:
                s, _, _ = http_fetch(base + path, timeout=timeout)
                if s in (200, 301, 302, 401, 403):
                    found.append({"path": path, "status": s})
            except Exception:
                pass
        if found:
            out["probed_paths"] = found
            for f in found:
                sev = "medium" if f["path"] in ("/.git/HEAD", "/.env", "/phpinfo.php") else "info"
                out["findings"].append({
                    "type": "path-probe", "severity": sev,
                    "detail": f"{f['path']} → HTTP {f['status']}",
                })

    return out


# --------------------------------------------------------------------------- #
# net
# --------------------------------------------------------------------------- #

def _check_port(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def scan_net(target: str, ports=None, timeout: float = 2.0, workers: int = 50) -> dict:
    host = host_from_target(target)
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        return {"target": host, "error": f"resolve failed: {e}"}

    ports = ports or sorted(COMMON_PORTS)
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_check_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            p = futures[fut]
            if fut.result():
                open_ports.append(p)

    open_ports.sort()
    return {
        "target": host, "resolved_ip": ip,
        "ports_scanned": len(ports),
        "open_ports": [{"port": p, "service": COMMON_PORTS.get(p, "unknown")} for p in open_ports],
    }


# --------------------------------------------------------------------------- #
# tls
# --------------------------------------------------------------------------- #

def scan_tls(target: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> dict:
    host = host_from_target(target)
    out = {"target": host, "port": port, "findings": []}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                out["protocol"] = ssock.version()
                out["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out

    # Certificate detail
    if cert:
        out["issuer"] = dict(x[0] for x in cert.get("issuer", []))
        out["subject"] = dict(x[0] for x in cert.get("subject", []))
        not_after = cert.get("notAfter")
        out["not_after"] = not_after
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        out["sans"] = sans
        if not_after:
            try:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                out["days_to_expiry"] = days
                if days < 0:
                    out["findings"].append({"type": "tls", "severity": "high",
                                             "detail": "certificate EXPIRED"})
                elif days < 30:
                    out["findings"].append({"type": "tls", "severity": "medium",
                                             "detail": f"certificate expires in {days} days"})
            except Exception:
                pass

    # Weak protocol flag
    proto = out.get("protocol", "")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        out["findings"].append({"type": "tls", "severity": "medium",
                                 "detail": f"weak/outdated protocol negotiated: {proto}"})
    return out


# --------------------------------------------------------------------------- #
# dns
# --------------------------------------------------------------------------- #

def scan_dns(target: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    host = host_from_target(target)
    out = {"target": host, "records": {}}

    # A / AAAA always available via the stdlib resolver
    try:
        infos = socket.getaddrinfo(host, None)
        a = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
        aaaa = sorted({i[4][0] for i in infos if ":" in i[4][0]})
        out["records"]["A"] = a
        out["records"]["AAAA"] = aaaa
    except Exception as e:
        out["records"]["A"] = []
        out["error_a"] = str(e)

    if _HAVE_DNSPYTHON:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        for rtype in ("MX", "TXT", "NS", "CNAME", "SOA"):
            try:
                answers = resolver.resolve(host, rtype)
                out["records"][rtype] = [r.to_text() for r in answers]
            except Exception:
                out["records"][rtype] = []
    else:
        out["note"] = "MX/TXT/NS need dnspython — `pip install dnspython` to enable them."
    return out


# --------------------------------------------------------------------------- #
# cloud (public bucket exposure)
# --------------------------------------------------------------------------- #

def scan_cloud(bucket: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Check whether an S3-style bucket name is publicly readable/listable."""
    out = {"bucket": bucket, "checks": []}
    if not _HAVE_URLLIB:
        out["error"] = "urllib unavailable"
        return out

    endpoints = [
        f"https://{bucket}.s3.amazonaws.com/",
        f"https://storage.googleapis.com/{bucket}/",
        f"https://{bucket}.blob.core.windows.net/",
    ]
    for ep in endpoints:
        entry = {"endpoint": ep}
        try:
            status, headers, body = http_fetch(ep, timeout=timeout)
            entry["status"] = status
            text = body.decode("utf-8", "ignore")
            if status == 200 and ("<ListBucketResult" in text or "<EnumerationResults" in text):
                entry["result"] = "PUBLIC — bucket is listable"
                entry["severity"] = "high"
            elif status == 200:
                entry["result"] = "readable (200) — inspect contents"
                entry["severity"] = "medium"
            elif status in (401, 403):
                entry["result"] = "exists but access denied (good)"
                entry["severity"] = "info"
            elif status == 404:
                entry["result"] = "not found at this provider"
                entry["severity"] = "info"
            else:
                entry["result"] = f"HTTP {status}"
                entry["severity"] = "info"
        except Exception as e:
            entry["result"] = f"no response: {type(e).__name__}"
            entry["severity"] = "info"
        out["checks"].append(entry)
    return out


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def emit(result: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, indent=2, default=str))
        return
    print(json.dumps(result, indent=2, default=str))  # readable default; findings are structured


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="All-in-one recon for AUTHORIZED security testing. Maps attack surface; does not exploit.",
        epilog="Only run against systems you own or are explicitly authorized to test.",
    )
    p.add_argument("--authorized", action="store_true",
                   help="assert you are authorized to test the target (skips the prompt)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="network timeout (s)")
    sub = p.add_subparsers(dest="cmd", required=True)

    w = sub.add_parser("web", help="HTTP headers, security headers, tech fingerprint")
    w.add_argument("target")
    w.add_argument("--probe-paths", action="store_true",
                   help="also probe a small list of well-known paths (more active)")

    n = sub.add_parser("net", help="TCP connect scan of common ports")
    n.add_argument("target")
    n.add_argument("--ports", help="comma-separated ports, e.g. 22,80,443 (default: common set)")

    t = sub.add_parser("tls", help="TLS certificate and protocol posture")
    t.add_argument("target")
    t.add_argument("--port", type=int, default=443)

    d = sub.add_parser("dns", help="A/AAAA/MX/TXT/NS records")
    d.add_argument("target")

    c = sub.add_parser("cloud", help="public S3-style bucket exposure check")
    c.add_argument("bucket", help="bucket name to test")

    a = sub.add_parser("all", help="web + net + tls + dns for one host")
    a.add_argument("target")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    require_authorization(args)

    if args.cmd == "web":
        emit(scan_web(args.target, probe_paths=args.probe_paths, timeout=args.timeout), args.json)
    elif args.cmd == "net":
        ports = None
        if args.ports:
            ports = [int(x) for x in args.ports.split(",") if x.strip().isdigit()]
        emit(scan_net(args.target, ports=ports, timeout=min(args.timeout, 3)), args.json)
    elif args.cmd == "tls":
        emit(scan_tls(args.target, port=args.port, timeout=args.timeout), args.json)
    elif args.cmd == "dns":
        emit(scan_dns(args.target, timeout=args.timeout), args.json)
    elif args.cmd == "cloud":
        emit(scan_cloud(args.bucket, timeout=args.timeout), args.json)
    elif args.cmd == "all":
        result = {
            "web": scan_web(args.target, timeout=args.timeout),
            "net": scan_net(args.target, timeout=min(args.timeout, 3)),
            "tls": scan_tls(args.target, timeout=args.timeout),
            "dns": scan_dns(args.target, timeout=args.timeout),
        }
        emit(result, args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
