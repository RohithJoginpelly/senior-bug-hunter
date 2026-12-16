# Senior Bug Hunter

A web/network/cloud security-testing toolkit: a methodology, an attack-pattern knowledge
base, a high-severity hunting guide, and a safe all-in-one reconnaissance scanner — built
for **authorized** testing (your own lab, a scoped bug-bounty program, a CTF, a signed
engagement).

Everything here is for authorized testing and learning. The scanner is recon-only — it
maps a target's attack surface, it does not exploit, brute-force, or flood anything — and
it refuses to run until the operator confirms authorization. The repo doubles as a learning
log: see `writeups/` for solved labs.

## What's inside

```
senior-bug-hunter/
├── SKILL.md                      # how to work a target like a senior
├── README.md                     # this file
├── LICENSE                       # MIT
├── references/
│   ├── attack-patterns.md        # how attacks run, get detected, get fixed
│   │                             #   (OWASP Top 10:2025, MITRE ATT&CK, kill chain,
│   │                             #    network + cloud)
│   ├── methodology.md            # the 7-phase hunter workflow, scope → retest
│   └── high-severity-hunting.md  # where High/Critical bugs live and how to hunt each
│                                 #   (IDOR, SSRF, auth bypass, logic) + a cross-tenant drill
├── writeups/
│   └── idor-insecure-direct-object-references.md   # solved lab, documented
└── scripts/
    └── recon.py                  # safe all-in-one recon scanner
```

## The scanner

`recon.py` maps a target's attack surface. It is stdlib-first (only optional dependency is
`dnspython`, for MX/TXT/NS records), refuses to run until you confirm authorization, and
never exploits, brute-forces, or floods anything.

```bash
# web: headers, security-header analysis, cookie flags, tech fingerprint, robots/sitemap
python3 scripts/recon.py --authorized web example.com

# net: TCP connect scan of common ports
python3 scripts/recon.py --authorized net 192.168.1.10
python3 scripts/recon.py --authorized net target.tld --ports 22,80,443,8080

# tls: certificate + protocol posture (expiry, issuer, SANs, weak protocol)
python3 scripts/recon.py --authorized tls example.com

# dns: A/AAAA always; MX/TXT/NS with dnspython installed
python3 scripts/recon.py --authorized dns example.com

# cloud: is this S3/GCS/Azure bucket publicly readable?
python3 scripts/recon.py --authorized cloud some-bucket-name

# all: web + net + tls + dns for one host
python3 scripts/recon.py --authorized all example.com

# JSON output for piping into other tools
python3 scripts/recon.py --authorized --json web example.com
```

Without `--authorized` it prompts you to type `YES` before doing anything. Keep that.

Optional, more-active web probing of a small well-known path list (`/.git/HEAD`, `/.env`,
`/admin`, …) is off by default and only runs with `--probe-paths`.

```bash
pip install dnspython   # optional, enables full DNS records
```

## How the pieces fit

1. Read `SKILL.md` and `references/methodology.md` to frame the engagement — scope first.
2. Run `recon.py` to map the surface.
3. Use `references/attack-patterns.md` to classify what you find, decide where to test
   next, and write the remediation in your report.

## Write-ups

Solved labs and findings, documented the way a real report is written — root cause, repro,
impact, remediation:

- [Insecure Direct Object References (IDOR)](writeups/idor-insecure-direct-object-references.md)
  — PortSwigger Web Security Academy, Access Control track.
- [User ID Controlled by Request Parameter](writeups/user-id-controlled-by-request-parameter.md)
  — horizontal privilege escalation via a trusted `id` parameter; PortSwigger Access Control.

More added as the work continues.

## The one rule

Only run this against systems you own or have explicit written permission to test.
Unauthorized scanning is illegal in most places and a fast way to lose a bounty, a job, or
worse. The authorization gate is there on purpose — it's a feature, not an annoyance.

## License

MIT. Use responsibly and legally.
