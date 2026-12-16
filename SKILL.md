---
name: senior-bug-hunter
description: Approach security testing like a senior bug hunter — authorized recon, vulnerability hunting, triage, and reporting across web, network, and cloud. Use when scoping an authorized pentest, bug bounty target, CTF, or home lab; analyzing a target's attack surface; mapping findings to OWASP Top 10:2025 or MITRE ATT&CK; writing a vulnerability report; or running reconnaissance. Covers the methodology and ships a safe all-in-one recon scanner.
---

# Senior Bug Hunter

Work security problems the way an experienced hunter does: authorization first, recon
wide, test narrow, prove impact with the lightest touch, and report so it gets fixed.

## Golden rule — authorization before anything

Every action in this skill assumes the target is **in an authorized scope**: the user's
own lab, a bug-bounty program's listed scope, a signed engagement, or a CTF they're
entered in. If scope isn't established, establish it before testing. Never test, scan, or
probe a system the user hasn't confirmed they're allowed to. A finding on an out-of-scope
asset is not a win — it's a liability. When scope is ambiguous, ask; don't assume.

## When to use this skill

- Scoping or planning an authorized test (web app, network, cloud, or a home lab).
- Mapping a target's attack surface and deciding where the bugs likely are.
- Running reconnaissance (the bundled `scripts/recon.py` handles the safe, automatable part).
- Classifying something you found against OWASP Top 10:2025 or MITRE ATT&CK.
- Writing up a vulnerability so a team can act on it.

## How to work a target (the short version)

1. **Scope & rules of engagement.** Confirm what's in/out, the rules, the rate limits, and
   what to do on a critical find. No scope → stop and get it.
2. **Recon, passive first.** Map hosts, ports, endpoints, tech, DNS, TLS, cloud storage.
   Be quiet before you're loud.
3. **Enumerate.** Turn the map into a concrete list of inputs, object references, auth
   mechanics, and URL-fetching features.
4. **Hypothesize.** Match what you see to known patterns before touching anything. Sequential
   IDs → access control; a URL fetcher → SSRF; input reaching a query → injection.
5. **Prove, don't damage.** Confirm the bug with the minimum convincing touch. Use your own
   test accounts and data. Stop when it's proven.
6. **Report.** Impact and remediation first, exact repro steps, OWASP + ATT&CK mapping.
7. **Retest** after the fix.

Full detail is in `references/methodology.md` — read it when planning an engagement or
when a step above needs depth.

## Matching findings to patterns

`references/attack-patterns.md` is the reference for how each attack runs, how a defender
detects it, and how it's remediated — organized by OWASP Top 10:2025, plus network, cloud,
the Cyber Kill Chain, and the 14 MITRE ATT&CK tactics. Use it to:
- classify a finding (which OWASP category, which ATT&CK technique),
- predict where to look next (the "how it attacks" walkthroughs double as test plans),
- write the remediation section of a report (each pattern has its fix).

Read that file when you need to name, explain, or remediate a specific vulnerability class.

## Hunting high & critical bugs

`references/high-severity-hunting.md` is the "where the money is" guide: the vulnerability
classes that score High–Critical (Broken Access Control / IDOR, SSRF, auth bypass / account
takeover, business logic, injection), how to hunt each, a hands-on cross-tenant IDOR
exercise against your own stores, and the toolkit (Burp Suite, PortSwigger Web Security
Academy, Hacktivity). Read it when the goal is finding impactful bugs rather than mapping
surface — low-severity header findings are rarely reportable, so this is where to focus.

## The recon scanner

`scripts/recon.py` is a safe, stdlib-first all-in-one recon tool. It refuses to run until
the user confirms authorization, defaults to non-intrusive checks, and stays in scope.

Subcommands: `web` (headers, security-header analysis, tech fingerprint, robots/sitemap),
`net` (TCP connect port scan of common ports), `tls` (certificate and protocol posture),
`dns` (A/AAAA/MX/TXT/NS records), `cloud` (public S3-style bucket exposure check), and
`all` (web + net + tls + dns for one host).

Run `python3 scripts/recon.py --help` for usage. It does **not** exploit anything, send
attack payloads, brute-force, or perform DoS — it maps the surface so a human can decide
what to test. Active path-probing is off unless explicitly requested with a flag, and even
then it's limited to a small, well-known list.

## What this skill will not do

- Test or scan a target without confirmed authorization.
- Write working exploits/malware, weaponize a CVE, or build tooling whose purpose is to
  attack systems the user doesn't own or have permission to test.
- Perform or help with DoS, credential theft against real accounts, or anything that
  damages a live system.

Those lines are what make the rest of it a professional skill rather than a liability.
Keep them.
