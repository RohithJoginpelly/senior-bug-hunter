# Attack Patterns — How Attacks Unfold, Get Detected, and Get Fixed

A working reference for authorized testing and detection engineering. For each pattern
you get: **how the attack runs from start to finish**, **what it looks like to a
defender**, and **how it's remediated**. The point is to see both sides — you can't hunt
a bug well if you don't know how a blue team would catch you doing it, and you can't
write a detection if you don't know how the attack actually moves.

Frameworks referenced throughout:
- **Lockheed Martin Cyber Kill Chain** — the 7 stages of an intrusion.
- **MITRE ATT&CK (Enterprise)** — 14 tactics, the "why", with techniques as the "how".
- **OWASP Top 10:2025** — the ten most critical web application risks (released Nov 2025).

---

## Part 1 — The shape of an attack

Most real intrusions follow the same arc. Different frameworks slice it differently, but
they describe the same journey from "attacker knows nothing" to "attacker owns the data".

### Cyber Kill Chain (the classic 7 stages)

1. **Reconnaissance** — learn about the target: domains, IPs, employees, tech stack, leaked creds.
2. **Weaponization** — build the payload (a malicious doc, an exploit, a phishing lure).
3. **Delivery** — get the payload to the target (email, web, USB, a vulnerable service).
4. **Exploitation** — the payload runs or the vuln triggers; attacker gets a foothold.
5. **Installation** — drop something that survives a reboot (implant, web shell, service).
6. **Command & Control (C2)** — the foothold phones home; attacker can now issue commands.
7. **Actions on Objectives** — steal data, encrypt for ransom, pivot, destroy.

The lesson for a defender: the earlier in the chain you break it, the cheaper the
incident. The lesson for a hunter: recon is where most of the value is, and it's the one
stage you can do entirely without touching the target hard.

### MITRE ATT&CK Enterprise — the 14 tactics

| # | Tactic | Adversary goal |
|---|--------|----------------|
| 1 | Reconnaissance | Gather info to plan the operation |
| 2 | Resource Development | Set up infrastructure, accounts, tooling |
| 3 | Initial Access | Get the first foothold |
| 4 | Execution | Run attacker-controlled code |
| 5 | Persistence | Keep access across reboots / credential changes |
| 6 | Privilege Escalation | Gain higher permissions |
| 7 | Defense Evasion | Avoid detection |
| 8 | Credential Access | Steal account names and passwords |
| 9 | Discovery | Map the internal environment |
| 10 | Lateral Movement | Move to other systems |
| 11 | Collection | Gather the data of interest |
| 12 | Command and Control | Communicate with compromised systems |
| 13 | Exfiltration | Steal the data out |
| 14 | Impact | Manipulate, interrupt, or destroy |

ATT&CK is the common language between red and blue. When you report a finding, mapping
it to a technique ID (e.g. T1190 Exploit Public-Facing Application) tells the defender
exactly what to watch for.

---

## Part 2 — Web application attacks (OWASP Top 10:2025)

These are the patterns you'll meet most in bug bounty and AppSec testing. Order and
names follow the 2025 edition.

### A01:2025 — Broken Access Control (now folds in SSRF)

**How it attacks.** The app checks who you are (authentication) but not what you're
allowed to do (authorization). You log in as a low-privilege user, then change an `id` in
a URL or request body to reach another user's data (IDOR), hit an admin endpoint directly,
or tamper with a JWT role claim. SSRF lives here now: you get the server to make requests
on your behalf, reaching internal services it can see but you can't.

- *Recon → test:* enumerate endpoints, note every object reference (`/api/orders/1001`),
  then walk the IDs with a second account to see whose data comes back.
- *SSRF variant:* find any feature that fetches a URL (webhooks, image import, PDF export)
  and point it at `169.254.169.254` (cloud metadata) or internal hosts.

**How it's detected.** Access-control violations show up as a user touching objects or
routes they shouldn't — spikes of 403s, or worse, 200s on sequential IDs from one session.
SSRF shows as the app server making outbound requests to internal/metadata IPs.

**How it's fixed.** Deny by default. Enforce authorization server-side on every request,
keyed to the session — never trust an ID from the client as proof of ownership. Use
opaque/unguessable references. For SSRF: allowlist destinations, block link-local and
private ranges, and disable unused URL schemes.

### A02:2025 — Security Misconfiguration

**How it attacks.** Default creds left in place, verbose error pages leaking stack traces,
directory listing on, debug mode in production, an S3 bucket set to public, an admin panel
exposed to the internet, unnecessary ports/services running. The attacker doesn't exploit
clever code — they walk through a door someone left open.

**How it's detected.** Config drift scanners, exposed-service inventory, and alerts on
default-credential logins. Public-facing debug endpoints showing up in logs.

**How it's fixed.** Hardened baseline images, config-as-code reviewed in CI, remove
defaults, turn off listing and debug, minimize the attack surface, and re-scan after every
deploy. This is where a recon scanner earns its keep — most misconfig is visible from outside.

### A03:2025 — Software Supply Chain Failures (new for 2025)

**How it attacks.** The weakness is in something you pulled in, not something you wrote: a
vulnerable or outdated dependency, a typo-squatted package, a compromised build pipeline, a
poisoned container base image. One bad `npm install` and the attacker's code ships with yours.

**How it's detected.** SCA (software composition analysis) against known-vuln databases,
SBOM diffing, and build-pipeline integrity monitoring. Unexpected network calls from a
dependency at runtime.

**How it's fixed.** Maintain an SBOM, pin and verify dependencies (hashes/signatures), scan
in CI, patch on a schedule, and lock down who/what can push to the build system.

### A04:2025 — Cryptographic Failures

**How it attacks.** Sensitive data sent or stored without proper crypto: plaintext HTTP,
weak or home-rolled ciphers, hardcoded keys, no salting on password hashes, TLS downgrade.
The attacker sniffs, cracks, or simply reads what should have been protected.

**How it's detected.** TLS scanners flagging weak protocols/ciphers, secret-scanning in
repos, and traffic analysis finding cleartext sensitive fields.

**How it's fixed.** TLS everywhere with modern config, strong vetted algorithms (no custom
crypto), proper key management (a KMS, not source code), and slow salted hashes (argon2,
bcrypt) for passwords.

### A05:2025 — Injection

**How it attacks.** Untrusted input is interpreted as code or commands. SQL injection
(`' OR 1=1 --`), command injection, LDAP injection, and cross-site scripting (XSS, which
injects into the browser). The attacker smuggles syntax the parser executes.

- *SQLi walk:* find an input that reaches a query, break it with a quote, confirm with a
  boolean/time-based test, then extract schema and data.
- *XSS walk:* find a reflected or stored input that renders in HTML/JS without encoding,
  prove it with a benign marker, then show impact (session/token theft in a lab).

**How it's detected.** WAF signatures, query-error spikes, and anomalous input patterns in
logs. Stored XSS often shows as script-like content in user-generated fields.

**How it's fixed.** Parameterized queries / prepared statements (never string-concatenate
SQL), context-aware output encoding, input validation as defense-in-depth, and a strong
Content-Security-Policy to blunt XSS.

### A06:2025 — Insecure Design

**How it attacks.** The flaw is in the plan, not the code — a missing rate limit that lets
credential stuffing run free, a password-reset flow that leaks whether an account exists, a
business-logic gap that lets you buy something for a negative quantity. No amount of clean
code fixes a design that assumed good behavior.

**How it's detected.** Hard to catch with scanners — found through threat modeling, abuse-
case review, and anomaly detection on business metrics (refunds, resets, signups).

**How it's fixed.** Threat-model during design, write abuse cases alongside use cases, build
in rate limits and workflow checks, and use secure design patterns from the start.

### A07:2025 — Authentication Failures

**How it attacks.** Weak or guessable passwords accepted, no brute-force protection, broken
MFA, session IDs that don't rotate on login, tokens that never expire. The attacker brute-
forces, stuffs leaked credentials, or rides a stolen session. (This is exactly the pattern
your Splunk home lab detects — repeated failed logins from one source.)

**How it's detected.** Failed-login spikes, logins from impossible-travel locations, many
accounts hit from one IP (stuffing), one account hit from many IPs (brute force).

**How it's fixed.** MFA, rate limiting and lockout, credential-stuffing defenses (check
against breach lists), rotate session IDs on auth, and set sane token lifetimes.

### A08:2025 — Software or Data Integrity Failures

**How it attacks.** Code or data is trusted without verifying it wasn't tampered with:
auto-updates without signature checks, insecure deserialization of attacker-controlled
objects, CI/CD that deploys unverified artifacts. The attacker swaps in their payload at a
trusted point.

**How it's detected.** Integrity monitoring on critical files/artifacts, signature-
verification failures, and unexpected deserialization behavior.

**How it's fixed.** Digital signatures on updates and artifacts, verify before trust, avoid
deserializing untrusted data (or use safe formats), and protect the pipeline.

### A09:2025 — Security Logging & Alerting Failures

**How it attacks.** Not an attack by itself — it's the reason attacks succeed quietly. No
logs, logs that miss security events, alerts no one reads, or logs an attacker can wipe.
The breach isn't the logging gap; the dwell time is.

**How it's detected.** Meta-detection: coverage gaps found by purple-team exercises and by
checking that known test events actually generate alerts.

**How it's fixed.** Log auth, access-control, and server-side input-validation failures
with enough context; ship logs off-host to a SIEM; alert on the events that matter; and
test that the alerts fire. (This is detection engineering — your wheelhouse.)

### A10:2025 — Mishandling of Exceptional Conditions (new for 2025)

**How it attacks.** The app handles errors and edge cases badly: fails open instead of
closed, leaks internals in error messages, crashes into an insecure state, or ignores a
failed check and proceeds anyway. The attacker forces the error path on purpose because
it's the weak one.

**How it's detected.** Error-rate monitoring, and testing that security checks still hold
when a dependency times out or a service returns garbage.

**How it's fixed.** Fail closed, handle every error path explicitly, keep error messages
generic to the user and detailed only in the logs, and test the unhappy paths.

---

## Part 3 — Network & infrastructure attacks

Where the kill chain usually starts after web recon.

### Exposed services & port exposure
- **Attack:** scan for open ports, fingerprint the service/version, match it to a known CVE,
  and exploit an unpatched or misconfigured service (T1190, T1046 for discovery).
- **Detect:** scan-pattern detection (many ports from one source fast), unexpected listening
  ports on an asset inventory, connections to services that should be internal-only.
- **Fix:** minimize exposed services, firewall/segment, patch on schedule, and put admin
  interfaces behind a VPN or bastion — never straight on the internet.

### Weak / expired TLS
- **Attack:** downgrade or MITM where old protocols (SSLv3, TLS 1.0/1.1) or weak ciphers are
  allowed; harvest data from an expired/self-signed cert users were trained to click through.
- **Detect:** periodic TLS posture scans, cert-expiry monitoring.
- **Fix:** TLS 1.2+ only, strong cipher suites, HSTS, automated cert renewal.

### DNS exposure & subdomain takeover
- **Attack:** enumerate subdomains, find one pointing (CNAME) at a de-provisioned cloud
  resource, claim that resource, and serve content from a "trusted" subdomain.
- **Detect:** DNS inventory monitoring, dangling-record alerts.
- **Fix:** remove DNS records when you tear down the resource behind them; audit regularly.

---

## Part 4 — Cloud attacks

### Public storage buckets
- **Attack:** guess or enumerate bucket names, find one world-readable, and download whatever's
  in it — backups, PII, keys. One of the most common real-world cloud breaches.
- **Detect:** cloud posture management (CSPM) flagging public buckets, access logs showing
  anonymous reads.
- **Fix:** block public access at the account level, default-deny bucket policies, and alert
  on any policy change that opens one up.

### IAM misconfiguration & over-privilege
- **Attack:** compromise one set of credentials (phishing, leaked key in a repo), then use
  over-broad IAM permissions to escalate and reach everything. Maps to ATT&CK Credential
  Access → Privilege Escalation in the cloud matrix.
- **Detect:** anomalous API calls, use of credentials from new locations, privilege-escalation
  API patterns (e.g. attaching admin policies).
- **Fix:** least privilege, short-lived credentials, no long-lived keys in code, and
  secret-scanning on every repo and build.

### Exposed metadata service (SSRF to cloud)
- **Attack:** chain an app SSRF (A01) to the instance metadata endpoint and pull temporary
  cloud credentials, then pivot into the account.
- **Detect:** app server making requests to the metadata IP, sudden use of instance-role creds
  from outside.
- **Fix:** enforce IMDSv2 (session-token required), restrict metadata access, and fix the SSRF.

---

## Part 5 — How a hunter uses all this

The patterns above are a map, not a checklist to blast at a target. The authorized workflow:

1. **Scope first.** Know exactly what you're allowed to touch. Everything else is off-limits.
2. **Recon wide, test narrow.** Map the surface passively, then probe only the things in scope.
3. **Match observations to patterns.** An exposed admin panel → A02. A URL that fetches URLs
   → A01/SSRF. A login with no lockout → A07.
4. **Prove impact safely.** Demonstrate the bug with the lightest possible touch — a benign
   marker, a read of your own test data — never real damage.
5. **Report so it gets fixed.** Map to OWASP/ATT&CK, give clear repro steps, and lead with the
   remediation. A finding the team can act on is worth ten they can't.

The `recon.py` tool bundled with this skill automates Part 3, Part 4, and the passive side of
Part 2 — safely, and only against targets you confirm you're authorized to test.
