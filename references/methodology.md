# Senior Bug Hunter — Methodology

How an experienced hunter actually works a target. Less about tricks, more about the
discipline that separates a senior from someone running a scanner and pasting the output.

## The mindset

A senior hunter is cheap with the target and expensive with their thinking. They don't
fire a hundred payloads hoping one lands — they understand the app, form a hypothesis
about where it's weak, and test that. Three habits define it:

- **Authorization is the first control, not an afterthought.** No scope, no test. A
  brilliant finding on an out-of-scope asset is a crime, not a bug report.
- **Recon is 70% of the work.** The bug is usually found while mapping, not while exploiting.
  The person who maps the surface best wins.
- **Minimum-impact proof.** You prove a bug exists with the lightest touch that's
  convincing. You never do real damage to demonstrate a point.

## Phase 0 — Scope & rules of engagement

Before anything touches the target:

- Confirm the target is yours or you have written permission (bug bounty scope page, a
  signed engagement letter, your own lab, a CTF you're entered in).
- Read the scope exactly: which domains, IPs, and apps are **in**, which are **out**.
- Note the rules: allowed test types, rate limits, no-automated-scanning clauses, hours,
  and what to do if you find something critical (often: stop and report immediately).
- Note what's explicitly forbidden: social engineering, DoS, testing third-party
  integrations, accessing other users' data beyond proof.

If any of this is unclear, you ask — you don't assume. An assumption here is the kind of
mistake that ends careers.

## Phase 1 — Reconnaissance (passive first)

Goal: understand the target without being loud.

- **Footprinting:** domains and subdomains, IP ranges, ASN, technologies in use, public
  code repos, job postings (they reveal the stack), breach-data for the org's emails.
- **Surface mapping:** every host, every open port, every web endpoint, every input.
- **Fingerprinting:** server software and versions, frameworks, WAF presence, cloud provider.

`recon.py` covers the active-but-safe end of this: port/service discovery, TLS posture,
DNS records, HTTP headers and tech fingerprint, bucket exposure.

## Phase 2 — Enumeration

Goal: turn the map into a list of concrete things to test.

- Spider the app; catalog every endpoint, parameter, and object reference.
- Enumerate users/roles if signup is open — you'll want two accounts for access-control tests.
- List every place that takes input (forms, headers, cookies, URL params, file uploads).
- List every place that fetches or renders something (SSRF candidates, XSS sinks).
- Note the auth and session mechanics: token format, expiry, how session rotates.

## Phase 3 — Vulnerability analysis & hypothesis

Goal: decide where the bugs probably are before touching them.

Match what you enumerated to the patterns in `attack-patterns.md`:
- Sequential object IDs + multiple roles → test **Broken Access Control / IDOR**.
- Anything that fetches a URL → test **SSRF**.
- Inputs that reach a query or render in the page → test **Injection / XSS**.
- Login with no observable lockout → test **Authentication Failures**.
- Exposed admin panel, debug page, listing → **Security Misconfiguration**, already proven.

Prioritize by impact × likelihood. A senior spends their time on the high-value hypotheses.

## Phase 4 — Exploitation (proof, not damage)

Goal: confirm the bug with the lightest convincing touch.

- Confirm, don't exploit for real. For SQLi, a time-based or boolean proof beats dumping a
  database. For XSS, an `alert(document.domain)` or a benign DOM marker beats stealing a
  real session.
- Use your own test accounts and test data as the "victim" wherever possible.
- Stop at the moment the bug is proven. Escalating further rarely adds to the report and
  usually adds risk.
- If you ever reach real user data by accident, stop, don't save it, and report it.

## Phase 5 — Triage & reporting

Goal: a report the team can act on today.

A strong report has:
- **Title** — one line, what and where.
- **Severity** — with reasoning (CVSS or the program's scale), impact first.
- **Affected asset** — exact URL/endpoint/parameter.
- **Framework mapping** — OWASP 2025 category and MITRE ATT&CK technique ID.
- **Steps to reproduce** — numbered, exact, copy-pasteable. Assume the reader will follow
  them literally.
- **Proof** — the minimal evidence (request/response, screenshot of the benign marker).
- **Impact** — what an attacker gains, in business terms.
- **Remediation** — the specific fix, not "sanitize input". Lead with this.

Lead with impact and remediation. The vulnerability is the attacker's story; the fix is the
defender's, and the defender is your reader.

## Phase 6 — Retest

After the team says it's fixed, verify the fix actually closes the bug and didn't just
break your specific payload. Seniors always retest; a "fixed" bug that still works is the
most embarrassing way to lose trust.

## A note on tooling

Tools accelerate recon and catch the obvious. They don't replace judgment. The scanner
tells you a port is open and a header is missing; you decide what that means for *this*
target and whether it chains into something real. Run the tool, then think.
