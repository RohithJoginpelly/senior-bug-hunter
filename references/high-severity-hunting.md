# Hunting High & Critical Bugs

Low-severity findings (missing headers, info disclosure) come from scanners and rarely pay.
High and Critical bugs come from understanding a target's logic and going deep on a few
vulnerability classes. This guide is the "where the money is" companion to
`attack-patterns.md` — the classes that score High–Critical, how to hunt each, and a
hands-on exercise you can run against your own stores.

Order below is roughly by value-and-learnability. If you're starting, start with Access
Control.

---

## 1. Broken Access Control / IDOR (A01) — start here

**Why it pays.** On any multi-tenant platform (Shopify, any SaaS), reaching *another
tenant's* data is near-automatic Critical. It's the #1 OWASP category and the most common
source of real bounties.

**The mental model.** The app authenticates you (knows who you are) but fails to authorize
(check what you're allowed to touch). You change an identifier and the server hands you
someone else's data without checking it's yours.

**How to hunt it:**
1. Map every request that references an object by ID — `/orders/1001`, `?user=5`,
   `"productId": "gid://shopify/Product/123"`, a GraphQL node query.
2. Capture the request in Burp (authenticated as account A).
3. Replace the ID with one belonging to account B (or just increment/decrement it).
4. Replay. If B's data comes back → IDOR.
5. Escalate the proof: show it's *cross-account* (cross-tenant), not just your own object.

**Variations that raise severity:**
- Horizontal (reach a peer's data) → High.
- Cross-tenant (reach another merchant entirely) → Critical.
- Vertical (a low-priv user reaches admin functions) → High/Critical.
- Mass-assignment: add a field the UI never sends (`"role":"admin"`, `"store_id":999`) and
  see if the server honors it.

**Where IDs hide:** URL paths, query params, JSON bodies, headers, GraphQL node IDs,
hidden form fields, and *base64/encoded* IDs (decode them first).

---

## 2. SSRF (A01)

**Why it pays.** Making the server fetch a URL you control the destination of. Point it at
internal services or the cloud metadata endpoint (`169.254.169.254`) and you can reach
things the internet can't — often Critical.

**How to hunt it:** find any feature that takes a URL — webhook config, image/import by
URL, PDF/screenshot generation, link preview, "fetch from URL". Point it inward
(`http://169.254.169.254/latest/meta-data/`, `http://localhost:port`) and watch for the
response, a timing difference, or an out-of-band callback (use a collaborator/interactsh
host).

**Severity lever:** blind SSRF (no response) is Medium-ish; SSRF that returns data or
reaches cloud credentials is Critical.

---

## 3. Authentication / Authorization bypass → Account Takeover

**Why it pays.** Taking over another user's account is Critical, full stop.

**How to hunt it:** password-reset flows (token leakage, token not tied to the account,
host-header poisoning of the reset link), OAuth misconfig (redirect_uri manipulation),
JWT flaws (alg:none, weak signing, not validating), session fixation, and multi-step flows
where you skip or reorder a step.

---

## 4. Business logic

**Why it pays.** Unique, human-found, and often High: buy for a negative/zero price, apply
a discount infinitely, escalate a staff role beyond what the UI allows, bypass a payment
step, race a limited resource (coupon, inventory).

**How to hunt it:** understand the *intended* workflow, then break the assumptions — change
quantities to negative, replay a one-time action, reorder steps, submit the "next" step
without the prior one, race two requests at once.

---

## 5. Injection (A05)

**Why it pays.** SQLi / server-side injection is Critical — but rare on mature targets,
so budget less time here than the logic classes above. Hunt inputs that reach a query or a
template; confirm with boolean/time-based probes before anything else. (Full walkthrough in
`attack-patterns.md`.)

---

## Hands-on exercise: cross-tenant IDOR on your own stores

This is real IDOR hunting, fully in scope, against a target you own.

1. **Create a second dev store** (same flow as the first). Now you have Store A and Store B.
2. **Install Burp Suite** (Community edition ships with Kali) and set your browser to proxy
   through it.
3. Log into **Store A's** admin. Browse around — orders, products, customers. Watch the
   requests flow through Burp's HTTP history. Note the object IDs and the API/GraphQL calls.
4. Log into **Store B** in a separate session. Grab one of *B's* object IDs.
5. Back in an **A-authenticated** request, swap in B's ID and replay it (Burp Repeater).
6. Ask: did the server return B's data, or correctly deny it? Correct denial = good
   isolation. Any leak across stores = the exact shape of a Critical cross-tenant IDOR.

You almost certainly won't break Shopify's isolation — they're very good — but running the
*method* against a real target is how you learn to recognize it instantly on a target
that *isn't* so good.

---

## The toolkit for this level

- **Burp Suite** — intercept, modify, replay requests. This is the core web-hunting tool;
  `recon.py` maps the surface, Burp is where you actually test.
- **PortSwigger Web Security Academy** — free, hands-on labs for every class above. Grind
  the Access Control and SSRF tracks first.
- **HackerOne Hacktivity** — read resolved High/Critical reports on your target to see what
  real bugs and good writeups look like.
- **A collaborator/OOB host** — for blind SSRF and out-of-band detection.

## The honest ladder

Mature programs (Shopify included) are brutal for a first Critical — heavily hunted, little
fruit left. Build the skill and your Signal score on a program with more surface and less
competition first, then bring that skill back. Your *first valid bug* matters more than
*where* you find it. Specialize, go deep, read disclosed reports, and hunt the logic — not
the headers.
