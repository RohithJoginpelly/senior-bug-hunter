# Write-up: User ID Controlled by Request Parameter

**Target:** PortSwigger Web Security Academy — Lab: *User ID controlled by request parameter*
**Category:** Access Control (OWASP A01:2025 — Broken Access Control)
**Type:** Horizontal privilege escalation
**Severity:** Apprentice lab; the real-world equivalent rates High–Critical
**Tools:** Firefox, Burp Suite Community (Proxy + Repeater)

## Summary

The user account page identifies which account to display using a user-supplied `id`
query parameter, with no server-side check that the `id` matches the authenticated session.
Logged in as a low-privilege user (`wiener`), I changed the `id` parameter to another user
(`carlos`) and the server returned carlos's account page — including his API key. No
password, and no login as carlos, was ever required.

## Steps to reproduce

1. Accessed the lab and logged in with the supplied credentials (`wiener` / `peter`).
2. Opened the account page and observed the URL carried the username in a parameter:
   ```
   GET /my-account?id=wiener
   ```
3. Sent the request to **Burp Repeater** (the browser address bar also works).
4. Changed the object reference from `id=wiener` to `id=carlos` and resent.
5. The response returned **carlos's** account page, containing his **API key**.
6. Submitted carlos's API key as the lab solution — lab marked **solved**.

## Root cause

The endpoint authenticates the session but authorizes based on a **client-controlled
parameter** instead of the session identity. Because the `id` is trusted as-is and the
usernames are predictable, any authenticated user can read any other user's account by
changing one value.

## Why this one is worse than it looks

The data exposed is an **API key** — itself a credential. An attacker doesn't just *see*
another user's data; they obtain a secret that authenticates to the API **as that user**,
with no password and often no MFA or expiry. An access-control bug that leaks a key hands
over the account, not just a view of it.

## Impact

Horizontal privilege escalation: full read access to any user's account data, including a
credential enabling account/API takeover. In production this is routinely High to Critical.

## Remediation

- Authorize every account access **server-side against the authenticated session** — never
  trust an `id` from the request as proof of ownership.
- Scope the query to the logged-in user (`WHERE user_id = <session user>`), not to a
  client-supplied value.
- Treat API keys as secrets: never render another user's key, rotate on exposure, and scope
  keys tightly.

## What I took from it

Same core idea as a filename-based IDOR, different location: here the object reference is a
**URL parameter** (`?id=`). That's the shape most real-world IDORs take — a parameter, a JSON
field, or a global ID an app trusts without an ownership check. Capture → spot the
reference → swap it → read the response.
