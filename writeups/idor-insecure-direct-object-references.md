# Write-up: Insecure Direct Object References (IDOR)

**Target:** PortSwigger Web Security Academy — Lab: *Insecure direct object references*
**Category:** Access Control (OWASP A01:2025 — Broken Access Control)
**Severity:** Apprentice lab; the real-world equivalent rates High–Critical
**Tools:** Firefox, Burp Suite Community (Proxy + Repeater)

## Summary

The application stores live-chat transcripts on the server's filesystem and serves them
through static, predictable URLs (`/download-transcript/<n>.txt`) with no check that the
requesting user owns the transcript. By decrementing the filename, I retrieved another
user's transcript, which contained their plaintext password, and used it to log in as that
user. This is a textbook Insecure Direct Object Reference: the server trusts a
client-supplied identifier as proof of ownership.

## Steps to reproduce

1. Accessed the lab and opened the **Live chat** feature.
2. Sent a message, then clicked **View transcript**. The browser retrieved the transcript
   from a URL of the form:
   ```
   /download-transcript/3.txt
   ```
   The transcript was named with an incrementing number — a direct object reference.
3. Observed the request in **Burp Proxy → HTTP history** and sent it to **Repeater**.
4. Changed the object reference from `3.txt` to `1.txt` and resent the request.
5. The response returned **another user's** chat transcript. Within it, the user (`carlos`)
   had typed their password in plaintext while asking a bot to confirm it.
6. Navigated to **My account**, logged in as `carlos` with the recovered password.
7. The lab registered as **solved**.

## Root cause

The endpoint performs **authentication** (the user is logged in) but no **authorization**
(it never verifies the transcript belongs to the requester). The object reference is both
predictable (sequential integers) and unvalidated, so any authenticated — or in this lab,
any — user can enumerate and read every transcript.

## Impact

Unauthorized disclosure of other users' private data, including, here, credentials leading
to full account takeover. In a production multi-user or multi-tenant system, the equivalent
flaw (reaching another customer's or tenant's records by changing an ID) is routinely rated
High to Critical.

## Remediation

- Enforce an **ownership/authorization check** on every object access, server-side, keyed to
  the authenticated session — never trust an ID from the client as proof of ownership.
- Use **unpredictable identifiers** (random UUIDs) instead of sequential integers, as
  defense-in-depth.
- Never store or transmit credentials in plaintext; this transcript should never have
  contained a usable password in the first place.

## What I took from it

The whole bug is one idea: *the server trusted a number in the URL.* The hunting loop —
capture the request, spot the object reference, swap it in Repeater, read the response — is
the same move used to find real access-control bugs. The only difference on a hardened
target is that the server (correctly) answers "denied."
