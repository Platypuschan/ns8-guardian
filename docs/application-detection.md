# Application detection: access log or adapter?

Question: should NS8 applications report failed logins directly to Guardian (event interface plus an adapter), or is
the Traefik access log enough? Checked on 2026-11-30 against the images that run on the real node (node2) and its
Traefik log of the last seven days.

## Rule of thumb

1. A web application behind Traefik is protected through the **Traefik access log**: Traefik writes the line itself,
   the client address is the real one (resolved by Traefik, never from a header the client controls) and the HTTP
   status tells success from failure. No change to the application module, nothing to keep in step with its config.
2. An **adapter** (event interface, `docs/application-events.md`) is only worth building where the access log cannot
   see the outcome: protocols that bypass Traefik (SSH, LDAP, SMB), or an application that answers failures and
   successes with the same status. Application logs are not an alternative: they carry client-chosen text (user
   names) and can be forged.

## What each application on the node does (images as deployed)

- **Gitea 28.3** (verified with the pinned image earlier): failed web login and failed second factor answer 200,
  success 303; API/git failures 401. No hook exists; the audit log only knows second-factor failures. Covered by
  Traefik rules (web, API/git). Second factor: see the Gitea branch.
- **Vaultwarden 0.1.6 image** (verified, local run of the deployed digest): wrong credentials answer **400** on
  `POST /identity/connect/token`; the log line carries the address and the user name (forgeable). Not covered before;
  now `ns8/ns8-vaultwarden-bf`. Vaultwarden has its own rate limit (429 after a burst) but never blocks the source.
  Limit: an expired refresh token also answers 400 on the same path; the rule needs seven failures in a burst or a
  sustained rate above two per minute, so a single stale client does not trigger it.
- **AdGuard Home** (verified, local run of the deployed digest): wrong login 403, locks the source for 15 minutes after
  five failures (429). Not covered before (the stock 403 rule needs six 403 answers and AdGuard never allows a sixth);
  now `ns8/ns8-adguard-bf`, which bans on the fifth. Unverified: whether AdGuard's lock-out sees the real client
  address or the port-forwarder hop behind NS8; a hop address would lock out everyone at once.
- **CouchDB 3.5.3 (obsidian-livesync)** (verified): wrong credentials 401 on any path, no lock-out. Covered by the
  stock `http-generic-401-bf` rule. In seven days the node saw 68 401 answers from scanners.
- **Proxmox Datacenter Manager** (not run): standard Proxmox login answers 401; covered by the same stock 401 rule.
  Unverified.
- **Keycloak (idp-reworked)** (not reproduced): the login form answers 200 on a failed password and 302 on success,
  which would allow a Traefik rule like Gitea's. I could not drive a login in the test setup, so no rule is shipped.
  Keycloak's own brute-force lock-out is per user, not per address. A real hook exists (event listener SPI for
  `LOGIN_ERROR`), but it needs a Java provider in the IdP image and is the one place where an adapter would add
  something; decide when the IdP matters for exposure.
- **Samba, SSH**: already covered through their own audit/journal sources (no web path).

## Real traffic (node2, seven days, Traefik log)

No wrong-password login against any application: only scanner probes (paths such as `/.env`, `/.git/config`),
which the stock HTTP rules handle. So the gaps closed here are theoretical on this node today, not observed attacks.

## How an adapter would plug in

Not needed for the above. Where one is: register an event source (Event sources page or `add-event-source`),
get a token and the loopback endpoint, run the host-side SDK helper (`sdk/report_auth.py enqueue` in the login
callback, `flush` from a timer). The producer sends only `{id, occurred_at, source_ip}`; the receiver assigns the module
identity from the token. Delivery is at-least-once with consumer acknowledgement and replay after engine restarts.
Prerequisite for any adapter: the application must know the real client address (trusted-proxy configuration),
otherwise every event carries the port-forwarder hop. The Traefik log does not have that problem, which is the main
reason it is the default. Acceptance checks: `docs/application-events.md`.
