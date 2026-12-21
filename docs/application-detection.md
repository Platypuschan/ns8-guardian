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
- **maubot 0.6.0** (verified, local run of the pinned image): wrong admin login answers 401 on
  `POST /_matrix/maubot/v1/auth/login` (same answer for an unknown user), success 200; 30 wrong logins in a row were all
  answered 401, so there is no lock-out or rate limit. The stock 401 rule covers fast bursts (5 in 10 s) but not a slow
  attacker; now `ns8/ns8-maubot-bf` (6 in a burst or above two per minute). Management tokens are signed with the
  module's `unshared_secret` and never expire; that is a login-design question, not a detection one. Plugin webhooks
  below `/plugin/` are plugin code and are not covered by this rule.
- **ntfy 2.38.2** (verified, local run of the pinned image, `deny-all`): wrong password or unknown user answers 401 on any
  path (GET included), a valid user without permission 403, every anonymous request 403, ntfy's own rate limit 429
  after a burst of 60. The stock 401/403 rules count POST only, so GET with Basic authentication was not covered; now
  `ns8/ns8-ntfy-bf` counts 401 on ntfy routes (9 in a burst or above one per minute). 403 and 429 are deliberately not
  counted: they are the normal answer to a misconfigured or anonymous client. A client with a revoked token reconnects with
  a growing back-off (about every two minutes at the end) and stays below the leak rate (replay case in the fixtures).
  Not verified: how often real apps retry with a bad token.
- **Obsidian LiveSync (CouchDB 3.5.3)** (verified live on node2, module 0.4.6): wrong password or unknown user answers 401 on any
  path (GET with Basic auth as the plugin sends it, `POST /_session`), success 200, foreign database 403, first-sync
  checkpoint lookups `/<db>/_local/...` 404. CouchDB's own lock-out (5 failures) sees only the node's address behind
  Traefik: it locked every user name, including the administrator, for everyone, so the module sets it to `warn` (module
  0.4.7) and `ns8/ns8-obsidian-livesync-bf` counts 401 per real client address (8 in a burst or above one per minute).
  The stock 401 rule counts `POST` only, so Basic-auth GETs were not covered (60 wrong GETs: no ban). 403/404 are not
  counted. Not covered: stock `http-probing` counts 404/403 and can ban an address behind which many new devices
  do their first sync at once (seen at 11 events, threshold 10, together with deliberate 403 probes); not verified with
  real plugin clients.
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
