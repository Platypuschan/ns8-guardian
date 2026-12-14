# IP diagnosis and optional IP feeds

This is an opt-in extension, not a change to the autonomous CrowdSec engine or
private ban synchronization. With no configured feed there are no feed network
requests or firewall table. Creating a feed defaults to disabled and preview-only.
Enabling downloads and requesting enforcement are separate choices.

## IP diagnosis

The **IP diagnosis** page requests the local LAPI's matching active decisions,
including containing CIDRs, and independently queries Guardian's feed index.
Each claim retains its source, range, expiry, policy effectiveness and suppression.
An unavailable query is unknown, never evidence that an address is unblocked.
IPv4-mapped IPv6 addresses use their underlying IPv4 policy and firewall family.

Three different statements must not be confused:

- A matching decision or feed claim expresses policy, not successful enforcement.
- Observed bouncer set membership is a point-in-time observation, not an actual
  end-to-end network test. Failed/slow readback remains unknown.
- A feed generation verified through its live rules/set metadata is distinct from
  bouncer membership. Metadata does not attest individual elements against a
  malicious administrator changing kernel state. Generation deadlines and
  conservative validity limit how long that observation is reported as current.

Named counters count packets/bytes by origin or rule. They are **not per-IP hits**
and overlapping feed matches are not independent attribution of one dropped
packet. External frontend proxies can hide the original client address from the
host firewall; diagnosis explicitly warns about this boundary.

## Sources and input policy

Use **IP feeds** to configure at most eight unauthenticated HTTPS sources. The
first version accepts port 443 only, with no userinfo, query or fragment. Redirects,
implicit HTTP proxies, compression and unsupported HTTP framing are rejected.
DNS answers are all checked as public addresses; the actual connection is pinned
to a checked address while TLS verifies the original hostname and certificate.
DNS/connect/TLS/read work has a shared deadline. The network/parser helper runs
without root, under independent CPU/address-space/descriptor and walltime limits;
the root writer revalidates the bounded result before changing owned state.

Input is one public literal IPv4/IPv6 address or CIDR per line. Blank lines and
full-line `#` comments are accepted; CSV, HTML and arbitrary parser expressions
are not. Empty candidates are rejected rather than silently clearing protection.
Special-use intersections and default routes are rejected. Minimum prefixes are
IPv4 /8 and IPv6 /19. These are safety bounds, not a guarantee of feed quality:
an administrator is still delegating blocking policy to that source. Review
preview counts and use trusted sources; false positives can deny legitimate
services. Put essential management sources in the global allowlist before opt-in.

Budgets are 16 MiB per response, 100,000 normalized stored entries globally,
4,096 CIDRs and 32 temporary source-specific suppressions. Duplicate source claims
still consume storage budget; do not assume overlap provides unlimited capacity. Stored claims and kernel
elements differ: the kernel receives the union of enforcing, unexpired claims minus active source suppressions
(and the allowlist lives in separate sets), so 100,000 stored claims with one suppressed address give 99,999 feed
elements. The 100,001st unique claim is refused (`tests/test_feeds.py`). The lab case `feed_resource_100k` asserts
these numbers exactly; that assertion has run only against the offline model, not yet in a real lab on this code.
Refresh is at least 300 seconds; maximum age is at least the refresh interval and
at most seven days. The conservative public-address policy can reject feeds
containing local/special-purpose ranges; rejected updates keep the previous
validated snapshot without extending its absolute expiry.

## Policy ownership and failure behavior

Feeds never enter CrowdSec's decision database, signal sharing, community list or
private ban sync. Local/CAPI/synchronized decisions keep their original ownership.
Additional feeds are per-node; enrolling a member does not distribute these lists.

The feed store is a separate `feeds.db` in WAL mode. Source revisions reject late
updates after configuration changes. Source-specific suppression removes only
that source's right to block a single address; another feed or local ban can still
block it. **Unban** continues to remove CrowdSec decisions: it does not silently
create feed exceptions. Use suppression, disable/remove a source or the global
allowlist deliberately. Removing a feed preserves other sources and local bans.

The new table is `inet guardian_feeds`. It never rewrites `guardian`/`guardian6`.
Exact IPs use hash sets; real CIDRs use bounded interval sets. Unreferenced
bounded batches build a new generation and one transaction switches both input
and forward rules. The same configured global allowlist precedes feed drops;
returning from this chain does not override an unrelated firewall's drop.
No host `output`/general outbound-filtering claim is made.

A separate `<module>-feeds.timer` schedules a bounded oneshot worker, not the
existing source-discovery job. One source is refreshed per tick with bounded
retry fairness. Download/parse failures do not renew expiry. Kernel timeouts
ensure old feed blocks cannot survive their absolute validity when the worker
is stopped. A generation uses a conservative earliest transition deadline; on a
worker outage some longer-lived feed claims can therefore stop enforcing early.
This deliberately fails open for optional feeds rather than retaining stale bans;
local CrowdSec protection continues. Temporary suppression expiry is a policy
transition and is reconciled on the next tick, not an instantaneous rebanning SLO.

Desired/applied revisions, generation, error and checked time are shown separately.
A saved ACK is not sufficient: status checks live table metadata. A staged failure
keeps the previous generation; failed application must not be interpreted as a
successful new enforcement policy. Kernel timeouts are conservative and validity
is reported accordingly. Resource limits do not establish capacity on every NS8
node; one-million-entry experiments are not a supported production limit.

## Backup, restore, update and rollback

The existing native backup hook now makes a consistent SQLite API copy of
`feeds.db` beside the CrowdSec and sync snapshots. Feed timers/services are stopped
and manual feed operations serialized before restore. Absolute last-success/expiry
times are restored unchanged; restore never grants a fresh TTL to old content.
Normal startup/update reconciles desired policy against the kernel rather than
restoring kernel handles. Destroy stops owned workers and removes only the owned
feed table. An upgrade from a version without feeds starts without feeds or a
feed table.

A downgrade to a release predating this feature is **not automatic**: before
switching to any version without feed support, run the current version's native action:
`api-cli run module/guardian1/prepare-feed-rollback --data '{"confirm":true}'`
using the verified existing instance ID. Require successful completion: it durably
fences feed mutations/downloads/application under the operation lock, disables
all sources and enforcement, stops/disables only the owned feed timer/service,
verifies removal of only `inet guardian_feeds`, then removes those two unit files
and reloads systemd. Failure retains the fence; correct the cause and retry the
action, never downgrade after a failure. The fence survives restarts and upgrades;
there is no automatic reactivation or supported reactivation action in this
version. Do not delete the marker as part of normal update/restore. Older code
cannot manage the new units. Keep the existing instance ID and prior image
digest, and never use `add-module` as an upgrade. Do not copy a live SQLite
file/WAL by hand. Rehearse this procedure on a disposable instance before using
it on a real node.

## Native actions

Actions are internal NS8 tasks, not new public HTTP routes. Their input schemas
reject unknown fields. Examples below assume a verified existing instance ID;
replace `guardian1` only with that instance, never install a second copy.

```sh
api-cli run module/guardian1/inspect-address --data '{"address":"8.8.8.8"}'
api-cli run module/guardian1/list-feeds --data '{}'
api-cli run module/guardian1/configure-feed --data '{"id":"example","url":"https://example.org/ips.txt","enabled":true,"enforce":false}'
api-cli run module/guardian1/refresh-feed --data '{"id":"example"}'
# Inspect preview/quality and global management allowlist before enabling drops.
api-cli run module/guardian1/configure-feed --data '{"id":"example","enforce":true}'
api-cli run module/guardian1/suppress-feed --data '{"id":"example","address":"8.8.8.8","duration":3600}'
api-cli run module/guardian1/remove-feed --data '{"id":"example"}'
```

`example.org/ips.txt` is an illustrative URL, not a bundled working threat feed.
No feed subscription, download rights or redistribution rights are implied.

## Verification boundaries

Unit regressions cover source revisions, ownership, consistent read transactions,
validation, expiry, transport denials, retry/operation locks and backup copies.
Controlled TLS tests exercise the production transport against owned endpoints.
Opt-in namespace tests exercise actual kernel staging, failures, both hooks,
IPv4/IPv6 hash/CIDR rules, 100k updates and worker-outage hard expiry. CI explicitly
enables that suite rather than counting its default skips as passes.

The native QEMU acceptance uses a controlled public-address route entirely inside
a disposable guest, a generated CA installed only there and a leaf certificate
for the fixture hostname. It invokes native actions and the ordinary downloader
without a TLS/SSRF bypass, tests malformed refresh preservation, the hardened
service, exceptions and overlap with a real independent local ban. Its CA, hosts
row, server and addresses are cleaned up. UI shell/browser fixtures emulate NS8
task responses and are not a substitute for these backend/network tests.

A test program being present is not evidence that a specific run passed. Release
notes must name the tested commit/digest and actual guest results. The two-node lab
(`feed_lifecycle=true`, see `docs/two-node-lab.md`) provides the active-feed cases:
policy/allowlist/suppression, kernel rebuild, native backup/restore, absolute expiry,
100k claims under event load and `prepare-feed-rollback` downgrade with roll-forward.
They count only as a completed run's `result.json` for the exact digest. Their resource
budget (`tests/lab/twolab/feedcases.py`) is measured on a 2 vCPU / 3 GiB guest and is not
a sizing guarantee for other nodes; do not infer capacity from a warm local index benchmark.
