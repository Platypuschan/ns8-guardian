"""Optional feed-lifecycle acceptance on the hub (disposable guest only), written against the abstract hub interface.

Extra hub operations (GuestOps in guestops.py; labelled mock in qa/test_two_node_lab_feed_lifecycle.py):
feed_api(action, data), feed_fixture_up/down/body/mode, start_feed_worker, nft_delete_feed_table, feed_table_present,
feed_marker_present, feed_units_present, feed_elements, set_allowlist/allowlist, local_ban, now, backup_rebind,
backup_now (with `paths`), restore_native, feed_sampler_start/stop, update_module, image_digest, previous_image_digest.

Every case records an explicit pass/fail; an exception is a failure, never a skip. The downgrade case runs last
because prepare-feed-rollback leaves a permanent fence on the instance."""
from . import evidence as ev
from .cases import FEED_CASES  # noqa: F401  (re-exported)
from .scenario import Scenario, wait_until, _decision, _require, I_UPDATE_BAN, J_UPDATE_POST

FEED_SERVER = '11.23.45.2'
FEED_A = '11.23.45.3'        # in the long-lived feed, enforced
FEED_B = '11.23.45.4'        # in the long-lived feed, source-suppressed
FEED_C = '11.23.45.5'        # only in the short-lived (300 s) expiry feed
FEED_V6 = '2001:4860:abcd::2'
FEED_URL = 'https://guardian-feed-fixture.example.net/'
FEED_ID, EXPIRY_ID = 'lab-feed', 'lab-expiry'
LOAD_IPS = ['198.51.100.%d' % n for n in range(50, 58)]   # decisions only: not probed
FIXED_LINES = 3                                   # FEED_A, FEED_B and one IPv6 line in every fixture body
CLAIM_LIMIT = 100000                              # feeds.MAX_ENTRIES: unique stored claims over all feeds
GENERATED = CLAIM_LIMIT - FIXED_LINES             # 99997 -> exactly 100000 stored claims, the advertised maximum

# Kernel elements are asserted EXACTLY (stored claims - suppressed), not against a floor.
# Target budget on the 2 vCPU / 3 GiB lab guest for 100k global claims under core load (documented in docs/ip-feeds.md).
BUDGET = {'apply_wall_s_max': 300, 'min_mem_available_kib_min': 262144, 'local_ban_latency_s_max': 120,
          'feeds_db_bytes_max': 64 * 1024 * 1024}



def _feed(hub, feed_id):
    for row in hub.feed_api('list-feeds', {})['feeds']:
        if row['id'] == feed_id:
            return row
    raise ev.EvidenceError('feed %s lost' % feed_id)


def _state(row):
    return {k: row[k] for k in ('id', 'enabled', 'enforce', 'count', 'last_success', 'expires_at', 'max_age')}


def _applied(hub):
    runtime = hub.feed_api('list-feeds', {}).get('runtime', {})
    return runtime.get('state') == 'applied' and hub.feed_table_present()


def run_feed_lifecycle(hub, previous_digest, target_digest, clock, report):
    sc = Scenario(hub, None, None, clock, report)
    ctx = {}

    def units_ok():
        try:
            ev.assert_units_active(hub.units())
            return True
        except (ev.EvidenceError, OSError, RuntimeError):
            return False

    def enforced(address, expect_blocked, timeout=150):
        ok = wait_until(clock, lambda: hub.reachable(address) is (not expect_blocked), timeout, 5)
        _require(ok, '%s is %s instead of %s' % (address, 'reachable' if expect_blocked else 'dropped', 'dropped' if expect_blocked else 'reachable'))

    def require_policy():
        _require(ctx.get('policy'), 'feed policy case did not pass; later feed cases have no premise')

    def policy():
        hub.prepare_attacker()
        hub.feed_fixture_up([FEED_A, FEED_B, FEED_C])
        hub.feed_fixture_body('feed', [FEED_A, FEED_B])
        ctx['allowlist'] = hub.allowlist()
        hub.feed_api('configure-feed', {'id': FEED_ID, 'url': FEED_URL + 'feed', 'enabled': True, 'interval': 300})
        _require(hub.feed_api('refresh-feed', {'id': FEED_ID}).get('downloaded') is True, 'preview download failed')
        claims = hub.feed_api('inspect-address', {'address': FEED_A})['claims']
        _require(any(c['kind'] == 'feed' and not c['effective'] for c in claims), 'preview claim missing or already effective')
        _require(hub.reachable(FEED_A) and not hub.feed_table_present(), 'preview must not enforce or create a firewall table')
        hub.feed_api('configure-feed', {'id': FEED_ID, 'enforce': True})
        hub.start_feed_worker()
        _require(wait_until(clock, lambda: _applied(hub), 150, 5), 'feed policy never reported applied')
        enforced(FEED_A, True)
        enforced(FEED_B, True)
        # global allowlist wins over feed drops
        hub.set_allowlist(ctx['allowlist'] + [FEED_A])
        enforced(FEED_A, False)
        _require(hub.feed_api('inspect-address', {'address': FEED_A}).get('allowlisted') is True, 'inspect-address does not show the allowlist')
        hub.set_allowlist(ctx['allowlist'])
        hub.start_feed_worker()
        enforced(FEED_A, True)
        # source-specific suppression, then an independent local ban on the same address
        hub.feed_api('suppress-feed', {'id': FEED_ID, 'address': FEED_B, 'duration': 3600})
        enforced(FEED_B, False)
        _require(any(c['kind'] == 'feed' and c['suppressed'] for c in hub.feed_api('inspect-address', {'address': FEED_B})['claims']), 'suppression not shown')
        hub.local_ban(FEED_B)
        _require(wait_until(clock, lambda: _decision(hub, FEED_B) is not None, 90), 'independent local ban never became a decision')
        enforced(FEED_B, True)
        hub.unban(FEED_B)
        enforced(FEED_B, False)
        enforced(FEED_A, True)
        ctx['policy'] = True
        return {'feed': _state(_feed(hub, FEED_ID)), 'allowlist_wins': True, 'suppression_independent_of_local_ban': True,
                'enforced_address': FEED_A, 'suppressed_address': FEED_B}
    sc.case('feed_policy_enforcement', policy)

    def kernel_rebuild():
        require_policy()
        hub.nft_delete_feed_table()
        _require(not hub.feed_table_present(), 'test could not remove the feed table')
        enforced(FEED_A, False, 30)
        hub.start_feed_worker()
        _require(wait_until(clock, lambda: _applied(hub), 150, 5), 'feed table was not rebuilt by the worker (no applied state/table)')
        enforced(FEED_A, True)
        enforced(FEED_B, False)
        return {'kernel_table_deleted': True, 'rebuilt_from_desired_state': True, 'feed': _state(_feed(hub, FEED_ID))}
    sc.case('feed_kernel_rebuild', kernel_rebuild)

    def backup_restore():
        require_policy()
        before = _state(_feed(hub, FEED_ID))
        _require(any(c['suppressed'] for c in hub.feed_api('inspect-address', {'address': FEED_B})['claims']), 'suppression missing before backup')
        hub.backup_rebind()
        info = hub.backup_now()
        _require('/state/backup/feeds.db' in info.get('paths', []), 'native snapshot lacks a consistent feeds.db copy')
        result = hub.restore_native(info)
        _require(result['module_uuid_after'] == result['module_uuid_before'], 'restored instance has a different module UUID')
        _require(wait_until(clock, units_ok, 300, 10), 'restored units not active')
        hub.start_feed_worker()
        after = _state(_feed(hub, FEED_ID))
        _require(before == after, 'feed state changed over restore (absolute expiry/TTL must not be extended): %s != %s' % (before, after))
        _require(any(c['suppressed'] for c in hub.feed_api('inspect-address', {'address': FEED_B})['claims']), 'suppression lost over restore')
        _require(wait_until(clock, lambda: _applied(hub), 180, 5), 'restored feed policy never applied (kernel not rebuilt)')
        enforced(FEED_A, True)
        enforced(FEED_B, False)
        return {'restore_method': result['restore_method'], 'restore_exit_code': result['restore_exit_code'],
                'backup_snapshot': info['snapshot'], 'backup_contains_feeds_db': True, 'feed_state_before': before,
                'feed_state_after': after, 'kernel_rebuilt_after_restore': True,
                'note': 'NS8 cluster backup/restore-module of an instance with an enforcing feed; not a VM disk snapshot'}
    sc.case('feed_native_backup_restore', backup_restore)

    def absolute_expiry():
        require_policy()
        hub.feed_fixture_body('expiry', [FEED_C])
        hub.feed_api('configure-feed', {'id': EXPIRY_ID, 'url': FEED_URL + 'expiry', 'enabled': True, 'enforce': True, 'interval': 300, 'max_age': 300})
        _require(hub.feed_api('refresh-feed', {'id': EXPIRY_ID}).get('downloaded') is True, 'expiry feed download failed')
        hub.start_feed_worker()
        enforced(FEED_C, True)
        first = _feed(hub, EXPIRY_ID)
        hub.feed_fixture_mode('expiry', 'error')
        failed = hub.feed_api('refresh-feed', {'id': EXPIRY_ID})
        _require(failed.get('downloaded') is False and failed.get('error'), 'a failing source was reported as a success')
        _require(_feed(hub, EXPIRY_ID)['expires_at'] == first['expires_at'] and _feed(hub, EXPIRY_ID)['last_success'] == first['last_success'],
                 'failed refresh extended the absolute expiry (TTL extension)')
        _require(wait_until(clock, lambda: hub.now() > first['expires_at'] + 5, 420, 10), 'expiry time never reached')
        _require(wait_until(clock, lambda: hub.reachable(FEED_C), 180, 10), 'expired feed claim still dropped traffic after its absolute expiry')
        hub.feed_api('refresh-feed', {'id': EXPIRY_ID})
        last = _feed(hub, EXPIRY_ID)
        _require(last['expires_at'] == first['expires_at'], 'expiry changed after repeated failures (TTL extension)')
        hub.start_feed_worker()
        enforced(FEED_A, True)
        hub.feed_api('remove-feed', {'id': EXPIRY_ID})
        return {'expires_at': first['expires_at'], 'last_success': first['last_success'], 'dropped_until_expiry': True,
                'released_after_expiry': True, 'failed_refresh_extended_ttl': False, 'long_lived_feed_still_enforced': True}
    sc.case('feed_absolute_expiry', absolute_expiry)

    def resources():
        require_policy()
        small = _feed(hub, FEED_ID)['count']
        _require(small == FIXED_LINES, 'small feed holds %d claims, expected %d' % (small, FIXED_LINES))
        _require(any(c['suppressed'] for c in hub.feed_api('inspect-address', {'address': FEED_B})['claims']), 'premise: %s must be suppressed' % FEED_B)
        _require(wait_until(clock, lambda: _applied(hub), 120, 5), 'small feed generation not applied before the load')
        baseline = hub.feed_elements()    # allowlist sets + the unsuppressed small claims (FEED_A, IPv6)
        expected = baseline - (FIXED_LINES - 1) + CLAIM_LIMIT - 1       # replace those 2 by 100000 claims minus the 1 suppressed
        hub.feed_fixture_body('feed', [FEED_A, FEED_B], GENERATED)
        hub.feed_sampler_start()
        started = hub.now()
        try:
            for ip in LOAD_IPS:                     # core load: ban events keep arriving while the big snapshot is imported
                hub.ban_by_events(ip, 6)
            downloaded = hub.feed_api('refresh-feed', {'id': FEED_ID})
            _require(downloaded.get('downloaded') is True, 'large feed download failed: %s' % downloaded.get('error'))
            hub.start_feed_worker()
            probe_started = hub.now()
            hub.ban_by_events(J_UPDATE_POST, 6)
            _require(wait_until(clock, lambda: _decision(hub, J_UPDATE_POST) is not None, BUDGET['local_ban_latency_s_max'], 3),
                     'new local ban took longer than the %d s budget under feed load' % BUDGET['local_ban_latency_s_max'])
            latency = hub.now() - probe_started
            _require(wait_until(clock, lambda: _applied(hub), BUDGET['apply_wall_s_max'], 5), 'large feed generation never applied within budget')
            applied_after = hub.now() - started
            _require(wait_until(clock, lambda: not hub.reachable(FEED_A) and not hub.reachable(J_UPDATE_POST), 90, 5), 'enforcement not effective with the large feed')
            _require(wait_until(clock, lambda: all(_decision(hub, ip) is not None for ip in LOAD_IPS), 120, 5), 'load bans not all decided')
            wait_until(clock, lambda: hub.feed_elements() == expected, 60, 5)
        finally:
            sample = hub.feed_sampler_stop()
        elements = hub.feed_elements()
        rows = hub.feed_api('list-feeds', {})['feeds']
        stored = sum(r['count'] for r in rows)
        suppressed = sum(1 for c in hub.feed_api('inspect-address', {'address': FEED_B})['claims'] if c['suppressed'])
        failures = []
        if stored != CLAIM_LIMIT or _feed(hub, FEED_ID)['count'] != CLAIM_LIMIT:
            failures.append('stored claims %d (feed %d), expected exactly %d' % (stored, _feed(hub, FEED_ID)['count'], CLAIM_LIMIT))
        if suppressed != 1:
            failures.append('expected exactly the 1 suppressed claim, saw %d' % suppressed)
        if elements != expected:
            failures.append('kernel elements %d, expected exactly %d (= baseline %d + stored claims - suppressed - old claims)' % (elements, expected, baseline))
        if applied_after > BUDGET['apply_wall_s_max']:
            failures.append('apply wall %.0f s over budget' % applied_after)
        if sample['min_mem_available_kib'] < BUDGET['min_mem_available_kib_min']:
            failures.append('memory budget broken: MemAvailable minimum %d KiB' % sample['min_mem_available_kib'])
        if sample['feeds_db_bytes'] > BUDGET['feeds_db_bytes_max']:
            failures.append('feeds.db %d bytes over budget' % sample['feeds_db_bytes'])
        access = hub.management_access()
        if not all(access.values()):
            failures.append('management access degraded under load: %s' % access)
        _require(not failures, '; '.join(failures))
        hub.unban(J_UPDATE_POST)
        for ip in LOAD_IPS:
            hub.unban(ip)
        hub.feed_fixture_body('feed', [FEED_A, FEED_B])           # back to the small snapshot for the following cases
        hub.feed_api('refresh-feed', {'id': FEED_ID})
        hub.start_feed_worker()
        return {'claims_stored': stored, 'claims_suppressed': suppressed, 'kernel_baseline': baseline, 'kernel_elements': elements,
                'kernel_feed_elements': elements - (baseline - (FIXED_LINES - 1)), 'claim_limit': CLAIM_LIMIT, 'generated_entries': GENERATED, 'apply_wall_s': round(applied_after, 1),
                'local_ban_latency_s': round(latency, 1), 'sampler': sample, 'budget': BUDGET, 'management_access': access,
                'core_load': '%d addresses x 6 events during import' % len(LOAD_IPS),
                'guest': '2 vCPU / 3 GiB lab guest, not a production sizing statement'}
    sc.case('feed_resource_100k', resources)

    def downgrade():
        _require(previous_digest, 'previous digest (pre-feed release) required')
        before = {'uuid': hub.module_uuid(), 'epoch': hub.hybrid_state()['epoch']}
        hub.ban_by_events(I_UPDATE_BAN)
        _require(wait_until(clock, lambda: _decision(hub, I_UPDATE_BAN) is not None and ev.nft_has_ip(hub.nft(), I_UPDATE_BAN), 120), 'probe ban not enforced before the downgrade')
        reply = hub.feed_api('prepare-feed-rollback', {'confirm': True})
        _require(reply.get('prepared') is True, 'prepare-feed-rollback did not report prepared')
        _require(hub.feed_marker_present(), 'rollback fence marker missing after prepare')
        _require(not hub.feed_table_present(), 'firewall table inet guardian_feeds still present after prepare-feed-rollback')
        _require(not hub.feed_units_present(), 'feed units still installed after prepare-feed-rollback')
        _require(all(not r['enabled'] and not r['enforce'] for r in hub.feed_api('list-feeds', {})['feeds']), 'feeds still enabled/enforcing after prepare')

        def step(digest, label):
            hub.update_module('ghcr.io/platypuschan/guardian@' + digest)
            _require(wait_until(clock, units_ok, 400, 10), '%s: units not active after update-module' % label)
            _require(hub.image_digest() == digest, '%s: running digest is not the requested one' % label)
            _require(hub.module_uuid() == before['uuid'], '%s: module UUID changed' % label)
            _require(hub.hybrid_state()['epoch'] == before['epoch'], '%s: hub epoch changed by a plain update' % label)
            _require(wait_until(clock, lambda: _decision(hub, I_UPDATE_BAN) is not None, 120), '%s: ban lost across update-module' % label)
            _require(wait_until(clock, lambda: ev.nft_has_ip(hub.nft(), I_UPDATE_BAN), 90), '%s: ban missing in nftables' % label)
            _require(not hub.feed_table_present(), '%s: feed firewall table present (fence broken or reactivation; table must stay absent)' % label)
            _require(wait_until(clock, lambda: not hub.sync_status().get('stale'), 240), '%s: sync stale' % label)
        step(previous_digest, 'downgrade')
        step(target_digest, 'roll-forward')
        _require(hub.previous_image_digest() == previous_digest, 'PREV_IMAGE_DIGEST does not record the downgrade digest')
        _require(hub.feed_marker_present(), 'rollback fence marker gone after roll-forward (reactivation without a supported action)')
        try:
            hub.feed_api('configure-feed', {'id': 'lab-after', 'url': FEED_URL + 'feed', 'enabled': True})
        except RuntimeError:
            pass
        else:
            raise ev.EvidenceError('feed configuration accepted after roll-forward: fence did not hold (reactivation)')
        hub.ban_by_events(J_UPDATE_POST)
        _require(wait_until(clock, lambda: _decision(hub, J_UPDATE_POST) is not None and ev.nft_has_ip(hub.nft(), J_UPDATE_POST), 120), 'event ingest broken after roll-forward')
        for ip in (I_UPDATE_BAN, J_UPDATE_POST):
            hub.unban(ip)
        return {'rolled_back_to': previous_digest, 'rolled_forward_to': target_digest, 'prepare_feed_rollback': reply,
                'fence_persists_after_roll_forward': True, 'feed_table_absent_throughout': True, 'ban_survived_both_directions': True,
                'uuid_unchanged': True, 'epoch_unchanged': True, 'new_ban_after_roll_forward': True,
                'method': 'prepare-feed-rollback, then cluster update-module to a pre-feed digest and back (not a backup restore)'}

    # the fixture is only needed by the cases above; always tear it down before the fence-leaving downgrade case
    hub.feed_fixture_down()
    sc.case('feed_downgrade_rollforward', downgrade)
