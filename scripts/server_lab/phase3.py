"""Exercise the three final advisory gates in a disposable copy of each origin's workspace."""
import json
import sqlite3
import tempfile
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from pr0tect.advisories import catalog, history, refresh, watch
from pr0tect.coverage import evaluate, scope_for
from pr0tect.exposure import review
from pr0tect.store import Inventory, stamp, utcnow


def publisher_checks(inv, folder, advisory):
    mirror = dict(advisory, id='LAB-MIRROR-1', aliases=[advisory['id']])
    file = folder / 'mirror.json'
    file.write_text(json.dumps(mirror), encoding='utf-8')
    args = inv, 'mirror', 'osv', 'Fictional lab mirror', file
    initial = refresh(*args)
    rows, seconds, reports, feeds = [], [], [], []
    clock = datetime.fromisoformat(initial['checked'].replace('Z', '+00:00'))

    class Finished(Exception):
        pass

    def advance(delay):
        nonlocal clock
        seconds.append(delay)
        clock += timedelta(seconds=delay)
        if len(seconds) == 1:
            file.write_bytes(b'{')
        elif len(seconds) == 2:
            mirror.update(modified='2025-03-01T00:00:00Z')
            mirror['affected'] = [dict(mirror['affected'][0], versions=['demo-2'])]
            file.write_bytes(json.dumps(mirror).encode())
        elif len(seconds) == 3:
            mirror.update(modified='2025-04-01T00:00:00Z', withdrawn='2025-04-01T00:00:00Z',
                          aliases=[], affected=[])
            file.write_bytes(json.dumps(mirror).encode())
        else:
            raise Finished

    def collect(result):
        rows.append(json.loads(result)['status'])
        summary = catalog(inv)
        feeds.append(next(f for f in summary['feeds'] if f['source'] == 'mirror'))
        reports.append(review(inv, 'portal', 'LAB-MIRROR-1'))

    with patch('pr0tect.advisories.time.sleep', side_effect=advance), \
            patch('pr0tect.advisories.utcnow', side_effect=lambda: clock), \
            patch('pr0tect.exposure.utcnow', side_effect=lambda: clock):
        try:
            watch(*args, emit=collect)
        except Finished:
            pass
    entries = catalog(inv)['advisories']
    old = history(inv, 'mirror', 1)['records']['LAB-MIRROR-1']
    return dict(
        refresh=initial['status'] == 'updated' and seconds == [3600]*4 and
            rows == ['unchanged', 'failed', 'updated', 'updated'] and
            feeds[1]['received_age_seconds'] == 3600 and feeds[1]['sha256'] == initial['sha256'] and
            feeds[1]['revision'] == 1 and feeds[2]['received_age_seconds'] == 0 and
            reports[1]['leads'] == 2,
        revisions=len(entries) == 1 and entries[0]['id'] == 'CVE-2099-0001' and
            [r['conflict'] for r in reports] == [False, False, True, True] and
            reports[-1]['withdrawals'] == ['LAB-MIRROR-1'] and
            [r['revision'] for r in history(inv, 'mirror')] == [3, 2, 1] and
            old['packages'][0]['versions'] == ['demo-1'] and not old['withdrawn'])


def coverage_checks(inv, first):
    # Project synthetic enforcement evidence. Never change the live listener or policy.
    now = utcnow().replace(microsecond=0)
    profile = inv.show('portal')
    policy = inv.show('portal', policy=True)
    policy['policy'].update(mode='enforce', expires=stamp(now + timedelta(hours=1)))
    scope = scope_for(profile, policy, first['coverage']['binding']['advisory'])
    paths = scope['listeners']
    checks = [dict(scope=p['scope'], host=p['host'], port=p['port'], binding=scope['binding'],
                   at=stamp(now), supported=True, inspected=True, passed=True) for p in paths]

    def state(results, when=now):
        return evaluate(scope, when, results)['status']

    alternate = state(checks[:1])
    paths[1].update(via='gateway', check='Synthetic alternate')
    result = [state(checks), state(checks[:1]), state([]),
              state([dict(c, supported=False) for c in checks]),
              state([dict(c, inspected=False) for c in checks]),
              state(checks, now + timedelta(minutes=10))]
    paths[1]['via'] = 'direct'
    direct = state(checks)
    scope['expires'] = stamp(now)
    return (alternate == direct == 'partial' and state(checks) == 'unverified' and
            result == ['complete', 'partial', 'unverified', 'unavailable', 'unverified', 'unverified']
            and first['mitigation'] == 'unverified' and inv.show('portal', policy=True)['policy']['mode'] == 'monitor')


def validate(inventory, product, first, advisory):
    with closing(sqlite3.connect(':memory:')) as db, tempfile.TemporaryDirectory() as tmp:
        inventory._db.backup(db)
        db.row_factory = sqlite3.Row
        inv = Inventory(db, inventory.tenant, inventory.user)
        checks = publisher_checks(inv, Path(tmp), deepcopy(advisory))
        checks['coverage'] = coverage_checks(inv, first)
        checks['exit'] = (first['leads'] == 2 and first['investigation'] == 'review needed' and
                          'unconfirmed' in first['conclusion'] and
                          first['window']['intervals'][0]['reason'] == 'missing-inventory')
        print('PHASE3_RESULTS', json.dumps(dict(server=product, accelerated=True,
                                               projected_coverage=True, checks=checks)), flush=True)
        if not all(checks.values()):
            raise RuntimeError('Phase 3 acceptance failure')
