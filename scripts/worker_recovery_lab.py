"""Exercise a single worker loss in a 40-process, loopback-only monitor pool."""
import asyncio
import json
from pathlib import Path
import ssl
import tempfile

from capacity_lab import Client, child, require, serve_origin
from lab_support import Account, save
from pr0tect.certificates import LabTLS
from pr0tect.lab import HOST, ORIGIN, ROOT, profile
from pr0tect.pool import Pool
from pr0tect.store import stamp, utcnow


async def wait_for(check):
    for _ in range(500):
        if check():
            return
        await asyncio.sleep(.02)
    raise RuntimeError('Worker recovery did not settle.')


async def measure(state, inv, ca):
    pool = Pool(state, inv, 'portal', ca, 40, connections=32, event_wal=True, session_requests=8)
    clients = []
    contexts = {}
    for proto in ('http/1.1', 'h2'):
        ctx = ssl.create_default_context(cafile=ca)
        ctx.set_alpn_protocols([proto])
        contexts[proto] = ctx

    async def connect(index):
        proto = 'h2' if index % 2 else 'http/1.1'
        client = await Client.connect(pool.port, contexts[proto], proto)
        clients.append(client)
        return client

    async def exchange(group, kind, expected):
        await asyncio.wait_for(asyncio.gather(*(c.request(kind) for c in group)), 15)
        await wait_for(lambda: sum(s.committed for s in pool.slots) == expected)

    def surviving():
        return [c for c in clients if not c.reader.at_eof() and not c.writer.is_closing()]

    try:
        info = await pool.start()
        for i in range(10):
            group = await asyncio.gather(*(connect(k) for k in range(40)))
            await exchange(group, 'read', (i+1)*40)
        require(all(s.active == 10 for s in pool.slots), 'Uneven distribution')
        first = pool.slots[0]
        first.process.kill()
        await wait_for(lambda: first.generation == 2 and first.ready)
        await wait_for(lambda: len(surviving()) <= 390)
        live = surviving()
        require(len(live) == 390 and first.interrupted == 10, 'Unexpected interruption count')
        await exchange(live, 'json', 790)
        replacement = await asyncio.gather(*(connect(k) for k in range(10)))
        await exchange(live + replacement, 'read', 1190)
        result = pool.status()
        require(result['recoveries'] == 1 and result['interrupted'] == 10 and result['ready'] == 40,
                'Unexpected worker restart or incomplete recovery')
        require(all(s.active == 10 for s in pool.slots), 'Unbalanced after replacement')
        require(not any(result[k] for k in ('rejected', 'write_errors', 'gaps', 'findings')), 'Audit failure')
        # Verify persistent history when ordinary events are already dominated by requests.
        events = inv.events('portal', workers_only=True)['events']
        require([e['kind'] for e in events] == ['worker_recovered', 'worker_exit'], 'Missing lifecycle')
        recovered, lost = [e['metadata'] for e in events]
        require(all(e['pool_id'] == info['pool_id'] and e['worker'] == 1 and
                    e['policy_revision'] == info['policy_revision'] for e in (recovered, lost)),
                'Unexpected worker or policy')
        require(lost['generation'] == 1 and lost['interrupted'] == 10 and lost['audit_gap_possible']
                and recovered['generation'] == 2 and recovered['recovery_ms'] == first.last_recovery_ms,
                'Recovery metadata mismatch')
        return dict(policy_revision=info['policy_revision'],profile_revision=info['profile_revision'],
                    at=stamp(utcnow()), workers=40, connections=len(clients)-len(replacement),
                    preserved=len(live), reconnected=len(replacement), recovery_ms=first.last_recovery_ms,
                    committed=sum(s.committed for s in pool.slots), rejected=result['rejected'],
                    write_errors=result['write_errors'], audit_gap_possible=lost['audit_gap_possible'])
    finally:
        for client in clients:
            client.writer.close()
        await pool.close()


def reopened(inv, result):
    """Verify retained evidence through a new authenticated database connection."""
    events = inv.events('portal',workers_only=True)['events']
    require([e['kind'] for e in events] == ['worker_recovered','worker_exit'], 'Lost lifecycle history')
    recovered, interrupted = [e['metadata'] for e in events]
    require(recovered['pool_id'] == interrupted['pool_id'] and
            recovered['generation'] == 2 and interrupted['generation'] == 1 and
            recovered['recovery_ms'] == result['recovery_ms'] and
            interrupted['interrupted'] == result['reconnected'] and
            interrupted['audit_gap_possible'] is True and
            all(e['worker']==1 and e['policy_revision']==result['policy_revision']
                for e in (recovered,interrupted)), 'Lifecycle mismatch after reopen')
    rows = inv._db.execute("""SELECT metadata FROM events
        WHERE tenant=? AND service='portal' AND kind='request' ORDER BY id DESC LIMIT 1001""",
        (inv.tenant,)).fetchall()
    require(len(rows) == min(result['committed'],1000), 'Unexpected retained request count')
    seen, replacement = set(), 0
    for row in rows:
        event = json.loads(row[0])
        require(event['policy_revision']==result['policy_revision'] and
                event['profile_revision']==result['profile_revision'] and
                event['status']==200 and not any(event[key] for key in ('lost_events','matches','gaps')),
                'Unexpected policy or audit outcome after reopen')
        seen.add(event['worker'])
        if event['generation']==2 and event['worker']==1:
            replacement += 1
        else:
            require(event['generation']==1,'Unexpected generation')
    require(seen == set(range(1,41)) and replacement==result['reconnected'],
            'Missing worker or replacement records after reopen')
    return dict(requests_retained=len(rows),workers_retained=len(seen),replacement_commits=replacement,
                lifecycle_retained=True,policy_consistent=True)


def run():
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)/'inventory'
        account = Account(state)
        with account.open() as inv:
            save(inv, profile(ORIGIN, 8443))
            tls = LabTLS(state, inv, 'origin')
            tls.refresh()
        with child([], serve_origin, tls.live) as (_, port):
            with account.open() as inv:
                save(inv, profile(HOST, port))
                inv.save_policy((ROOT/'examples/portal-policy.json').read_bytes(), 0, 'Recovery exercise')
                result = asyncio.run(measure(state, inv, tls.public_root))
        with account.open() as inv:
            result['reopened'] = reopened(inv,result)
        return result


if __name__ == '__main__':
    print(json.dumps(run()))
