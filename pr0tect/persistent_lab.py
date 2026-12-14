"""A restartable, authenticated HTTPS lab with a fixed synthetic origin."""
import asyncio
import json
import signal
from pathlib import Path

from .certificates import LabTLS
from .gateway import Gateway
from .lab import HOST, ORIGIN, ROOT, echo, profile, request
from .policy import load_policy
from .profile import Invalid
from .store import digest

PORT = 18443


def prepare(inv):
    """Approve only the bundled fixture in a fresh workspace, in one transaction."""
    inv.require(admin=True)
    if inv.tenant != 'atlas':
        raise Invalid('Use a dedicated atlas lab workspace.')
    policy = load_policy((ROOT/'examples/portal-policy.json').read_bytes(),inv.tenant)
    with inv._write():
        if inv.snapshot()['services']:
            raise Invalid('Prepare requires an empty lab workspace.')
        for host in (ORIGIN,HOST):
            raw = profile(host,PORT)
            inv._insert_revision(inv.inspect(raw)['profile'],0,'Synthetic HTTPS lab',digest(raw))
        inv._insert_revision(policy,0,'Synthetic monitor routes',None)
        inv._event('portal','lab_prepared',dict(operator=inv.user))


def verify(inv):
    inv.require(admin=True)
    if inv.tenant != 'atlas':
        raise Invalid('Use a dedicated atlas lab workspace.')
    for key,host in [('origin',ORIGIN),('portal',HOST)]:
        record = inv.show(key)
        doc = record['profile']
        if (not doc.get("observations") or not isinstance(doc["observations"][0],dict)
                or "observed_at" not in doc["observations"][0]):
            raise Invalid("Missing lab profile evidence.")
        expected = json.loads(profile(host,PORT))
        expected['reviewed_on'] = doc.get('reviewed_on')
        expected['observations'][0]['observed_at'] = doc['observations'][0]['observed_at']
        raw = json.dumps(expected).encode()
        if (doc != inv.inspect(raw)['profile'] or digest(raw) != record['approved_sha256']
                or record['revision'] != 1):
            raise Invalid('Unexpected lab profile. Review the saved workspace.')
    policy = inv.show('portal',policy=True)
    if (policy['revision'] != 1 or policy['policy'] !=
            load_policy((ROOT/'examples/portal-policy.json').read_bytes(),inv.tenant)):
        raise Invalid('Expected the original lab monitor policy.')
    if not inv._db.execute("""SELECT 1 FROM events WHERE tenant=? AND service='portal'
                             AND kind='lab_prepared'""",(inv.tenant,)).fetchone():
        raise Invalid('Use a workspace prepared for this exercise.')


async def run(state, inv, *, setup=False, once=False, stop=None):
    if setup:
        prepare(inv)
    verify(inv)
    origin = LabTLS(state,inv,'origin')
    origin.refresh()
    server = await asyncio.start_server(echo,'127.0.0.1',PORT,ssl=origin.context,
                                        ssl_handshake_timeout=3)
    async with server:
        gateway = Gateway(state,inv,'portal',origin.public_root)
        info = await gateway.start(19443)
        refresh = asyncio.create_task(origin.watch())
        try:
            async def get(host):
                return await asyncio.to_thread(request,gateway.port,gateway.tls.public_root,
                                               'GET','/preview',headers={'Host':host})
            valid,wrong = await get(HOST),await get('other.example')
            if info['mode']!='monitor' or valid[0]!=200 or valid[2]!=b'lab response' or wrong[0]!=421:
                raise Invalid('The persistent lab startup check failed.')
            with inv._write():
                inv._event('portal','lab_started',dict(operator=inv.user,mode='monitor'))
                starts = inv._db.execute("""SELECT count(*) FROM events WHERE tenant=?
                            AND service='portal' AND kind='lab_started'""",(inv.tenant,)).fetchone()[0]
            summary = dict(mode='monitor',address=info['address'],port=info['port'],
                           profile_revision=info['profile_revision'],policy_revision=info['policy_revision'],
                           starts=starts,certificate=info['sha256'],status=valid[0],refused=wrong[0])
            if not once:
                print(json.dumps(summary),flush=True)
                if stop is not None:
                    await stop.wait()
                else:
                    loop = asyncio.get_running_loop()
                    done = asyncio.Event()
                    loop.add_signal_handler(signal.SIGTERM,done.set)
                    try:
                        await done.wait()
                    finally:
                        loop.remove_signal_handler(signal.SIGTERM)
            return dict(summary,stopped=True)
        finally:
            refresh.cancel()
            await asyncio.gather(refresh,return_exceptions=True)
            await gateway.close()


def healthy(state):
    """Docker checks the configured lab route using only the public trust file."""
    from http.client import HTTPException
    try:
        status,_,body = request(19443,state/'lab-ca-atlas'/'trust.pem','GET','/preview',headers={'Host':HOST})
        return status==200 and body==b'lab response'
    except (HTTPException,OSError,Invalid):
        return False


if __name__ == '__main__':
    raise SystemExit(0 if healthy(Path('/var/lib/pr0tect/private/lab')) else 1)
