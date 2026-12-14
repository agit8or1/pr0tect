"""Exercise actual 30-second intervals and an isolated HTTPS outage."""
import asyncio
from pathlib import Path
import tempfile

from lab_support import Account
from pr0tect.certificates import LabTLS
from pr0tect.gateway import Gateway
from pr0tect.health_watch import Watch
from pr0tect.lab import echo, rehearsal, request
from pr0tect.onboarding import Wizard
from pr0tect.maintenance import change
from pr0tect.store import utcnow
from pr0tect.profile import _utc


async def exercise(state, inv, base):
    origin = LabTLS(state,inv,'origin')
    origin.refresh()

    async def listen(port):
        return await asyncio.start_server(echo,'127.0.0.1',port,ssl=origin.context)

    changes = asyncio.Queue()

    async def expect(event, timeout=40):
        msg = await asyncio.wait_for(changes.get(),timeout)
        print(msg,flush=True)
        if msg['event'] != event:
            raise RuntimeError(f'Expected {event}')
        reply = await asyncio.to_thread(request,base.port,base.tls.public_root,'GET','/preview')
        if reply[0] != 200:
            raise RuntimeError('The independent service was disrupted.')

    server = await listen(0)
    try:
        port = server.sockets[0].getsockname()[1]
        wizard = Wizard(inv,f'https://origin.atlas.example:{port}',origin.public_root)
        report = await wizard.test(dict(service='billing',hostname='billing.test',
            product='IIS',build='test',owner='Lab',path='/preview'))
        wizard.save(report['ticket'])
        gw = Gateway(state,inv,'billing',origin.public_root)
        await gw.start()
        try:
            watch = Watch(gw,30,emit=changes.put_nowait)
            try:
                await watch.start()
                await expect('healthy')
                window = change(inv,'billing',1)['window']
                await expect('maintenance',10)
                server.close()
                await server.wait_closed()
                await expect('failing',70)
                if utcnow() < _utc(window['end']) or watch.snapshot()['recent']['total'] != 2:
                    raise RuntimeError('A maintenance interval counted as downtime.')
                await expect('down')
                server = await listen(port)
                await expect('recovered')
                summary = watch.snapshot()
                if (summary['recent'] != dict(passed=2,total=4)
                        or (summary['last_recovery_seconds'] or 0) < 59
                        or summary['attention']):
                    raise RuntimeError('Recovery summary did not match the outage.')
                if not gw.server.is_serving():
                    raise RuntimeError('Monitor stopped during outage.')
                if any(r['kind']=='request' for r in inv.events('billing')['events']):
                    raise RuntimeError('Probe counted as ordinary traffic.')
            finally:
                await watch.close()
        finally:
            await gw.close()
    finally:
        server.close()
        await server.wait_closed()


async def main():
    with tempfile.TemporaryDirectory() as directory:
        state = Path(directory)/'lab'
        with Account(state).open() as inv:
            async with rehearsal(state,inv) as base:
                await exercise(state,inv,base)
    print('HTTPS outage and recovery passed.')


if __name__ == '__main__':
    asyncio.run(main())
