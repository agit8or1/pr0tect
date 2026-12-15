"""Signed pilot rollback during live synthetic traffic in the capacity harness."""
import asyncio
from datetime import timedelta
import time

import capacity_lab as lab
from pilot_support import Pilot
from pr0tect.coverage import fingerprint
from pr0tect.rollout import Stage

LOAD = lab.Shape(4,8,199,260)
SMOKE_SECONDS = 10
TARGET_SECONDS = 45
require = lab.require


def prepare(stack, port):
    fixture = Pilot()
    fixture.addCleanup = stack.callback
    fixture.setUp()
    fixture.prepare(port)
    token = fixture.bundle()
    stage = Stage(fixture.inv,'portal',fixture.trust)
    stage.monitor(token)
    return fixture.state, fixture.inv, stage


def change(stage, command):
    mode = stage.state['mode']
    if command == 'promote' and mode == 'monitor':
        until = lab.stamp(lab.utcnow()+timedelta(minutes=10))
        stage.promote(fingerprint([stage.summary(),until]),until)
    elif command == 'rollback' and mode == 'enforce':
        stage.rollback(stage.state['bundle']['data']['digest'],'false-positive')
    else:
        raise RuntimeError('Invalid recovery transition')
    return dict(mode=stage.state['mode'])


async def measure(connect, channel, seconds):
    clients = []

    async def ask(command):
        # Blocking SSH round trips must not stall the background load generator.
        return await asyncio.to_thread(channel.request,command)

    async def settled(count, minimum, exact=True):
        async with asyncio.timeout(10):
            while True:
                report = await ask('stats')
                if report['connections'] == count and report['observed'] >= minimum:
                    require(not exact or report['observed'] == minimum,'Unexpected audit count')
                    require(report['gaps'] == report['lost'] == 0,'Missing audit or inspection')
                    return report
                await asyncio.sleep(.02)

    async def control(method, expected):
        async with asyncio.timeout(10):
            client = await connect()
            try:
                status, body = await client.exchange(method,b'/preview',b'')
                require(status == expected and body == (b'lab response' if expected==200 else b''),
                        'Unexpected control response')
                return status
            finally:
                client.writer.close()
                await client.writer.wait_closed()

    try:
        await control(b'GET',200)
        await control(b'POST',200)
        await settled(0,2)
        require((await ask('promote'))['mode']=='enforce','Trial was not enforced')
        await control(b'POST',403)
        await settled(0,3)
        for start in range(0,LOAD.connections,10):
            group = [connect() for _ in range(min(10,LOAD.connections-start))]
            clients.extend(await asyncio.gather(*group))
        await lab.traffic(clients,2,LOAD)
        await settled(LOAD.connections,3+2*LOAD.rate)
        await ask('reset')
        async with asyncio.TaskGroup() as tasks:
            load = tasks.create_task(lab.traffic(clients,seconds,LOAD))
            await settled(LOAD.connections,5*LOAD.rate,False)
            denied = await control(b'POST',403)
            before = (await settled(LOAD.connections,5*LOAD.rate+1,False))['observed']
            require(not load.done(),'Background load ended before rollback')
            start = time.perf_counter()
            mode = (await ask('rollback'))['mode']
            restored = await control(b'POST',200)
            latency = time.perf_counter()-start
            after = (await settled(LOAD.connections,before+1,False))['observed']
            require(not load.done(),'Background load ended during rollback')
        result = load.result()
        stats = await settled(LOAD.connections,result['requests']+2)
        require(stats['errors']==1 and stats['observed']>after and mode=='quarantined',
                'Unexpected decisions, stopped traffic or missing quarantine')
        return dict(seconds=seconds,background=result['requests'],rate=result['rate'],connections=stats['connections'],
                    observed=stats['observed'],gaps=stats['gaps'],lost=stats['lost'],errors=stats['errors'],
                    before=before,after=after,control=[denied,restored],mode=mode,
                    rollback_ms=round(latency*1000,3))
    finally:
        for client in clients:
            client.writer.close()
        await asyncio.gather(*(c.writer.wait_closed() for c in clients),return_exceptions=True)


def summarize(rows, seconds):
    require(seconds in (SMOKE_SECONDS,TARGET_SECONDS),'Unexpected recovery duration')
    require([r['protocol'] for r in rows] == ['http/1.1','h2'],'Missing recovery protocol')
    for row in rows:
        require(row['control']==[403,200] and row['mode']=='quarantined'
                and row['connections']==LOAD.connections and row['seconds']==seconds
                and row['background']==LOAD.rate*seconds
                and row['observed']==row['background']+2 and row['gaps']==row['lost']==0
                and row['errors']==1 and 5*LOAD.rate < row['before'] < row['after'] < row['observed']
                and 0 < row['rate'] <= LOAD.rate and 0 < row['rollback_ms'] < float('inf'),
                'Incomplete recovery evidence')
    return all(r['rollback_ms'] <= 30000 and r['rate'] >= 250 for r in rows)
