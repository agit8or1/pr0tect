"""Opt-in CISA KEV scheduler and persistence check. No service or administrator login."""
import asyncio
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from pr0tect import managed
from pr0tect.intel_feeds import verify_db


async def verify(root):
    app = managed.GatewayAdmin(root,root)
    engine = app.intelligence
    for name in engine.state['jobs']:
        await engine.request('schedule',dict(name=name,op='pause'),'isolated-test')
    await engine.request('schedule',dict(name='kev',op='run'),'isolated-test')
    # Discard the first application before any task starts. An overdue job must survive.
    worker = managed.GatewayAdmin(root,root).intelligence
    task = asyncio.create_task(worker.loop())
    job = worker.state['jobs']['kev']
    try:
        async with asyncio.timeout(150):
            while not job['last'] and not job['error']:
                if task.done():
                    task.result()
                    raise RuntimeError('Scheduler stopped unexpectedly')
                await asyncio.sleep(0.2)
            if job['error']:
                raise RuntimeError(job['error'])
    finally:
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)
    restored = managed.GatewayAdmin(root,root).intelligence
    assert restored.state['jobs']['kev']==job and job['due']>job['last']
    assert restored.summary()['kev']>0
    assert all(j['paused'] for name,j in restored.state['jobs'].items() if name!='kev')
    verify_db(restored.folder)
    return dict(source=restored.sources['kev'],schedule=job,
                recovered_after_restart=True, offline_count=restored.summary()['kev'])


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as root, patch.object(managed,'configure'), patch.object(managed,'installed',return_value=None):
        print(json.dumps(asyncio.run(verify(Path(root))),indent=2,sort_keys=True))
