"""Opt-in signed release verification. Only temporary worker pools are switched."""
import asyncio
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from pr0tect.gateway_settings import Settings
from pr0tect.rulesets import Rulesets


def counts(manifest):
    rows = manifest['rows']
    return dict(engine=manifest['engine'],source=manifest['source'],version=manifest['package'],
                ids=len(manifest['ids']),files=len(manifest['files']),accepted=len(manifest['accepted_ids']),
                loaded=manifest['loaded'],hashes=manifest['hashes'],errors=manifest['errors'],
                settings=manifest['settings'],directives=Counter(r['directive'] for r in rows),
                levels=Counter(r['level'] for r in rows),tags=Counter(t for r in rows for t in r['tags']),
                categories=Counter(t for r in rows for t in r['categories']),
                severity=Counter(r['severity'] for r in rows),chains=sum(r['chain'] for r in rows),
                cves={r['id']:r['cves'] for r in rows if r['cves']})


async def check():
    out = Path('docs/gateway-evidence')
    out.mkdir(exist_ok=True)
    with TemporaryDirectory() as temp:
        root = Path(temp)
        fw = Rulesets(root)
        routes = SimpleNamespace(settings=Settings(root),items={
            'portal':SimpleNamespace(c=dict(kind='https',host='app.example'))})

        async def run(op,**data):
            return await fw.request(op,data,'isolated-test',routes)

        await fw.start()
        try:
            before = counts(fw.manifest)
            release = await run('check')
            preview = await run('stage')
            assert counts(fw.manifest)==before
            assert preview['digest']==release['latest']['digest']
            await run('approve',ticket=preview.pop('ticket'))
            after = counts(fw.manifest)
            assert after['version']==release['latest']['version']
            assert fw.status()['workers']['']['ready']
            undo = await run('rollback')
            result = await run('approve',ticket=undo['ticket'])
            assert counts(fw.manifest)==before
            report = dict(before=before,staged=after,preview=preview,rollbackVerified=True,
                          history=result['history'],checked=result['checked'],updated=result['updated'])
            (out/'release.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
            print(before['version'],after['version'],fw.manifest['package'],'rollback verified')
        finally:
            await fw.close()


if __name__=='__main__':
    asyncio.run(check())
