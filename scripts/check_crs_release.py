"""Opt-in signed release verification. Only temporary worker pools are switched."""
import asyncio
import sys
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from pr0tect.gateway_settings import Settings
from pr0tect.rulesets import DEFAULT, Rulesets
from pr0tect.inventory import RULES
from pr0tect.profile import Invalid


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
            levels = {}
            for level in range(1,5):
                candidate = await run('policy',service='portal',policy=dict(DEFAULT,level=level,outbound=4))
                levels[level] = [t for t in candidate['tests'] if t['service']=='portal']
                assert [t['blocked'] for t in levels[level]]==[False,True,False,True]
            assert fw.state['current']['policies']=={}
            policy = await run('policy',service='portal',policy=dict(DEFAULT,outbound=4))
            await run('approve',ticket=policy.pop('ticket'))
            outbound = counts(fw.pools['portal'].manifest)
            assert outbound['accepted']==before['ids']
            release = await run('lts' if '--lts' in sys.argv else 'check')
            # Alter only the disposable staging copy between review and approval.
            try:
                tamper = await run('stage')
            except Invalid as exc:
                # A refused package must leave both existing pools able to serve requests.
                assert counts(fw.manifest)==before
                assert counts(fw.pools['portal'].manifest)==outbound
                tests = await fw.regression(fw.pools,[('portal','app.example')])
                failure = dict(release=release['latest'],engine=before['engine'],
                               kept=before['version'],reason=str(exc),post_failure_controls=tests)
                target = 'lts-rejected.json' if '--lts' in sys.argv else 'release-rejected.json'
                (out/target).write_text(json.dumps(failure,indent=2,sort_keys=True)+'\n')
                raise
            folder = fw.folder/fw.pending['config']['release']['folder']
            changed = next((folder/RULES).glob('REQUEST-*.conf'))
            changed.write_bytes(changed.read_bytes()+b'\n# integrity test\n')
            try:
                await run('approve',ticket=tamper['ticket'])
            except Invalid as exc:
                assert 'integrity mismatch' in str(exc),str(exc)
                assert counts(fw.manifest)==before and counts(fw.pools['portal'].manifest)==outbound
                assert fw.status()['updated'] is None and fw.status()['error']
            else:
                raise AssertionError('Changed file passed release review')
            preview = await run('stage')
            assert counts(fw.manifest)==before
            assert preview['digest']==release['latest']['digest']
            await run('approve',ticket=preview.pop('ticket'))
            after = counts(fw.manifest)
            assert after['version']==release['latest']['version']
            assert fw.status()['workers']['']['ready']
            staged_outbound = counts(fw.pools['portal'].manifest)
            assert staged_outbound['accepted']==after['ids']
            for sample in (policy,preview):
                listing, = [r for r in sample['tests'] if r['test']=='directory listing']
                assert listing['blocked'] and '950130' in listing['response_ids']
            # Reconstruct both pools from the persisted selection before rollback.
            await fw.close()
            fw = Rulesets(root)
            await fw.start()
            assert counts(fw.manifest)==after
            assert counts(fw.pools['portal'].manifest)==staged_outbound
            undo = await run('rollback')
            result = await run('approve',ticket=undo['ticket'])
            assert counts(fw.manifest)==before
            assert counts(fw.pools['portal'].manifest)==outbound
            report = dict(levelTests=levels,outbound=dict(before=outbound,staged=staged_outbound,policy=policy),
                          before=before,staged=after,preview=preview,rollbackVerified=True,changedFileRejected=True,
                          restartVerified=True,
                          history=result['history'],checked=result['checked'],updated=result['updated'])
            (out/('lts.json' if '--lts' in sys.argv else 'release.json')).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
            print(before['version'],after['version'],fw.manifest['package'],'rollback verified')
        finally:
            await fw.close()


if __name__=='__main__':
    asyncio.run(check())
