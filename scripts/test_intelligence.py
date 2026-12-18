"""Isolated persistence, public data, control-plane policy and real private TLS forwarding."""
import asyncio
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_live
from pr0tect import assessments, intel_feeds as feeds, patches
from pr0tect.gateway_settings import Settings
from pr0tect.intelligence import Intelligence, POLICY, PROVIDER
from pr0tect.profile import Invalid


class Records(unittest.TestCase):
    def test_distinct_service_gaps(self):
        row = dict(status='affected', kev=True, active=0, blocking=0, pending_rules=0,
                   score=9, mode=None, template=None, validated=False, cve='CVE-2024-23897')
        rows = [dict(row, service=str(n)) for n in range(52)]
        rows.extend([dict(row, template='signed'), dict(row, mode='pending', pending_rules=1),
                     dict(row, mode='inactive'), dict(row, cve='CVE-2024-0002', kev=False),
                     dict(row, cve='CVE-2024-0003', status='unknown'),
                     dict(row, cve='CVE-2024-0004', active=1, mode='monitor')])
        totals = assessments.coverage_totals(rows)
        self.assertEqual((totals['gap_cves'], totals['gap_kevs']), (2, 1))
        self.assertEqual((totals['uncovered'], totals['kev_gap']), (56, 55))
        self.assertEqual([totals[k] for k in ('unmapped','test_template','review_pending','inactive_check')],
                         [53, 1, 1, 1])
        with patch.object(assessments, 'assessment', return_value=rows):
            page = assessments.priorities(None, dict(group='uncovered', offset=50))
            self.assertEqual((page['total'], page['distinct'], len(page['rows'])), (56, 2, 6))

    def test_openai_quick_models(self):
        with patch('pr0tect.intelligence.post',return_value=('{}',None)) as send:
            for model in ('gpt-5.4-mini','gpt-5.4'):
                Intelligence.provider(None,model,'Return JSON',dict(provider='openai'),'test')
                payload=send.call_args.args[1]
                self.assertEqual(payload['model'],model)
                self.assertEqual(payload['max_completion_tokens'],512)
                self.assertNotIn('temperature',payload)
                self.assertNotIn('max_tokens',payload)
                self.assertEqual(payload['response_format']['type'],'json_object')

    def test_kevs_change_only_with_content(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        feeds.init(folder)
        a,b='CVE-2024-23897','CVE-2023-22515'
        for release,entries in enumerate([[(a,'one')],[(a,'one')],[(a,'update'),(b,'added')],[(b,'added')]]):
            feeds.store(folder,'kev',[(k,title,str(release),None,{}) for k,title in entries],str(release))
            if release<2:
                self.assertFalse(feeds.kev_window(folder))
        self.assertEqual(sorted((x['id'],x['kind']) for x in feeds.kev_window(folder)),
                         sorted([(a,'updated'),(a,'removed'),(b,'added')]))
        with feeds.connect(folder/'feeds.sqlite') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM revisions').fetchone()[0],2)
            db.execute('pragma user_version=1')
        feeds.init(folder)
        self.assertEqual(len(feeds.kev_window(folder)),3)

    def test_kev_network_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            feeds.init(folder)
            cache = {}
            def lookup(group='all', complete=True, **query):
                return feeds.kev_traffic(folder, dict(group=group, **query), library, active, complete, cache)
            codes = ['CVE-2025-' + str(1000+i) for i in range(30)]
            a, b, c, d = codes[:4]
            library = {a: ['Template']}
            active = {b: [dict(service='web', blocking=False)]}
            self.assertIsNone(lookup()['totals'])
            def rows(keys, vector):
                return [(key, 'Example', '2026-01-01', None, dict(vendor='TestCo', published='2026-01-01',
                         scores=[dict(vector='CVSS:3.1/AV:'+vector+'/AC:L')])) for key in keys]
            feeds.store(folder, 'kev', rows(codes, 'N'), 'one')
            feeds.store(folder, 'cve', rows([a,b,c,d], 'N'), 'two')
            self.assertEqual(lookup()['totals'], dict(all=30, network=4, gap=2, active=1, library=1, uncertain=26))
            self.assertEqual(len(lookup(offset=25)['rows']), 5)
            self.assertEqual(lookup('active')['rows'][0]['routes'], active[b])
            self.assertEqual(lookup('library', term='testco')['total'], 1)
            self.assertIsNone(lookup(complete=False)['totals']['gap'])
            with self.assertRaises(Invalid):
                lookup('gap', complete=False)
            feeds.store(folder, 'nvd', rows([d], 'L'), 'three')
            self.assertEqual(lookup('gap')['total'], 1)
            self.assertEqual(lookup(term=d)['rows'][0]['vector'], 'conflict')
            active[c] = [dict(service='web', blocking=True)]
            self.assertEqual(lookup('gap')['total'], 0)
            for query in (dict(group='invalid'), dict(offset=-1), dict(term=1)):
                with self.assertRaises(Invalid):
                    lookup(**query)

    def test_feed_origins(self):
        with self.assertRaises(Invalid):
            feeds.fetch('https://unapproved.example/feed',None)
        with self.assertRaises(Invalid):
            feeds.FeedRedirect().redirect_request(feeds.Request(feeds.SOURCES['kev']),None,302,'',{},'https://other.example/')

    def test_github_intervals_and_aliases(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        feeds.init(folder)
        cve='CVE-2024-23897'
        interval=dict(type='SEMVER',events=[dict(introduced='1.0.1'),dict(fixed='2.0.0')])
        advisory=dict(id='GHSA-aaaa-bbbb-cccc',aliases=[cve],modified='2026-01-01',
                      affected=[dict(package=dict(name='example',ecosystem='npm'),ranges=[interval])])
        for version,status in [('1.0.0','unaffected'),('1.0.1','affected'),('1.9.0','affected'),
                               ('2.0.0','unaffected'),('release','unknown')]:
            self.assertEqual(feeds.range_status(version,[interval]),status)
        self.assertEqual(feeds.range_status('1.5.0',[dict(interval,type='GIT')]),'unknown')
        feeds.store(folder,'ghsa',[feeds.github_record(advisory)],'a')
        comp=dict(product='example',version='1.5.0',vendor='npm')
        name={'app':dict(components=[comp,comp])}
        rows=feeds.correlate(folder,name)
        self.assertEqual([(x['cve'],x['status']) for x in rows],[(cve,'affected')])
        self.assertEqual(feeds.detail(folder,'cve',cve)[0]['id'],advisory['id'])
        feeds.store(folder,'ghsa',[feeds.github_record(dict(advisory,withdrawn='2026-02-01'))],'b')
        self.assertFalse(feeds.correlate(folder,name))

    def test_atomic_and_revision(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        feeds.init(folder)
        key='CVE-2024-23897'
        item=(key,'Jenkins advisory','2024-01-01',9.2,dict(affected=[dict(product='Jenkins',vendor='test',
                    versions=[dict(version='2.1.0',status='affected')])]))
        feeds.store(folder,'cve',[item],'one')
        with self.assertRaises(Invalid):
            feeds.store(folder,'cve',[item,(None,'invalid','',None,{})],'two')
        self.assertEqual(feeds.inspect_db(folder)['cve']['digest'],'one')
        self.assertEqual(feeds.search(folder,'cve','Jenkins',critical=True)[0]['id'],key)
        comp=feeds.components(dict(product='Jenkins',vendor='test',version='2.1.0',sbom={'packages':[{'name':'Other'}]}))
        result=feeds.correlate(folder,{'test':dict(components=comp)})
        self.assertEqual(result[0]['status'],'affected')
        feeds.store(folder,'cve',[(key,'Revised','2024-01-02',9.2,{})],'three')
        self.assertEqual(feeds.search(folder,'cve','Jenkins'),[])
        self.assertEqual(len(feeds.detail(folder,'cve',key)[0]['history']),1)
        feeds.verify_db(folder)

    def test_interrupted_nvd_download_is_discarded(self):
        def partial(url,path,*_):
            if url.endswith('.meta'):
                path.write_text('size:123\nsha256:'+'0'*64)
            else:
                path.write_bytes(b'incomplete')
                raise Invalid('Incomplete feed')
        with tempfile.TemporaryDirectory() as tmp,patch.object(feeds,'fetch',side_effect=partial):
            with self.assertRaises(Invalid):
                feeds.nvd_file('modified',Path(tmp))
            self.assertFalse((Path(tmp)/'modified.gz').exists())

    def test_unsigned_pack_changes_refused(self):
        rule=dict(patches.load_pack()['rules'][0],route='/other')
        with self.assertRaises(Invalid):
            patches.native_check(rule,[],rule['method'])
        with self.assertRaises(Invalid):
            patches.native_check(dict(rule,kind='manual-cve',name='CVE-2026-12345',method='GET',
                                      prefix=False,route='/bad path'),[],'GET')

    def test_numeric_maven_exceptions_and_unsupported_versions(self):
        data=dict(defaultStatus='affected',versions=[
            dict(version='2.442',lessThan='*',status='unaffected',versionType='maven'),
            dict(version='2.426.3',lessThan='2.426.*',status='unaffected',versionType='maven')])
        for v,expected in [('2.441','affected'),('2.442','unaffected'),('2.426.3','unaffected'),
                           ('2.426.2','affected'),('2.442-rc','unknown'),('','unknown')]:
            self.assertEqual(feeds.applicable(v,data),expected,v)
        data['versions'].append(dict(version='1',lessThan='*',versionType='custom',status='affected'))
        self.assertEqual(feeds.applicable('2.441',data),'unknown')

    def test_advisory_pack_integrity(self):
        raw = Path(patches.__file__).with_name('managed_advisories.json').read_bytes()
        pack = patches.read_pack(raw, advisories=True)
        self.assertEqual(pack['version'], 3)
        with self.assertRaises(Invalid):
            patches.read_pack(raw.replace(b'/graphql', b'/other'), advisories=True)
        with self.assertRaises(Invalid):
            patches.read_pack(raw, groups=True)
        for rule in pack['rules']:
            if rule['method'] != 'ANY':
                with self.assertRaises(Invalid):
                    patches.native_check(dict(rule, method='ANY'), [], 'GET')

    def test_pack_tamper(self):
        raw=Path(patches.__file__).with_name('managed_pack.json').read_bytes()
        with self.assertRaises(Invalid):
            patches.read_pack(raw.replace(b'/.env',b'/other'))
        for rule in patches.load_pack()['rules']:
            report=patches.isolated(rule)
            self.assertGreaterEqual(report['controls'],3+3*len(patches.paths(rule)))
            if report['native']:
                self.assertEqual(report['controls'],report['native']['controls'])

    def test_group_signature_scope_and_boundary(self):
        raw=Path(patches.__file__).with_name('managed_groups.json').read_bytes()
        with self.assertRaises(Invalid):
            patches.read_pack(raw)
        with self.assertRaises(Invalid):
            patches.read_pack(raw.replace(b'calendar-proxy-write',b'calendar-proxy-other'),groups=True)
        rule=next(r for r in patches.load_pack()['rules'] if r['name']=='nextcloud-calendar-proxy')
        path=rule['additional'][0]
        self.assertTrue(patches.overlaps(rule,dict(route=path.replace('{user}','alice'))))
        for user in ('','two/parts'):
            self.assertFalse(patches.matches(rule,path.replace('{user}',user),'GET'))


class Live(unittest.IsolatedAsyncioTestCase):
    send=test_live.LiveProtection.send
    enable=test_live.LiveProtection.enable
    request=test_live.LiveProtection.request

    async def asyncSetUp(self):
        await test_live.LiveProtection.asyncSetUp(self)
        self.app=SimpleNamespace(listeners=self.routes,settings=Settings(self.routes.folder))
        self.routes.settings=self.app.settings
        self.i=Intelligence(self.app,self.routes.folder)
        self.routes.settings.intelligence=self.i
        if self._testMethodName == 'test_advisory_pack_lifecycle':
            self.cfg['methods'] = 'GET HEAD POST'
        self.cfg['rate']=500
        await self.enable()

    async def call(self,action,**data):
        return await self.i.request(action,data,'reviewer')

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_advisory_pack_lifecycle(self):
        self.origin_reply = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        async def check(path, method, blocked=False):
            before = len(self.received)
            raw = f'{method} {path} HTTP/1.1\r\nHost: app.example\r\nContent-Length: 0\r\n\r\n'
            response = await self.send(raw.encode())
            self.assertIn(b'403' if blocked else b'200 OK', response, (method,path))
            self.assertEqual(len(self.received)-before, int(not blocked), (method,path))

        pack = patches.read_pack(Path(patches.__file__).with_name('managed_advisories.json').read_bytes(),
                                 advisories=True)
        for template in pack['rules']:
            await self.call('propose', service='portal', name=template['name'])
        rules = self.i.state['rules']
        self.assertEqual(len(rules), len(pack['rules']))
        for key, record in rules.items():
            self.assertEqual(record['state'], 'pending')
            await self.call('decision', name=key, op='monitor')
        self.i.state['policies']['portal'] = dict(POLICY, samples=100)
        for _ in range(100):
            await check('/ordinary', 'GET')
        for key in rules:
            self.i.tallies[key]['start'] -= 3600*POLICY['hours']+1
            await self.call('decision', name=key, op='block')
        for key, record in rules.items():
            rule = record['rule']
            method = 'POST' if rule['method']=='POST' else 'GET'
            for path in patches.paths(rule):
                await check(path, method, blocked=True)
                await check(path+'-public', method)
                if rule['method']!='ANY':
                    await check(path, 'POST' if method=='GET' else 'GET')
            await self.call('decision', name=key, op='retired')
            for path in patches.paths(rule):
                await check(path, method)

    async def test_sync_wizard_and_publication_review(self):
        import time
        today=time.strftime('%Y-%m-%d',time.gmtime())
        self.assertEqual(self.i.summary()['review'],{})
        with self.assertRaises(Invalid):
            await self.call('setup',sources=['drop'],interval=3600)
        await self.call('setup',sources=['cve','kev'],interval=21600)
        self.assertTrue(self.i.wake.is_set())
        self.assertEqual(self.i.state['jobs']['kev']['interval'],21600)
        self.assertTrue(self.i.state['jobs']['drop']['paused'])
        for source in ('cve','kev'):
            feeds.store(self.i.folder,source,[
                ('CVE-2025-12345','Example',today,None,dict(published=today)),
                ('CVE-2025-12346','Old',today,None,dict(published='2001-01-01')),
                ('CVE-2025-12347','Withdrawn',today,None,dict(published=today,status='REJECTED'))],'test')
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(restored.summary()['review'],dict(cve=1,kev=1))
        self.assertEqual(restored.state['jobs']['cve']['interval'],21600)
        rows=await restored.request('unmapped',dict(name='kev'),'admin')
        self.assertEqual(rows['rows'][0]['id'],'CVE-2025-12345')
        restored.pack['rules'].append(dict(cve='CVE-2025-12345'))
        self.assertEqual(restored.summary()['review'],dict(cve=0,kev=0))

    async def get(self,path):
        return await self.send(f'GET {path} HTTP/1.1\r\nHost: app.example\r\n\r\n'.encode())

    async def test_missing_dates_requeued_after_upgrade(self):
        for source in ('kev','cve'):
            feeds.store(self.i.folder,source,[('CVE-2026-12345','Fixture','2026-01-01',None,{})],'old')
            self.i.state['jobs'][source].update(due=3000000000,paused=source=='kev')
        self.i.save()
        with feeds.connect(self.i.folder/'feeds.sqlite') as db:
            db.execute('DELETE FROM dated_sources')
        restored=Intelligence(self.app,self.routes.folder)
        self.assertLess(restored.state['jobs']['cve']['due'],3000000000)
        self.assertEqual(restored.summary()['sync']['kev'],'Paused')
        self.assertEqual(restored.summary()['sync']['cve'],'Queued')
        self.assertNotIn('cve',restored.summary()['review'])

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_service_cve_check(self):
        args=dict(service='portal',cve='CVE-2026-12345',path='/private/export',method='GET',
                  reason='Synthetic documented mitigation')
        with self.assertRaises(Invalid):
            await self.call('build-check',**args)
        feeds.store(self.i.folder,'cve',[(args['cve'],'Fixture','2026-01-01',None,dict(status='PUBLISHED'))],'a')
        for path in ('/','/*','/unsafe?query','/../other','/health'):
            with self.assertRaises(Invalid):
                await self.call('build-check',**dict(args,path=path))
        await self.call('build-check',**args)
        with self.assertRaises(Invalid):
            await self.call('build-check',**args)
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'pending')
        self.assertEqual(r['test']['native']['controls'],6)
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(restored.summary()['cve_checks'],1)
        await self.call('decision',name=key,op='monitor')
        self.assertIn(b'200 OK',await self.get(args['path']))
        self.assertEqual(self.i.tallies[key]['hits'],1)
        with self.assertRaises(Invalid):
            await self.i.promote(r,'scheduler',True)
        await self.call('decision',name=key,op='pending')
        await self.call('decision',name=key,op='monitor')
        self.i.state['policies']['portal']=dict(POLICY,samples=100)
        for _ in range(100):
            self.assertIn(b'200 OK',await self.get('/ordinary'))
        self.i.tallies[key]['start']-=3600*POLICY['hours']+1
        await self.call('decision',name=key,op='block')
        before=len(self.received)
        self.assertIn(b'403',await self.get(args['path']))
        self.assertEqual(len(self.received),before)
        self.assertIn(b'200 OK',await self.get(args['path']+'/other'))
        await self.call('decision',name=key,op='retired')
        self.assertIn(b'200 OK',await self.get(args['path']))

    async def test_worker_replacement_invalidates_check(self):
        pool=SimpleNamespace(options={},manifest={'hashes':{},'package':'test'},root=Path('/'),
                             health=lambda:dict(ready=True))
        self.app.firewall=SimpleNamespace(pools={'':pool})
        def switch(*args):
            self.app.firewall.pools['']=object()
            return dict(native={'version':'test'})
        with patch.object(patches,'isolated',side_effect=switch),self.assertRaisesRegex(Invalid,'configuration changed'):
            await self.i.validate_rule(self.i.template('confluence-restore'),'portal')

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_group_review_and_rollback(self):
        cve='CVE-2026-12345'
        feeds.store(self.i.folder,'cve',[(cve,'Fixture','2026-01-01',None,dict(status='PUBLISHED'))],'a')
        args=dict(service='portal',cve=cve,method='GET',reason='Synthetic mitigation review')
        for path in ('/first\n/first','/first\n/*','\n'.join('/item'+str(n) for n in range(9))):
            with self.assertRaises(Invalid):
                await self.call('build-check',path=path,**args)
        await self.call('build-check',path='/first\n/second\n/first/item',**args)
        with self.assertRaisesRegex(Invalid,'conflicting'):
            await self.call('build-check',path='/second',**args)
        with self.assertRaisesRegex(Invalid,'overlaps'):
            await self.app.settings.change('create',dict(revision=self.app.settings.config['revision'],service='portal',
                name='Overlapping',method='GET',path='/second'),self.routes)
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'pending')
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(patches.paths(restored.state['rules'][key]['rule']),('/first','/second','/first/item'))
        await self.call('decision',name=key,op='monitor')
        self.assertIn(b'200 OK',await self.get('/second'))
        self.assertEqual(self.i.tallies[key]['hits'],1)
        self.assertEqual(self.routes.activity.events[0]['patch_matches'],
                         [dict(id=key, cve=cve, mode='monitor')])
        self.assertNotIn('/second', json.dumps(self.routes.activity.events[0]))
        await self.call('decision',name=key,op='pending')
        await self.call('decision',name=key,op='monitor')
        self.i.state['policies']['portal']=dict(POLICY,samples=100)
        for _ in range(100):
            self.assertIn(b'200 OK',await self.get('/ordinary'))
        self.i.tallies[key]['start']-=3600*POLICY['hours']+1
        await self.call('decision',name=key,op='block')
        before=len(self.received)
        for path in patches.paths(r['rule']):
            self.assertIn(b'403',await self.get(path))
            self.assertEqual(self.routes.activity.events[0]['patch_matches'],
                             [dict(id=key, cve=cve, mode='block')])
        self.assertEqual(before,len(self.received))
        self.assertIn(b'200 OK',await self.get('/second/other'))
        self.assertNotIn('patch_matches', self.routes.activity.events[0])
        await self.call('decision',name=key,op='retired')
        for path in patches.paths(r['rule']):
            self.assertIn(b'200 OK',await self.get(path))

    async def test_findings_and_service_binding(self):
        cve='CVE-2024-23897'
        product=dict(product='Jenkins',vendor='Jenkins Project',
                     versions=[dict(version='2.441',status='affected'),dict(version='2.442',status='unaffected')])
        def store(source,key,data,score=None):
            feeds.store(self.i.folder,source,[(key,'Fixture','2026-01-01',score,data)],source)
        store('cve',cve,dict(status='PUBLISHED',affected=[product,product]),8)
        store('nvd',cve,{},9.6)
        store('kev',cve,dict(published='2026-01-01'))
        store('epss',cve,{},0.6)
        store('osv','package-test',dict(aliases=[cve],affected=[product]))
        self.i.sources=feeds.inspect_db(self.i.folder)
        self.assertIsNone(self.i.summary()['affected'])
        self.assertEqual((await self.call('products',term='JENK'))['rows'][0]['vendor'],'jenkins project')
        d=dict(service='portal',application='App',vendor='Jenkins Project',product='Jenkins',version='2.441',
               build='',os='',sbom={'components':[{'name':'other','version':'1'}]})
        await self.call('inventory',**d)
        info=self.i.summary()
        for key in ('available','critical','exploited','affected','gaps'):
            self.assertEqual(info[key],1,key)
        self.assertEqual(info['partial'],0)
        for question in ('Research the latest Jenkins vulnerabilities','Review all uncovered KEVs',
                         'CVE-2024-23897','Critical gaps'):
            report=await self.call('research',question=question)
            self.assertEqual(report['total'],1)
            self.assertEqual(report['rows'][0]['cve'],cve)
        self.assertEqual((await self.call('research',question='unknown Jenkins'))['total'],0)
        with self.assertRaises(Invalid):
            await self.call('research',question='   ')
        self.assertEqual((info['gap_kevs'],info['gap_cves'],info['test_template']),(1,1,1))
        self.assertEqual((info['kev_gap'],info['kev_open'],info['critical_gap'],info['uncovered']),(1,1,1,1))
        self.assertEqual(self.i.priorities(dict(group='uncovered',term='jenkins'))['total'],1)
        self.assertEqual(self.i.priorities(dict(group='uncovered',term='other'))['total'],0)
        self.assertEqual(self.i.state['rules'],{})
        result=await self.call('assessment',group='kev')
        self.assertEqual(result['total'],1)
        row=result['rows'][0]
        self.assertEqual(row['epss'],0.6)
        self.assertEqual(row['template'],'jenkins-cli')
        self.assertIsNone(row['mode'])
        self.assertEqual((await self.call('assessment',group='unmapped'))['total'],0)
        if row['validated']:
            await self.call('inventory',**dict(d,stage=True))
            self.assertEqual(self.i.summary()['pending'],1)
            self.assertTrue(self.i.view()['assets']['portal']['stage'])
            await self.call('policy',service='portal',policy=dict(POLICY,mode='stage',template='jenkins-cli'))
            await self.call('analyze')
            await self.call('analyze')
            self.assertEqual(self.i.summary()['pending'],1)
            rule=next(iter(self.i.state['rules'].values()))
            self.assertEqual(rule['state'],'pending')
            await self.call('decision',name=rule['id'],op='monitor')
            self.assertEqual(self.i.summary()['gaps'],1)
            self.assertEqual(self.i.summary()['kev_gap'],0)
            self.assertEqual(self.i.summary()['gap_cves'],0)
            self.assertEqual(self.i.summary()['kev_open'],1)
            self.assertEqual(self.i.summary()['monitoring'],1)
            self.assertEqual(self.i.priorities(dict(group='monitoring'))['rows'][0]['coverage'],'Detection only')
            self.assertEqual(self.i.summary()['partial'],0)
            await self.call('decision',name=rule['id'],op='false-positive')
            await self.call('analyze')
            self.assertEqual(self.i.summary()['pending'],0)
            self.assertEqual(len(self.i.state['rules']),1)
        await self.call('inventory',**dict(d,version='2.442',sbom=''))
        self.assertEqual(self.i.summary()['affected'],0)
        self.assertEqual(self.i.view()['assets']['portal']['imports'],1)
        await self.call('inventory',**dict(d,version='',sbom='',clear_components=True))
        self.assertEqual(self.i.view()['assets']['portal']['imports'],0)
        self.assertEqual(self.i.summary()['unknown'],1)
        self.i.state['assets']['portal']['binding']='stale'
        self.assertIsNone(self.i.summary()['affected'])
        self.assertEqual(self.i.priorities({})['total'],0)

    async def test_provider_storage(self):
        self.i.state['token']='private-token-example'
        self.i.save()
        self.assertNotIn('private-token-example',self.i.path.read_text())
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(restored.state['token'],'private-token-example')
        self.assertNotIn('private-token-example',json.dumps(restored.view()))
        (self.i.folder/'provider.key').unlink()
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(restored.state['token'],'')
        self.assertFalse(restored.state['ai']['enabled'])
        self.assertTrue(restored.state['jobs']['ai']['paused'])

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_lab_isolation(self):
        result=await self.call('lab',service='portal',target='pack')
        self.assertEqual(len(result['lab']),len(self.i.pack['rules']))
        for row in result['lab']:
            self.assertTrue(row['ok'],row)
            t=row['report']
            self.assertEqual(t['controls'],t['positive']+t['negative'])
            self.assertTrue(t['positive'] and t['negative'])
            self.assertTrue(all(x['expected']==x['matched'] for x in t['fixtures']))
        self.assertFalse(self.i.state['rules'])
        with self.assertRaises(Invalid):
            await self.call('lab',service='portal',target='arbitrary')
        with patch.object(self.i,'validate_rule',side_effect=Invalid('test error')):
            result=await self.call('lab',service='portal',target='pack:jenkins-cli')
        self.assertFalse(result['lab'][0]['ok'])
        self.assertEqual(result['summary']['lab_failed'],1)
        self.assertFalse(self.i.state['rules'])

    async def test_kev_policy_changes(self):
        key = 'CVE-2024-23897'
        feeds.store(self.i.folder, 'kev', [(key, 'Test', '', None, dict(published='2026-01-01'))], 'kev')
        check = dict(running=False, waf=dict(mode='monitor', within=1, references={key: ['123']}),
                     patch_ids=[], patch_blocks=[])
        self.app.ops = SimpleNamespace(
            coverage=lambda: (dict(eligible_count=1, references={key: ['123']}), {}),
            service_checks=lambda: {'portal': check})
        self.assertEqual((await self.call('kev-traffic', group='active'))['total'], 0)
        check['running'] = True
        result = await self.call('kev-traffic', group='active')
        self.assertEqual(result['rows'][0]['routes'], [dict(service='portal', blocking=False)])
        check['patch_ids'] = check['patch_blocks'] = [key]
        result = await self.call('kev-traffic', group='active')
        self.assertEqual(result['rows'][0]['routes'], [dict(service='portal', blocking=True)])
        check['waf'] = None
        self.assertIsNone((await self.call('kev-traffic'))['totals']['gap'])

    async def test_network_feed(self):
        import time
        from pr0tect import network_feed
        service=self.i.services()['portal']
        stamp=int(time.time())
        path=self.i.folder/'drop'
        row=dict(cidr='8.8.8.0/24',sblid='SBL123')
        meta=dict(type='metadata',timestamp=stamp,records=1)
        path.write_text(json.dumps(row)+'\n'+json.dumps(meta))
        feeds.store(self.i.folder,'drop',feeds.decode('drop',path),'sample')
        rep=self.i.reputation
        rep.index,rep.stamp=network_feed.load(self.i.folder)
        with self.assertRaises(Invalid):
            await self.call('network-feed',mode='block',service='portal')
        for mode in ('monitor','block'):
            await self.call('network-feed',mode=mode,service='portal')
            trace={}
            self.assertEqual(rep.blocked(service,'8.8.8.1',trace),mode=='block')
            self.assertEqual(trace['network_feed'],mode)
            self.assertFalse(rep.blocked(service,'127.0.0.1',{}))
        restored=Intelligence(self.app,self.routes.folder)
        self.assertTrue(restored.reputation.blocked(service,'8.8.8.1',{}))
        path.write_text(json.dumps(row))
        with self.assertRaises(Invalid):
            feeds.store(self.i.folder,'drop',feeds.decode('drop',path),'bad')
        self.assertEqual(feeds.inspect_db(self.i.folder)['drop']['digest'],'sample')
        # Isolated loopback-only fixture exercises the real HTTPS forwarding path.
        before=len(self.received)
        rep.index={0xffffffff:{0x7f000001}}
        self.assertIn(b'403',await self.get('/ok'))
        self.assertEqual(len(self.received),before)
        self.assertEqual(self.routes.activity.events[0]['reason'],'Reputation list')
        await self.call('network-feed',mode='off',service='portal')
        self.assertIn(b'200 OK',await self.get('/ok'))

    async def test_policy_write_failure(self):
        await self.call('propose',service='portal',name='dotenv')
        rule=next(iter(self.i.state['rules'].values()))
        with patch.object(self.i,'save',side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.i.transition(rule,'block','test')
        self.assertEqual(rule['state'],'pending')
        self.assertIn(b'200 OK',await self.get('/.env'))

    async def test_approval(self):
        await self.call('propose',service='portal',name='dotenv')
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'pending')
        await self.call('decision',name=key,op='monitor')
        self.assertIn(b'200 OK',await self.get('/.env'))
        self.assertEqual(len(self.received),1)
        with self.assertRaises(Invalid):
            await self.call('decision',op='block',name=key)
        await self.call('decision',op='false-positive',name=key)
        self.assertEqual(r['state'],'retired')

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_automatic_limits_and_rollback(self):
        p=dict(POLICY,mode='block',human=False,template='dotenv',samples=100,hours=1)
        await self.call('policy',service='portal',policy=p)
        await self.call('propose',service='portal',name='dotenv')
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'monitor')
        for n in range(100):
            self.assertIn(b'200 OK',await self.get('/ordinary/'+str(n)))
        self.assertEqual(len(self.received),100)
        await self.i.supervise()
        self.assertEqual(r['state'],'monitor')
        # Advance only the synthetic observation clock.
        self.i.tallies[key]['start']-=3601
        await self.i.supervise()
        self.assertEqual(r['state'],'block')
        self.received.clear()
        self.assertIn(b'403',await self.get('/.env'))
        self.assertFalse(self.received)
        self.assertIn(b'200 OK',await self.get('/safe'))
        self.origin_reply=b'HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n'
        await self.i.supervise()
        self.assertEqual(r['state'],'monitor')
        del self.origin_reply
        self.assertIn(b'200 OK',await self.get('/.env'))
        await self.call('suspend',value=True)
        self.assertTrue(self.i.state['suspend'])

    def draft(self):
        code='CVE-2026-12345'
        feeds.store(self.i.folder,'cve',[(code,'UNTRUSTED advisory text','2026-01-01',None,
            dict(status='PUBLISHED',description='private data'))],'a')
        return dict(service='portal',cve=code,path='/private-one/export\n/private-two/report',
                    method='GET',reason='Internal documentation secret',
                    labels=[dict(purpose='export',usage='restricted'),dict(purpose='other',usage='shared')])

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_draft_approval_and_reversal(self):
        await self.call('provider',config=dict(PROVIDER,enabled=True,model='first',reviewer='second'))
        data=self.draft()
        first=dict(include=[1],risk='medium',control='account')
        second=dict(include=[1],risk='high',control='static')
        with patch.object(self.i,'provider',side_effect=[first,second]) as model:
            await self.call('draft-check',**data)
        prompts=[call.args[1] for call in model.call_args_list]
        self.assertEqual(len(prompts),2)
        for text in prompts:
            for secret in ('private-one','private-two','app.example','portal','UNTRUSTED','secret'):
                self.assertNotIn(secret,text)
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual((r['state'],r['library'],r['review']['risk']),('pending','ai','high'))
        self.assertEqual(r['test']['native']['controls'],10)
        self.assertEqual(patches.paths(r['rule']),('/private-one/export',))
        self.assertIn(b'200 OK',await self.get('/private-one/export'))
        await self.call('decision',name=key,op='monitor')
        with self.assertRaises(Invalid):
            await self.i.promote(r,'scheduler',True)
        self.i.state['policies']['portal']=dict(POLICY,samples=100)
        for _ in range(100):
            self.assertIn(b'200 OK',await self.get('/ordinary'))
        self.i.tallies[key]['start']-=3600*POLICY['hours']+1
        await self.call('decision',name=key,op='block')
        before=len(self.received)
        self.assertIn(b'403',await self.get('/private-one/export'))
        self.assertEqual(len(self.received),before)
        self.assertIn(b'200 OK',await self.get('/private-two/report'))
        await self.call('decision',name=key,op='monitor')
        self.assertIn(b'200 OK',await self.get('/private-one/export'))
        await self.call('decision',name=key,op='pending')
        feeds.store(self.i.folder,'cve',[(data['cve'],'changed','2026-02-01',None,dict(status='PUBLISHED'))],'b')
        with self.assertRaisesRegex(Invalid,'changed'):
            await self.call('decision',name=key,op='monitor')
        self.assertEqual(r['state'],'pending')

    async def test_ineligible_drafts(self):
        await self.call('provider',config=dict(PROVIDER,enabled=True,model='first',reviewer='second'))
        args=self.draft()
        vote=dict(include=[1],risk='low',control='static')
        for invalid in (dict(include=[True]),dict(include=[2]),dict(include=[1,1]),dict(include=[]),
                        dict(risk='invalid'),dict(control='arbitrary'),dict(unexpected='x')):
            with patch.object(self.i,'provider',return_value=dict(vote,**invalid)),self.assertRaises(Invalid):
                await self.call('draft-check',**args)
        args['labels'][1]['usage']='routine'
        with patch.object(self.i,'provider',side_effect=[vote,dict(vote,include=[2])]),self.assertRaisesRegex(Invalid,'disagree'):
            await self.call('draft-check',**args)
        args['labels'][0]['purpose']='not-approved'
        with patch.object(self.i,'provider') as model,self.assertRaises(Invalid):
            await self.call('draft-check',**args)
        model.assert_not_called()
        self.assertFalse(self.i.state['rules'])

    async def test_fixed_method_model_scope(self):
        self.i.state['ai'] = dict(PROVIDER, enabled=True, model='one', reviewer='two')
        answer = dict(template='tinyice-ingest', method='ANY')
        with patch.object(self.i, 'model_call', return_value=answer) as call:
            with self.assertRaisesRegex(Invalid, 'Model output rejected'):
                await self.i.generate('portal', answer['template'], 'reviewer')
            self.assertEqual(call.await_count, 1)
        self.assertFalse(self.i.state['rules'])

    async def test_models(self):
        await self.call('provider',config=dict(PROVIDER,provider='openai',model='first',reviewer='second',
                                        enabled=True,price=1,budget=2),token='test-credential')
        sent=[]
        def provider(model,prompt,cfg,token):
            sent.append(prompt)
            return dict(template='git-config',method='GET') if model=='first' else dict(approve=True)
        with patch.object(self.i,'provider',side_effect=provider):
            await self.call('generate',service='portal',name='git-config')
            with self.assertRaises(Invalid):
                await self.call('generate',service='portal',name='dotenv')
        self.assertEqual(len(sent),2)
        self.assertNotIn('app.example',str(sent))
        self.assertNotIn('test-credential',json.dumps(self.i.view()))
        rule=next(iter(self.i.state['rules'].values()))
        self.assertEqual(rule['state'],'pending')
        with self.assertRaises(Invalid):
            await self.i.promote(rule,'scheduler',True)

    async def test_provider_health_usage_and_independent_schedule(self):
        config=dict(PROVIDER,provider='openai',model='one',reviewer='two',enabled=True,price=2,budget=6)
        await self.call('provider',config=config,token='private-key',rates=[100,500])
        self.assertTrue(self.i.state['jobs']['ai']['paused'])
        with patch('pr0tect.intelligence.post',return_value=('{"ok":true}',dict(prompt_tokens=100,completion_tokens=10))) as api:
            result=await self.call('test-provider')
            self.assertEqual(api.call_count,2)
            self.assertTrue(result['provider_check']['ok'])
            use=result['spend'][result['month']]
            self.assertEqual((use['calls'],use['reserved'],use['unit_cost']),(2,4,30000))
            self.assertNotIn('private-key',json.dumps(result))
        await self.call('provider',config=config,auto=True,interval=1800)
        j=Intelligence(self.app,self.routes.folder).state['jobs']['ai']
        self.assertEqual((j['paused'],j['interval']),(False,1800))
        with patch.object(self.i,'provider',side_effect=OSError('private-key')):
            with self.assertRaises(Invalid):
                await self.call('test-provider')
        self.assertFalse(self.i.view()['provider_check']['ok'])
        self.assertNotIn('private-key',json.dumps(self.i.view()))
        with self.assertRaisesRegex(Invalid,'allowance'):
            await self.call('test-provider')
        await self.call('provider',config=config,auto=False)
        self.assertTrue(self.i.state['jobs']['ai']['paused'])

    async def test_local_provider_transport(self):
        import http.client
        observed=[]
        async def reply(reader,writer):
            headers=await reader.readuntil(b'\r\n\r\n')
            length=int(headers.split(b'Content-Length: ')[1].splitlines()[0])
            payload=json.loads(await reader.readexactly(length))
            observed.append((headers,payload))
            result=(dict(template='dotenv',method='ANY') if len(observed)==1 else dict(approve=True))
            body=json.dumps(dict(choices=[dict(message=dict(content=json.dumps(result)))])).encode()
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
            await writer.drain()
            writer.close()
        server=await asyncio.start_server(reply,'127.0.0.1',0)
        self.addCleanup(server.close)
        connection=http.client.HTTPConnection
        def connect(host,port,timeout):
            self.assertEqual((host,port),('127.0.0.1',11434))
            return connection(host,server.sockets[0].getsockname()[1],timeout=timeout)
        await self.call('provider',config=dict(PROVIDER,enabled=True,model='local-a',reviewer='local-b'))
        with patch.object(http.client,'HTTPConnection',side_effect=connect):
            await self.call('generate',service='portal',name='dotenv')
        self.assertEqual([data['model'] for _,data in observed],['local-a','local-b'])
        for headers,data in observed:
            self.assertTrue(headers.startswith(b'POST /v1/chat/completions '))
            self.assertNotIn(b'Authorization:',headers)
            self.assertNotIn('app.example',json.dumps(data))
        self.assertEqual(next(iter(self.i.state['rules'].values()))['state'],'pending')

    async def test_live_progress_is_read_only_and_sanitized(self):
        started=asyncio.Event()
        finish=asyncio.Event()
        async def work(name):
            self.i.progress[name]='Checking source'
            started.set()
            await finish.wait()
        self.i.state['token']='never-return-this'
        with patch.object(self.i,'job',side_effect=work):
            task=asyncio.create_task(self.i.run('kev'))
            await started.wait()
            status=self.i.sync_status()
            self.assertTrue(status['jobs']['kev']['running'])
            self.assertEqual(status['progress']['kev'],'Checking source')
            self.assertNotIn(self.i.state['token'],json.dumps(status))
            finish.set()
            await task
        final=self.i.sync_status()
        self.assertTrue(status['jobs']['kev']['running'])
        self.assertFalse(final['jobs']['kev']['running'])
        self.assertNotIn('kev',final['progress'])
        self.assertIsNotNone(final['jobs']['kev']['last'])

    async def test_jobs(self):
        await self.call('schedule',name='kev',op='pause')
        await self.call('schedule',name='nvd',op='save',interval=3600)
        self.i.state['jobs']['cve']['running']=True
        self.i.save()
        restored=Intelligence(self.app,self.routes.folder)
        jobs=restored.state['jobs']
        self.assertTrue(jobs['kev']['paused'])
        self.assertFalse(jobs['cve']['running'])
        self.assertEqual(jobs['nvd']['interval'],3600)
        with patch.object(restored,'job',side_effect=OSError):
            await restored.run('epss')
        self.assertTrue(jobs['epss']['error'])
        self.assertIsNone(jobs['epss']['last'])
