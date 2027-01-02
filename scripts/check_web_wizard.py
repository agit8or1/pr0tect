"""Optional Chromium integration test. Requires Playwright and system Chromium."""
import asyncio
import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
import secrets
import shutil
import ssl
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.async_api import async_playwright, expect

from lab_support import Account
from pr0tect import __version__, access, operators
from pr0tect.admin_security import Security
from pr0tect.dashboard import Dashboard
from pr0tect.management import Sessions
from pr0tect.software import Software, table
from pr0tect.certificates import _issue, _read
from pr0tect.lab import rehearsal
from pr0tect.transport import Refused
import test_web_services as fixtures


class Wizard(fixtures.WebTests):
    async def test_browser(self):
        # Emit only the stalled source line numbers. Browser objects and form
        # values may contain disposable authentication or certificate data.
        async def progress():
            while True:
                await asyncio.sleep(3)
                for task in asyncio.all_tasks():
                    frame = task.get_coro()
                    while frame is not None:
                        code = getattr(frame, 'cr_code', None)
                        current = getattr(frame, 'cr_frame', None)
                        if code and current and code.co_filename.endswith(('check_web_wizard.py', 'test_web_services.py', 'web_services.py', 'transport.py', 'lab.py')):
                            print('wizard wait line', current.f_lineno, flush=True)
                        frame = getattr(frame, 'cr_await', None)
        diagnostic = asyncio.create_task(progress())
        self.addCleanup(diagnostic.cancel)
        await self.exercise_browser()

    async def exercise_browser(self):
        claim = secrets.token_urlsafe(32)
        db_path = self.root / 'operators.sqlite'
        with closing(operators.connect(db_path)) as db, db:
            db.execute('INSERT INTO setup VALUES (?,?)', (hashlib.sha256(claim.encode()).digest(), time.time()+120))
        state = self.root / 'atlas'
        with Account(state).open() as inventory, self.isolated():
            async with asyncio.timeout(90), rehearsal(state, inventory) as gateway, async_playwright() as pw:
                app = Dashboard(gateway, disposable=True)
                app.web = self.web
                identity = _issue(datetime.now(timezone.utc), 'Temporary dashboard')
                pem = self.root / 'dashboard.pem'
                pem.write_bytes(identity)
                app.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                app.tls_context.load_cert_chain(pem)
                pub = _read(identity)[0].public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                pin = base64.b64encode(hashlib.sha256(pub).digest()).decode()
                app.authorization = Sessions(db_path)
                app.authorization.security = Security(self.root / 'security.json')
                app.authorization.csrf = app.token
                app.service_plan = self.root / 'services.json'
                builds = self.root / 'fixture-builds'
                for name, revision in [('running','a'*40), ('staged','b'*40)]:
                    package = builds / name
                    (package / 'app').mkdir(parents=True)
                    (package / 'app/file').write_text(name)
                    (package / 'run').touch()
                    (package / 'build.json').write_text(json.dumps(dict(
                        revision=revision, package_sha256=table(package / 'app'))))
                launch = builds / 'start'
                launch.symlink_to(builds / 'running/run')
                app.software = Software(builds / 'running')
                app.restart_service = lambda: None  # Browser fixture never restarts its host.
                await app.warmup()
                await app.start(0)
                browser = await pw.chromium.launch(
                    executable_path=os.getenv("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium"),
                    args=['--ignore-certificate-errors-spki-list=' + pin])
                try:
                    page = await browser.new_page()
                    await page.route('**/*', lambda route: route.continue_()
                                     if route.request.url.startswith(app.url + '/') else route.abort())
                    errors = []
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    page.set_default_timeout(8000)
                    await page.goto(app.url)
                    await expect(page.get_by_role('heading', name='Set up pr0tect')).to_be_visible()
                    await page.goto(app.url + '/setup#setup=' + claim)
                    await expect(page.locator('[name=name]')).to_be_visible()
                    self.assertFalse('#' in page.url)
                    await page.locator('[name=name]').fill('fixture')
                    seed = base64.b32decode(await page.locator('code').text_content())
                    password = secrets.token_urlsafe(24)
                    with patch('pr0tect.access._now', return_value=90):
                        for attempt in range(2):
                            await page.locator('[name=password]').fill(password)
                            await page.locator('[name=confirm]').fill(password if attempt else password+'x')
                            await page.locator('[name=code]').fill(access.totp(seed, 3))
                            await page.get_by_text('Create account and sign in').click()
                            if not attempt:
                                await expect(page.get_by_role('alert')).to_contain_text('Passwords do not match')
                                await expect(page.locator('[name=name]')).to_have_value('fixture')
                                for field in ('password','confirm','code'):
                                    self.assertFalse(await page.locator(f'[name={field}]').input_value())
                        await expect(page.get_by_text('No services connected')).to_be_visible()
                    self.assertFalse(errors, errors)
                    await expect(page.locator('#versionNumber')).to_have_text('v' + __version__)
                    await page.locator('[data-action="versions"]').first.click()
                    await expect(page.locator('#sheetTitle')).to_have_text('Version and revision history')
                    await expect(page.locator('#sheetBody')).to_contain_text('Earlier Git revisions')
                    await expect(page.locator('#sheetBody')).to_contain_text('v' + __version__)
                    await page.get_by_role('button', name='Close panel').click()
                    # Change only a temporary launch pointer. No package is executed.
                    for state, target, label in [
                            ('staged', builds / 'staged/run', 'Next start · Change staged'),
                            ('missing', builds / 'missing/run', 'Do not restart'),
                            ('running', builds / 'running/run', 'Next start · Same build')]:
                        launch.unlink()
                        launch.symlink_to(target)
                        await page.reload()
                        await page.locator('[data-action="software"]').first.click()
                        await expect(page.get_by_role('heading', name='Software updates')).to_be_visible()
                        await expect(page.get_by_text(label, exact=False)).to_be_visible()
                        if state=='missing':
                            await expect(page.get_by_text('Check GitHub', exact=True)).to_have_count(0)
                        if state=='staged':
                            await expect(page.get_by_role('button', name='Restart now')).to_be_visible()
                    with patch.object(app.software, 'check', return_value=dict(state='review', operation='install',
                            revision='b'*40, package_sha256='c'*64, ticket='d'*12)):
                        await page.get_by_role('button', name='Check GitHub').click()
                        await expect(page.get_by_role('button', name='Install update')).to_be_visible()
                        await expect(page.locator('#buildCode')).to_have_count(0)
                        await page.get_by_role('button', name='Cancel').click()
                        await page.get_by_role('button', name='Check GitHub').click()
                        await page.route('**/api/software/install', lambda route: route.abort())
                        await page.get_by_role('button', name='Install update').click()
                        await expect(page.get_by_role('heading', name='Update outcome unconfirmed')).to_be_visible()
                        await expect(page.get_by_role('button', name='Check GitHub')).to_have_count(0)
                        await expect(page.get_by_text('Last reported running build')).to_be_visible()
                        await page.unroute('**/api/software/install')
                        self.assertEqual(launch.resolve(), builds / 'running/run')
                        await page.route('**/api/state', lambda route: route.abort())
                        await page.get_by_role('button', name='Refresh build status').click()
                        await expect(page.get_by_role('alert')).to_contain_text('Build status is unavailable')
                        await page.unroute('**/api/state')
                        # Simulate an independently staged selection while the
                        # acknowledgement remains unknown; the refresh must
                        # report it without selecting or restarting a build.
                        launch.unlink()
                        launch.symlink_to(builds / 'staged/run')
                        await page.get_by_role('button', name='Refresh build status').click()
                        await expect(page.get_by_text('Next start · Change staged')).to_be_visible()
                        await expect(page.get_by_role('button', name='Restart now')).to_be_visible()
                        self.assertFalse(app.restart_pending)
                        self.assertEqual(launch.resolve(), builds / 'staged/run')
                        launch.unlink()
                        launch.symlink_to(builds / 'running/run')
                        await page.reload()
                        await page.locator('[data-action="software"]').first.click()
                        await expect(page.get_by_role('button', name='Check GitHub')).to_be_visible()
                    await page.locator('.navItem[data-action="about"]').click()
                    await expect(page.locator('#sheetTitle')).to_have_text('About pr0tect')
                    await page.get_by_text('Hardware and capacity', exact=True).click()
                    await expect(page.locator('#sheetTitle')).to_have_text('Hardware and capacity')
                    await page.set_viewport_size(dict(width=390,height=844))
                    await expect(page.get_by_text('Open sizing wizard', exact=True)).to_be_visible()
                    self.assertTrue(await page.locator('#sheetBody').evaluate('e=>e.scrollWidth<=e.clientWidth+1'))
                    await page.get_by_text('Open sizing wizard', exact=True).click()
                    await expect(page.get_by_role('heading', name='Sizing wizard')).to_be_visible()
                    await page.set_viewport_size(dict(width=1280,height=800))
                    await page.locator('[data-action="web:home"]').first.click()
                    await page.get_by_text('+ Add service', exact=True).click()
                    await page.set_viewport_size(dict(width=390,height=844))
                    self.assertTrue(await page.locator('#workspacePage').evaluate('e=>e.scrollWidth<=e.clientWidth+1'))
                    await expect(page.locator('#wMode')).to_have_value('monitor')
                    await expect(page.locator('#wScreen')).to_be_checked()
                    self.assertFalse(await page.locator('#wPort').is_visible())
                    for name in ['Host', 'Address', 'Listen']:
                        if name == 'Listen':
                            await page.locator('#webFields summary').click()
                        await page.locator('#w'+name).fill(self.cfg[name.lower()])
                    for name in ['Cert', 'Key', 'CA']:
                        await page.locator('#w'+name).set_input_files(dict(name=name+'.pem',
                            mimeType='text/plain', buffer=self.cfg[name.lower()].encode()))
                    # A mismatched key and a mixed CA file are rejected before
                    # probing the origin. A first-time admin can correct just the file.
                    wrong = self.replacement('unused')['key']
                    await page.locator('#wKey').set_input_files(dict(name='wrong.pem',
                        mimeType='text/plain', buffer=wrong.encode()))
                    calls = self.calls
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('private key does not match')
                    await expect(page.locator('#wKey')).to_have_attribute('aria-invalid','true')
                    self.assertEqual(self.calls, calls)
                    await page.locator('#wKey').set_input_files(dict(name='key.pem',
                        mimeType='text/plain', buffer=self.cfg['key'].encode()))
                    await page.locator('#wCA').set_input_files(dict(name='mixed.pem',
                        mimeType='text/plain', buffer=(self.cfg['ca']+self.cfg['key']).encode()))
                    await page.locator('#webFields summary').click()
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('only public CA certificates')
                    await expect(page.locator('#wCA')).to_have_attribute('aria-invalid','true')
                    await expect(page.locator('#wCA')).to_be_visible()
                    self.assertEqual(self.calls, calls)
                    await page.locator('#wCA').set_input_files(dict(name='ca.pem',
                        mimeType='text/plain', buffer=self.cfg['ca'].encode()))
                    for name in ('Host','Address','Listen'):
                        await expect(page.locator('#w'+name)).to_have_value(self.cfg[name.lower()])
                    self.assertFalse(self.web.pending)
                    self.assertFalse(self.web.routes)
                    await page.locator('#wProbePath').fill('/health?invalid=1')
                    await page.locator('#webFields summary').click()
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('literal health path')
                    await expect(page.locator('#wProbePath')).to_have_attribute('aria-invalid','true')
                    await expect(page.locator('#wProbePath')).to_be_visible()
                    self.assertEqual(self.calls, calls)
                    await page.locator('#wProbePath').fill('/health')
                    await page.locator('#wPort').fill(fixtures.free_port())
                    await page.locator('#webFields summary').click()
                    self.assertFalse(await page.locator('#wPort').is_visible())
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Could not reach')
                    await expect(page.locator('#wPort')).to_have_attribute('aria-invalid','true')
                    await expect(page.locator('#wPort')).to_be_visible()
                    await expect(page.locator('#wMode')).to_have_value('monitor')
                    for name in ('Host','Address','Listen'):
                        await expect(page.locator('#w'+name)).to_have_value(self.cfg[name.lower()])
                    self.assertFalse(self.web.routes)
                    await page.locator('#wPort').fill(self.cfg['port'])
                    # A busy listener port is detected during the check, before
                    # probing the destination or creating a review.
                    conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
                    async with conflict:
                        calls = self.calls
                        await page.get_by_text('Check connection', exact=True).click()
                        await expect(page.locator('#webMessage')).to_contain_text('Gateway port unavailable')
                        await expect(page.locator('#wListen')).to_have_attribute('aria-invalid','true')
                        await expect(page.locator('#wPort')).to_have_value(self.cfg['port'])
                        self.assertEqual(self.calls, calls)
                        self.assertFalse(self.web.pending)
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_be_visible()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    await expect(page.locator('#webReview')).to_contain_text('HEAD /health')
                    await expect(page.locator('#webReview')).to_contain_text('bind-only check')
                    self.assertEqual(len(self.web.pending), 1)
                    await page.get_by_text('Edit settings', exact=True).click()
                    await expect(page.locator('#webFields')).to_be_visible()
                    self.assertFalse(self.web.pending)
                    for name in ('Host','Address','Listen','Port'):
                        await expect(page.locator('#w'+name)).to_have_value(self.cfg[name.lower()])
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_be_visible()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    abandoned = next(iter(self.web.pending))
                    await page.route('**/api/web/cancel', lambda route: route.abort())
                    await page.get_by_text('Edit settings', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Could not confirm review cancellation')
                    await expect(page.locator('#webFields')).to_be_visible()
                    self.assertIn(abandoned,self.web.pending)
                    await page.unroute('**/api/web/cancel')
                    # Reclaim the deliberately disconnected fixture's review.
                    await self.web.action('cancel',dict(id=abandoned))
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_be_visible()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    # A port can become unavailable between review and activation.
                    conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
                    async with conflict:
                        await page.get_by_text('Start monitoring', exact=True).click()
                        await expect(page.locator('#webMessage')).to_contain_text('Listener unavailable')
                        await expect(page.locator('#wListen')).to_have_attribute('aria-invalid','true')
                        await expect(page.locator('#wPort')).to_have_value(self.cfg['port'])
                        self.assertFalse(self.web.routes)
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_be_visible()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    await page.set_viewport_size(dict(width=1280,height=800))
                    # A transport refusal before apply reaches the gateway is
                    # distinct from a lost acknowledgement after the commit.
                    # Both must lead to a read-only check, not automatic retry.
                    await page.route('**/api/web/apply', lambda route: route.abort())
                    await page.get_by_text('Start monitoring', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Start unconfirmed')
                    await expect(page.get_by_text('Check connection', exact=True)).to_be_hidden()
                    for name in ('Host','Address','Listen','Port'):
                        await expect(page.locator('#w'+name)).to_have_value(self.cfg[name.lower()])
                    self.assertFalse(self.web.routes)
                    await page.unroute('**/api/web/apply')
                    calls = self.calls
                    await page.get_by_text('Check saved services', exact=True).click()
                    await expect(page.locator('#webStartMessage')).to_contain_text('No active or paused service')
                    await expect(page.get_by_text('Check connection', exact=True)).to_be_visible()
                    self.assertEqual(self.calls, calls)
                    self.assertFalse(self.web.routes)
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    self.assertFalse(self.web.routes)
                    # Commit via the real authenticated request handler, then
                    # replace its acknowledgement with a transport error.
                    dispatch = app.route
                    async def committed_without_ack(message):
                        result = await dispatch(message)
                        if message.head.target == b'/api/web/apply':
                            self.assertEqual(len(self.web.routes), 1)
                            raise Refused(503)
                        return result
                    with patch.object(app, 'route', side_effect=committed_without_ack):
                        await page.get_by_text('Start monitoring', exact=True).click()
                        await expect(page.locator('#webMessage')).to_contain_text('Start unconfirmed')
                    await expect(page.get_by_text('Check connection', exact=True)).to_be_hidden()
                    for name in ('Host','Address','Listen','Port'):
                        await expect(page.locator('#w'+name)).to_have_value(self.cfg[name.lower()])
                    self.assertEqual(len(self.web.routes), 1)
                    calls = self.calls
                    await page.route('**/api/web/status', lambda route: route.abort())
                    await page.get_by_text('Check saved services', exact=True).click()
                    await expect(page.locator('#webStartMessage')).to_contain_text('Current service status is unknown')
                    await expect(page.get_by_text('Check connection', exact=True)).to_be_hidden()
                    await expect(page.get_by_text('View saved services', exact=True)).to_be_hidden()
                    await page.unroute('**/api/web/status')
                    await page.get_by_text('Check saved services', exact=True).click()
                    await expect(page.locator('#webStartMessage')).to_contain_text('Running service '+self.cfg['host'])
                    await expect(page.get_by_text('Check connection', exact=True)).to_be_hidden()
                    self.assertEqual(self.calls, calls)
                    self.assertEqual(len(self.web.routes), 1)
                    await page.get_by_text('View saved services', exact=True).click()
                    await expect(page.get_by_text('Destination responding', exact=True)).to_be_visible()
                    await expect(page.get_by_text('Destination check: HEAD /health', exact=False)).to_be_visible()
                    await expect(page.get_by_text('No client requests seen.', exact=False)).to_be_visible()
                    for label in ('Forwarded','Blocked by policy','Other errors'):
                        await expect(page.locator('dt', has_text=label).locator('..').locator('dd')).to_have_text('0')
                    await expect(page.get_by_text('Monitoring only', exact=True)).to_be_visible()
                    calls = self.calls
                    await page.get_by_text('Verify client traffic', exact=True).click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Waiting for a client request')
                    await expect(page.locator('#watchDetails')).to_contain_text('not the destination')
                    await expect(page.locator('#watchDetails dt', has_text='Accepted HTTP requests').locator('..').locator('dd')).to_have_text('0')
                    self.assertEqual(self.calls, calls)  # status read never probes the origin
                    self.assertIn(b'200 OK', await self.request('POST'))
                    self.assertIn(b'200 OK', await self.request(path='/search?q=UNION+SELECT'))
                    # No manual refresh: the panel polls only status while open.
                    await expect(page.locator('#watchMessage')).to_contain_text('Client requests reached')
                    await expect(page.locator('#watchDetails dt', has_text='Accepted HTTP requests').locator('..').locator('dd')).to_have_text('2')
                    await expect(page.locator('#watchDetails dt', has_text='Responses relayed').locator('..').locator('dd')).to_have_text('2')
                    self.assertEqual(self.calls, calls+2)
                    await page.route('**/api/web/status', lambda route: route.abort())
                    await page.get_by_text('Refresh now', exact=True).click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Current status unknown')
                    await expect(page.locator('#watchDetails')).to_be_empty()
                    await page.unroute('**/api/web/status')
                    await page.get_by_text('Refresh now', exact=True).click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Client requests reached')
                    await page.get_by_role('button', name='Close panel').click()
                    await page.get_by_text('Refresh', exact=True).click()
                    await page.get_by_text('Request indicators · On · Matches recorded', exact=True).click()
                    await expect(page.locator('dt', has_text='Requests with indicators').locator('..').locator('dd')).to_have_text('1')
                    await page.get_by_text('Turn off basic indicators', exact=True).click()
                    await expect(page.get_by_text('Request indicators · Off', exact=True)).to_be_visible()
                    await page.get_by_text('Request indicators · Off', exact=True).click()
                    await page.get_by_text('Enable basic indicators', exact=True).click()
                    await expect(page.get_by_text('Request indicators · On · Matches recorded', exact=True)).to_be_visible()
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Source controls · Off', exact=True).click()
                    await page.get_by_label('Allowed IPv4 networks', exact=False).fill('127.0.0.1/32')
                    await page.get_by_text('Save source controls', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Source controls saved')
                    await expect(page.get_by_text('Source controls · Configured', exact=True)).to_be_visible()
                    await page.get_by_text('Request rules (0)', exact=True).click()
                    await page.get_by_label('Exact path').fill('/maintenance')
                    await page.get_by_text('Add rule', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Rule saved')
                    await page.get_by_text('Enable blocking', exact=True).click()
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    self.assertIn(b'200 OK', await self.request())
                    self.assertIn(b'403 Refused', await self.request('POST'))
                    await page.get_by_text('Refresh', exact=True).click()
                    await expect(page.locator('dt', has_text='Blocked by policy').locator('..').locator('dd')).to_have_text('1')
                    self.assertIn(b'403 Refused', await self.request(path='/search?q=UNION+SELECT'))
                    await page.get_by_text('Refresh', exact=True).click()
                    await page.get_by_text('Request indicators · On · Matching requests blocked', exact=True).click()
                    await expect(page.locator('dt', has_text='Requests with indicators').locator('..').locator('dd')).to_have_text('2')
                    await expect(page.get_by_text('Last client request', exact=False)).to_be_visible()
                    await page.reload()
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    change = self.replacement(next(iter(self.web.routes)))
                    await page.get_by_text('Replace certificate', exact=True).click()
                    for label, field in [('New certificate chain', 'cert'), ('New private key', 'key')]:
                        await page.get_by_label(label).set_input_files(dict(name=field+'.pem',
                            mimeType='text/plain', buffer=change[field].encode()))
                    old = await self.presented()
                    key_file = page.get_by_label('New private key')
                    await key_file.set_input_files(dict(name='old-key.pem',mimeType='text/plain',
                        buffer=self.cfg['key'].encode()))
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Save certificate', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('private key does not match')
                    await expect(key_file).to_have_attribute('aria-invalid','true')
                    self.assertEqual(old, await self.presented())
                    await key_file.set_input_files(dict(name='new-key.pem',mimeType='text/plain',
                        buffer=change['key'].encode()))
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Save certificate', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Certificate saved')
                    self.assertEqual(ssl.PEM_cert_to_DER_cert(change['cert']), await self.presented())
                    self.assertIn(b'403 Refused', await self.request('POST'))
                    self.assertIn(b'403 Refused', await self.request(path='/maintenance?test=1'))
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Pause service', exact=True).click()
                    await expect(page.get_by_text('Paused · No traffic', exact=True)).to_be_visible()
                    await expect(page.get_by_text('No services connected')).to_have_count(0)
                    self.assertFalse(self.web.routes)
                    with self.assertRaises(OSError):
                        await self.request()
                    await page.get_by_text('Change destination', exact=True).click()
                    bad_port = fixtures.free_port()
                    await page.get_by_label('Destination port', exact=True).fill(bad_port)
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Check and save destination', exact=True).click()
                    await expect(page.locator('[id^="destination-message-"]')).to_contain_text('Could not reach')
                    await expect(page.get_by_label('Destination IPv4 address', exact=True)).to_have_value(self.cfg['address'])
                    await expect(page.get_by_label('Destination port', exact=True)).to_have_value(bad_port)
                    await expect(page.get_by_label('Destination port', exact=True)).to_have_attribute('aria-invalid','true')
                    await page.get_by_label('Destination port', exact=True).fill(self.cfg['port'])
                    health_path = page.locator('input[id^="dest-probe-path-"]')
                    await expect(health_path).to_have_value('/health')
                    await health_path.fill('/health#bad')
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Check and save destination', exact=True).click()
                    await expect(page.locator('[id^="destination-message-"]')).to_contain_text('literal health path')
                    await expect(health_path).to_have_attribute('aria-invalid','true')
                    await expect(health_path).to_have_value('/health#bad')
                    self.assertFalse(self.web.routes)
                    await health_path.fill('/status')
                    await page.get_by_text('Advanced · Destination TLS trust', exact=True).click()
                    trust = page.locator('select[id^="dest-trust-"]')
                    await expect(trust).to_be_visible()
                    ca_file = page.get_by_label('New private CA PEM file', exact=True)
                    await expect(trust).to_have_value('keep')
                    await expect(ca_file).to_be_hidden()
                    await trust.select_option('replace')
                    await expect(ca_file).to_be_visible()
                    unrelated = _read(_issue(datetime.now(timezone.utc), 'Unrelated fixture CA'))[0]
                    await ca_file.set_input_files(dict(name='wrong-ca.pem', mimeType='text/plain',
                        buffer=unrelated.public_bytes(Encoding.PEM)))
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Check and save destination', exact=True).click()
                    await expect(page.locator('[id^="destination-message-"]')).to_contain_text('Server identity failed')
                    await expect(trust).to_have_value('replace')
                    await expect(ca_file).to_have_attribute('aria-invalid','true')
                    await expect(page.get_by_label('Destination port', exact=True)).to_have_value(self.cfg['port'])
                    self.assertFalse(self.web.routes)
                    await ca_file.set_input_files(dict(name='right-ca.pem', mimeType='text/plain',
                        buffer=self.cfg['ca'].encode()))
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Check and save destination', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Destination saved')
                    await expect(page.get_by_text('Saved health check: HEAD /status', exact=True)).to_be_visible()
                    await expect(page.get_by_text('Paused · No traffic', exact=True)).to_be_visible()
                    self.assertFalse(self.web.routes)
                    # Cancelling the less restrictive recovery option changes nothing.
                    page.once('dialog', lambda dialog: dialog.dismiss())
                    await page.get_by_text('Resume in monitoring', exact=True).click()
                    await expect(page.get_by_text('Paused · No traffic', exact=True)).to_be_visible()
                    await expect(page.get_by_text('Saved mode: Blocking.', exact=False)).to_be_visible()
                    self.assertFalse(self.web.routes)
                    # Keep the configuration when the listener cannot be reopened.
                    conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
                    async with conflict:
                        page.once('dialog', lambda dialog: dialog.accept())
                        await page.get_by_text('Resume in monitoring', exact=True).click()
                        await expect(page.get_by_text('Resume failed ·', exact=False)).to_be_visible()
                        await expect(page.get_by_text('Saved mode: Blocking.', exact=False)).to_be_visible()
                        await expect(page.get_by_text('Paused · No traffic', exact=True)).to_be_visible()
                        self.assertFalse(self.web.routes)
                        await page.get_by_text('Change gateway port', exact=True).click()
                        port = page.get_by_label('New gateway port', exact=True)
                        await port.fill(self.cfg['listen'])
                        page.once('dialog', lambda dialog: dialog.accept())
                        await page.get_by_text('Check and save gateway port', exact=True).click()
                        await expect(page.locator('[id^="listen-message-"]')).to_contain_text('Gateway port unavailable')
                        await expect(port).to_have_value(self.cfg['listen'])
                        await expect(port).to_have_attribute('aria-invalid','true')
                        new_port = fixtures.free_port()
                        await port.fill(new_port)
                        page.once('dialog', lambda dialog: dialog.accept())
                        await page.get_by_text('Check and save gateway port', exact=True).click()
                        await expect(page.locator('#webMessage')).to_contain_text('Gateway port saved')
                        await expect(page.get_by_text('Paused · No traffic', exact=True)).to_be_visible()
                        self.assertFalse(self.web.routes)
                        self.cfg['listen'] = new_port
                        with self.assertRaises(OSError):
                            await self.request()
                        page.once('dialog', lambda dialog: dialog.accept())
                        await page.get_by_text('Resume in monitoring', exact=True).click()
                        await expect(page.locator('#webMessage')).to_contain_text('Service resumed in monitoring')
                    await expect(page.get_by_text('Monitoring only', exact=True)).to_be_visible()
                    self.assertIn(b'200 OK', await self.request(path='/maintenance?test=1'))
                    await page.get_by_text('Refresh', exact=True).click()
                    await expect(page.get_by_text('Monitoring only', exact=True)).to_be_visible()
                    page.once('dialog', lambda dialog: dialog.accept())
                    await page.get_by_text('Enable blocking', exact=True).click()
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    self.assertIn(b'403 Refused', await self.request(path='/maintenance?test=1'))
                    self.assertIn(b'200 OK', await self.request())
                    self.origin.close()
                    await self.origin.wait_closed()
                    await self.web.check_health(due=0)
                    await page.get_by_text('Refresh', exact=True).click()
                    await expect(page.get_by_text('Check failed', exact=True)).to_be_visible()
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    await expect(page.locator('dt', has_text='Needs attention').locator('..').locator('dd')).to_have_text('1')
                    await page.get_by_text('Check server', exact=True).click()
                    await expect(page.get_by_text('Check failed', exact=True)).to_be_visible()
                    await expect(page.get_by_text('Last check · HTTP 200', exact=False)).to_have_count(0)
                    await self.restart_origin()
                    await self.web.check_health(due=0)
                    await page.get_by_text('Refresh', exact=True).click()
                    await expect(page.get_by_text('Destination responding', exact=True)).to_be_visible()
                    await expect(page.locator('dt', has_text='Needs attention').locator('..').locator('dd')).to_have_text('0')
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    plain = await self.plain_origin()
                    await page.get_by_text('+ Add service', exact=True).click()
                    await expect(page.locator('#wProtocol')).to_have_value('https')
                    await page.locator('#wProtocol').select_option('http')
                    await expect(page.locator('#wIdentity')).to_be_hidden()
                    await expect(page.locator('#wWarning')).to_be_visible()
                    await page.locator('#webFields summary').click()
                    await expect(page.locator('#wPort')).to_have_value('80')
                    await expect(page.locator('#wListen')).to_have_value('8080')
                    for name in ['Host', 'Address', 'Port', 'Listen']:
                        await page.locator('#w'+name).fill(plain[name.lower()])
                    await page.locator('#wMode').select_option('block')
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP is unencrypted')
                    await page.get_by_text('Start blocking', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Listener started')
                    self.assertIn(b'200 OK', await self.plain_request(plain))
                    self.assertIn(b'403 Refused', await self.plain_request(plain, 'POST'))
                    # HTTP and HTTPS intentionally share the fixture hostname.
                    # Select the exact plain listener, not a hostname alone.
                    key = next(r['id'] for r in self.web.snapshot()['routes']
                               if r['protocol']=='http' and int(r['listen'])==int(plain['listen']))
                    await page.locator(f'button[data-action="web:watch:{key}"]').click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Waiting for a client request')
                    self.assertIn(b'403 Refused', await self.plain_request(plain, 'POST'))
                    await page.get_by_text('Refresh now', exact=True).click()
                    await expect(page.locator('#watchDetails dt', has_text='Denied by policy').locator('..').locator('dd')).to_have_text('1')
                    await self.web.action('pause', dict(id=key))
                    await self.web.action('resume', dict(id=key))
                    await page.get_by_text('Refresh now', exact=True).click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Listener restarted')
                    await expect(page.locator('#watchDetails')).to_be_empty()
                    await page.get_by_text('Start new observation', exact=True).click()
                    await expect(page.locator('#watchMessage')).to_contain_text('Waiting for a client request')
                    await page.get_by_role('button', name='Close panel').click()
                    await page.get_by_role('button', name='Sign out', exact=True).click()
                    await expect(page.get_by_role('heading', name='Administrator sign in')).to_be_visible()
                    self.assertFalse(app.authorization.sessions)
                    await page.goto(app.url + '/login')
                    for step in (3, 4):
                        with patch('pr0tect.access._now', return_value=step * 30):
                            await page.get_by_label('Username').fill('fixture')
                            await page.get_by_label('Password').fill(password)
                            await page.get_by_label('Authenticator code').fill(access.totp(seed, step))
                            await page.get_by_role('button', name='Sign in', exact=True).click()
                            if step == 3:
                                await expect(page.get_by_role('alert')).to_contain_text('Sign-in failed')
                                self.assertFalse(app.authorization.sessions)
                            else:
                                await expect(page.get_by_role('heading', name='Web services', exact=True)).to_be_visible()
                    await page.goto(app.url + '/login')
                    await expect(page).to_have_url(app.url + '/')
                    await expect(page.get_by_text('Blocking', exact=True)).to_have_count(2)
                    self.assertFalse(errors, errors)
                finally:
                    await asyncio.wait_for(browser.close(), 10)
                    app.web = None
                    await asyncio.wait_for(app.close(), 10)


if __name__ == '__main__':
    unittest.main()
