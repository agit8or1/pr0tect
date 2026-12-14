"""Isolated real-server integration checks. All listeners bind IPv4 loopback."""
import asyncio
import contextlib
from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import NoEncryption, pkcs12

from scripts.server_lab.phase3 import validate
from pr0tect import access
from pr0tect.advisories import ingest
from pr0tect.exposure import record_gap, review
from pr0tect.report import render_review
from pr0tect.reviews import saved
from pr0tect.certificates import PEM, _issue, _read
from pr0tect.compatibility import WORKFLOWS, compare
from pr0tect.gateway import Gateway
from pr0tect.onboarding import Wizard
from pr0tect.lab import HOST, ORIGIN, ROOT, echo, profile, request
from pr0tect.store import BASE, UPGRADE, Inventory, digest, stamp, utcnow


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def certificates(folder):
    now = utcnow()
    issuer = _read(_issue(now, 'pr0tect ephemeral CI root'))
    (folder / 'root.pem').write_bytes(issuer[0].public_bytes(PEM))
    for name in [HOST, ORIGIN]:
        pem = _issue(now, name, issuer=issuer, hostname=name)
        (folder / (name + '.pem')).write_bytes(pem)
        if name == ORIGIN:
            cert, key = _read(pem)
            (folder / 'leaf.pem').write_bytes(cert.public_bytes(PEM))
            (folder / 'origin.pfx').write_bytes(
                pkcs12.serialize_key_and_certificates(b'lab', key, cert, None, NoEncryption()))


class TemporaryTLS:
    """CI-only certificate storage. Windows never opens the Linux key store."""
    def __init__(self, directory, inventory, service):
        self.public_root = directory / 'root.pem'
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.set_alpn_protocols(['http/1.1'])
        self.context.load_cert_chain(directory / (HOST + '.pem'))
        self.context.sni_callback = lambda _, name, ctx: None if name == HOST else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    def refresh(self):
        pass

    def status(self):
        return {}

    async def watch(self):
        await asyncio.Event().wait()


def prepare(db, product, upstream, *, empty=False):
    db.row_factory = sqlite3.Row
    db.executescript(BASE + UPGRADE)
    seed = secrets.token_bytes(20)
    with db:
        db.execute("INSERT INTO workspace VALUES(1,'atlas')")
        db.execute("INSERT INTO review_keys VALUES('atlas',?)", (secrets.token_bytes(32),))
        access.register(db, access.Login('atlas', 'lab', secrets.token_hex(24),
                                         access.totp(seed, int(time.time()) // 30)), seed)
    inventory = Inventory(db, 'atlas', 'lab')
    if empty:
        return inventory
    doc = json.loads(profile(HOST, upstream))
    doc['product'] = doc['observations'][0]['product'] = product
    data = json.dumps(doc).encode()
    inventory.apply(data, 0, 'Dedicated CI origin', approved=digest(data))
    policy = json.loads((ROOT / 'examples/portal-policy.json').read_bytes())
    for route, name in zip(policy['routes'], ('api', 'redirect')):
        route['path'] = '/_pr0tect_lab/' + name
    inventory.save_policy(json.dumps(policy).encode(), 0, 'CI monitor')
    return inventory


@contextlib.contextmanager
def server(product, folder, upstream, backend):
    if product == 'IIS':
        args = ['powershell.exe', '-NoProfile', '-File', str(Path(__file__).with_name('iis.ps1')),
                '-Root', str(folder), '-Port', str(upstream)]
        try:
            subprocess.run(args, check=True)
            yield
        finally:
            subprocess.run([*args, '-Cleanup'], check=True)
        return
    config = folder / 'server.conf'
    if product == 'Apache':
        binary = shutil.which('apache2') or '/usr/sbin/apache2'
        subprocess.run([binary, '-v'], check=True)
        mods = ['mpm_event', 'authz_core', 'ssl', 'proxy', 'proxy_http', 'socache_shmcb']
        config.write_text(''.join(f'LoadModule {m}_module /usr/lib/apache2/modules/mod_{m}.so\n'
                                  for m in mods) + f"""
ServerRoot "{folder}"
ServerName {ORIGIN}
PidFile "{folder}/httpd.pid"
ErrorLog /dev/stderr
Listen 127.0.0.1:{upstream}
<VirtualHost 127.0.0.1:{upstream}>
SSLEngine on
SSLCertificateFile "{folder}/leaf.pem"
SSLCertificateKeyFile "{folder}/{ORIGIN}.pem"
ProxyPass / http://127.0.0.1:{backend}/ disablereuse=On
</VirtualHost>
""")
        args = [binary, '-f', str(config), '-DFOREGROUND']
    else:
        binary = os.environ.get('NGINX_BIN', 'nginx')
        subprocess.run([binary, '-v'], check=True)
        config.write_text(f"""
daemon off;
pid {folder}/nginx.pid;
error_log stderr;
events {{ worker_connections 64; }}
http {{
 access_log off;
 client_body_temp_path {folder}/body;
 proxy_temp_path {folder}/proxy;
 fastcgi_temp_path {folder}/fcgi;
 uwsgi_temp_path {folder}/uwsgi;
 scgi_temp_path {folder}/scgi;
 server {{
  listen 127.0.0.1:{upstream} ssl;
  server_name {ORIGIN};
  ssl_certificate {folder}/leaf.pem;
  ssl_certificate_key {folder}/{ORIGIN}.pem;
  location / {{
   proxy_pass http://127.0.0.1:{backend};
   proxy_redirect off;
   proxy_http_version 1.1;
  }}
 }}
}}
""")
        args = [binary, '-p', str(folder), '-e', 'stderr', '-c', str(config)]
    child = subprocess.Popen(args, cwd=folder)
    try:
        yield
    finally:
        child.terminate()
        child.wait(timeout=10)


def exposure_check(inventory, product):
    # Use the actual six gateway observations and a fictional component, never a real CVE.
    examples = ROOT / 'examples'
    advisory = json.loads((examples / 'atlas-osv.json').read_bytes())
    part = advisory['affected'][0]
    part['ranges'] = [dict(type='SEMVER', events=[dict(introduced='1.0.0'), dict(fixed='1.6.0')])]
    part['database_specific'] = dict(pr0tect_backports=[
        dict(build='1.4.0+dist.2', reference='Fictional fix 42')])
    terms = 'Synthetic CI evidence'
    ingest(inventory, 'vendor', 'osv', terms, json.dumps(advisory).encode())
    ingest(inventory, 'catalog', 'kev', terms, (examples / 'atlas-kev.json').read_bytes())
    score = dict(status='OK', total=1, data=[dict(cve='CVE-2099-0001', epss='0.0532',
                                                date=utcnow().date().isoformat())])
    ingest(inventory, 'score', 'epss', terms, json.dumps(score).encode())
    now = utcnow()
    record_gap(inventory, 'portal', stamp(now - timedelta(minutes=25)),
               stamp(now - timedelta(minutes=5)), 'missing-inventory')
    first = review(inventory, 'portal', advisory['id'], save=True)
    validate(inventory, product, first, advisory)
    profile_doc = inventory.show('portal')['profile']
    obs = profile_doc['observations'][0]
    obs['build'] = '1.4.0'
    data = json.dumps(profile_doc).encode()
    inventory.apply(data, 1, 'Synthetic affected interval', approved=digest(data))
    affected = review(inventory, 'portal', advisory['id'])
    obs['build'] = '1.4.0+dist.2'
    data = json.dumps(profile_doc).encode()
    inventory.apply(data, 2, 'Synthetic vendor backport', approved=digest(data))
    later = review(inventory, 'portal', 'CVE-2099-0001', save=True)
    retry = review(inventory, 'portal', advisory['id'], save=True)
    advisory.update(modified='2025-02-01T00:00:00Z', withdrawn='2025-02-01T00:00:00Z')
    ingest(inventory, 'vendor', 'osv', terms, json.dumps(advisory).encode())
    withdrawn = review(inventory, 'portal', advisory['id'], save=True)
    original = saved(inventory, 'portal', first['review_id'])
    checks = dict(
        signals=(first['severity'], first['likelihood'], first['exploitation']) ==
                ('HIGH', '5.32% · 30 days', 'KEV listed'),
        versions=[r['version_status'] for r in (first, affected, later, withdrawn)] ==
                 ['affected', 'affected', 'unaffected', 'unknown'],
        history=later['reviewed'] == 6 and later['leads'] == 2 and
                later['earliest']['route'] == '/_pr0tect_lab/redirect' and
                later['latest']['route'] == '/_pr0tect_lab/api' and later['latest']['profile_revision'] == 1,
        gaps=later['gaps']['Incomplete inspection'] == 4 and
             later['gaps']['Unverified or alternate listener paths'] == 1,
        separate=later['mitigation'] == later['patch'] == 'unverified' and
                 later['investigation'] == 'review needed' and later['policy'] == 'monitor',
        archive=original == first and retry == later and len(saved(inventory, 'portal')) == 3 and
                'Listener coverage' in render_review(original))
    print('EXPOSURE_RESULTS', json.dumps(dict(product=product, synthetic=True, checks=checks,
                                              reviewed=later['reviewed'], leads=later['leads'])), flush=True)
    if not all(checks.values()):
        raise RuntimeError('Synthetic exposure review mismatch')


async def main(product):
    if product not in ('IIS', 'Apache', 'Nginx'):
        raise ValueError('Unknown CI server')
    with tempfile.TemporaryDirectory() as tmp, contextlib.closing(sqlite3.connect(':memory:')) as db:
        folder = Path(tmp).resolve()
        certificates(folder)
        ca = folder / 'root.pem'
        backend = await asyncio.start_server(echo, '127.0.0.1', 0)
        async with backend:
            upstream = port()
            inventory = prepare(db, product, upstream)
            with server(product, folder, upstream, backend.sockets[0].getsockname()[1]):
                for attempt in range(45):
                    try:
                        response = await asyncio.to_thread(request, upstream, ca, 'GET',
                                                           '/_pr0tect_lab/ready', host=ORIGIN)
                        if response[0] == 200:
                            break
                        if attempt == 44:
                            raise RuntimeError('Unexpected fixture status ' + str(response[0]))
                    except OSError:
                        if attempt == 44:
                            raise
                    await asyncio.sleep(.4)
                # Give the preview its own inventory. The CI TLS adapter serves HOST.
                with contextlib.closing(sqlite3.connect(':memory:')) as wizard_db:
                    trial = prepare(wizard_db,product,upstream,empty=True)
                    wizard = Wizard(trial,f'https://{ORIGIN}:{upstream}',ca)
                    fields = dict(service='onboard',owner='CI lab',hostname=HOST,product=product,
                                  build='test-fixture',path='/_pr0tect_lab/ready')
                    with patch('pr0tect.gateway.LabTLS', lambda directory, inv, name: TemporaryTLS(folder,inv,name)):
                        tested = await wizard.test(fields,workflows=True)
                    saved = wizard.save(tested['ticket'])
                    if len(saved['workflows'])!=6 or trial.show('onboard',policy=True)['policy']['mode']!='monitor':
                        raise RuntimeError('Wizard failed to verify the configured origin.')
                    print('WIZARD_RESULTS',product,saved['status'],saved['refused'],len(saved['workflows']),flush=True)
                with patch('pr0tect.gateway.LabTLS', TemporaryTLS):
                    gateway = Gateway(folder, inventory, 'portal', ca)
                await gateway.start()
                try:
                    result = await compare(gateway, ca, fixture=product)
                    print('WORKFLOW_RESULTS', json.dumps(result, sort_keys=True), flush=True)
                    if result['passed'] != len(WORKFLOWS):
                        raise RuntimeError('Workflow mismatch')
                    exposure_check(inventory, product)
                finally:
                    await gateway.close()


if __name__ == '__main__':
    asyncio.run(main(sys.argv[1]))
