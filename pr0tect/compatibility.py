"""Compare fixed, opt-in web workflows directly and through a loopback gateway."""
import asyncio
import http.client
import time
from dataclasses import dataclass

from .profile import Invalid
from .store import stamp, utcnow

PREFIX = '/_pr0tect_lab/'
CONTRACT = 'web-workflows-v1'
PRODUCTS = ('IIS', 'Apache', 'Nginx')
EXCLUSIONS = ('Windows integrated authentication', 'RD Gateway', 'WebSockets', 'HTTP/2')
# Transport framing, the server clock and the deliberately closed connection may vary.
IGNORE = {'date', 'connection', 'keep-alive', 'transfer-encoding', 'content-length'}


@dataclass(frozen=True)
class Workflow:
    key: str
    title: str
    status: int = 200
    headers: tuple = ()
    payload: bytes = b''
    media: str = ''
    delay: float = 0.0

    @property
    def method(self):
        return 'POST' if self.payload else 'GET'

    @property
    def target(self):
        return PREFIX + self.key


WORKFLOWS = (
    Workflow('auth', 'Authentication challenge', 401, (('www-authenticate', 'Bearer realm="lab"'),)),
    Workflow('redirect', 'Redirect target', 302, (('location', '/preview'),)),
    Workflow('cookies', 'Separate cookies', headers=(('set-cookie', 'a=1; HttpOnly'),
                                                     ('set-cookie', 'b=2; Secure'))),
    Workflow('delay', 'Delayed response', delay=1.0),
    Workflow('upload', '256 KiB upload', payload=bytes(range(256)) * 1024, media='application/octet-stream'),
    Workflow('api', 'JSON API', payload=b'{"demo":true}', media='application/json'),
)


def fields(response):
    return sorted((key.lower(), value) for key, value in response[1] if key.lower() not in IGNORE)


def evaluate(workflow, direct, proxied, elapsed):
    """Require both the fixture contract and parity. Never export header values or bodies."""
    expected = workflow.headers
    checked = {key for key, _ in expected}
    checks = dict(status=direct[0] == proxied[0] == workflow.status,
                  headers=fields(direct) == fields(proxied) and
                  [pair for pair in fields(direct) if pair[0] in checked] == sorted(expected),
                  body=direct[2] == proxied[2] == (workflow.payload or b'lab response'))
    if workflow.delay:
        checks['delay'] = min(elapsed) >= 900
    return dict(workflow=workflow.key, label=workflow.title, method=workflow.method,
                direct=direct[0], gateway=proxied[0], direct_ms=elapsed[0], gateway_ms=elapsed[1],
                checks=checks, passed=all(checks.values()))


async def compare(gateway, ca, *, fixture=None):
    from .lab import request
    gateway.inventory.require(admin=True)
    record = gateway.inventory.show(gateway.service, gateway.revision)
    product = record['profile']['product']
    if product not in PRODUCTS or fixture is not None and fixture != product:
        raise Invalid('Choose the product declared in the approved lab profile.')

    async def send(via_gateway, target, workflow=None):
        host = gateway.host if via_gateway else gateway.origin.hostname
        port = gateway.port if via_gateway else gateway.origin.port or 443
        trust = gateway.tls.public_root if via_gateway else ca
        method, body, headers = 'GET', None, {}
        if workflow:
            method, body = workflow.method, workflow.payload or None
            if workflow.media:
                headers['Content-Type'] = workflow.media
        before = time.perf_counter()
        result = await asyncio.wait_for(asyncio.to_thread(
            request, port, trust, method, target, body, headers, host), 6)
        return result, round((time.perf_counter() - before) * 1000, 1)

    try:
        ready, _ = await send(False, PREFIX + 'ready')
        if ready[0] != 200 or ready[2] != CONTRACT.encode():
            raise Invalid('The dedicated origin has not opted into this workflow contract.')
        results = []
        for workflow in WORKFLOWS:
            direct, a = await send(False, workflow.target, workflow)
            proxied, b = await send(True, workflow.target, workflow)
            results.append(evaluate(workflow, direct, proxied, (a, b)))
    except (OSError, http.client.HTTPException, asyncio.TimeoutError) as error:
        raise Invalid('The loopback workflow did not complete. Check the fixture and TLS identity.') from error
    return dict(tenant=gateway.inventory.tenant, service=gateway.service, product=product,
                profile=product.lower() + '-portal-v1', contract=CONTRACT,
                profile_revision=gateway.revision, policy_revision=gateway.monitor.revision,
                source='configured lab' if fixture else 'synthetic origin',
                authentication='Bearer challenge only', exclusions=list(EXCLUSIONS), at=stamp(utcnow()),
                passed=sum(row['passed'] for row in results), results=results)


async def check(directory, inventory, service, ca, fixture):
    from .gateway import Gateway
    gateway = Gateway(directory, inventory, service, ca)
    await gateway.start()
    try:
        report = await compare(gateway, ca, fixture=fixture)
        with inventory._write():
            inventory._event(service, 'workflow_check', report)
        return report
    finally:
        await gateway.close()
