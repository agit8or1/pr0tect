"""Short, closed-loop HTTPS wizard measurement. Never a dedicated capacity result."""
import asyncio
import json
import math
import ssl
import time
import unittest

import test_web_services as fixtures


class ListenerSmoke(fixtures.WebTests):
    async def test_listener(self):
        loop = asyncio.get_running_loop()
        loop.set_debug(False)
        with self.isolated():
            upstream_port = await self.persistent_origin()
            review = await self.web.action('test', dict(self.cfg, mode='monitor', profile='forms',
                                                         port=upstream_port))
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            await self.web.action('add-rule', dict(id=key, path='/orders', method='POST',
                                                   kind='json', field='order_id'))
            await self.web.action('block', dict(id=key))
            ctx = ssl.create_default_context(cadata=self.cfg['ca'])
            host, port = self.cfg['host'], int(self.cfg['listen'])
            order = json.dumps(dict(order_id='a' * 8177), separators=(',', ':')).encode()
            self.assertEqual(len(order), 8192)
            async def lane(index, cycles, reuse, samples):
                mix = ['read'] * 8 + ['json'] * 3
                mix = mix[index:] + mix[:index] + ['denial']
                for _ in range(cycles):
                    writer = None
                    try:
                        for kind in mix:
                            body = {'read': b'', 'json': order, 'denial': b'{}'}[kind]
                            method = 'POST' if body else 'GET'
                            connection = 'keep-alive' if reuse else 'close'
                            packet = (f'{method} /orders HTTP/1.1\r\nHost: {host}\r\nConnection: {connection}\r\n'
                                      f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body
                            start = time.perf_counter()
                            if writer is None:
                                reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=ctx,
                                                                              server_hostname=host)
                            writer.write(packet)
                            await writer.drain()
                            head = await reader.readuntil(b'\r\n\r\n')
                            self.assertEqual(head.split()[1], b'403' if kind == 'denial' else b'200')
                            expected = b'' if kind == 'denial' else body or b'lab response'
                            lengths = [int(line.partition(b':')[2]) for line in head.split(b'\r\n')
                                       if line.lower().startswith(b'content-length:')]
                            self.assertEqual(lengths, [len(expected)])
                            self.assertTrue(await reader.readexactly(len(expected)) == expected)
                            if not reuse or kind == 'denial':
                                self.assertEqual(await reader.read(), b'')
                                writer.close()
                                await writer.wait_closed()
                                writer = None
                            if samples is not None:
                                samples[kind].append((time.perf_counter() - start) * 1000)
                    finally:
                        if writer:
                            writer.close()
                            await writer.wait_closed()

            async def run(cycles, reuse, samples=None):
                await asyncio.gather(*(lane(i, cycles, reuse, samples) for i in range(8)))

            async with asyncio.timeout(120):
                for screen, reuse in ((False, False), (True, False), (False, True), (True, True)):
                    await self.web.action('monitor', dict(id=key))
                    await self.web.action('screen', dict(id=key, enabled=screen))
                    await self.web.action('block', dict(id=key))
                    await run(1, reuse)
                    samples = {name: [] for name in ('read', 'json', 'denial')}
                    route = self.web.routes[key]
                    before = route.status()
                    requests, sockets = self.origin_requests, self.origin_connections
                    start = time.perf_counter()
                    await run(10, reuse, samples)
                    elapsed = time.perf_counter() - start
                    after = route.status()
                    for field, expected in dict(received=960, delivered=880, matches=80, blocked=80, errors=0).items():
                        self.assertEqual(after[field] - before[field], expected)
                    self.assertEqual(self.origin_requests - requests, 880)
                    self.assertEqual(self.origin_connections - sockets, 80 if reuse else 880)
                    self.assertEqual(after['reasons']['uninspected'], 0)
                    self.assertEqual(after['screening']['requests'] - before['screening']['requests'],
                                     960 if screen else 0)
                    self.assertEqual(after['screening']['matches'], 0)
                    self.assertEqual(after['screening']['unavailable_bodies'], 0)
                    report = dict(screen=screen, clients=8, requests=960, forwarded=880, denied=80,
                                  reuse=reuse, upstream_connections=self.origin_connections - sockets,
                                  seconds=round(elapsed, 4), requests_per_second=round(960 / elapsed, 2))
                    for kind, values in samples.items():
                        values.sort()
                        report[kind] = dict(count=len(values), **{
                            f'p{p}_ms': round(values[math.ceil(len(values) * p / 100) - 1], 3)
                            for p in (50, 95, 99)})
                    print('HTTPS_LISTENER_SMOKE ' + json.dumps(report, sort_keys=True), flush=True)


if __name__ == '__main__':
    unittest.main()
