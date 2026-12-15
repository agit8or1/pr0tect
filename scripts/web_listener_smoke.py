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
            review = await self.web.action('test', dict(self.cfg, mode='monitor', profile='forms'))
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            await self.web.action('add-rule', dict(id=key, path='/orders', method='POST',
                                                   kind='json', field='order_id'))
            await self.web.action('block', dict(id=key))
            ctx = ssl.create_default_context(cadata=self.cfg['ca'])
            host, port = self.cfg['host'], int(self.cfg['listen'])
            order = json.dumps(dict(order_id='a' * 8177), separators=(',', ':')).encode()
            self.assertEqual(len(order), 8192)
            samples = {name: [] for name in ('read', 'json', 'denial')}

            async def exchange(kind, record):
                body = {'read': b'', 'json': order, 'denial': b'{}'}[kind]
                method = 'POST' if body else 'GET'
                packet = (f'{method} /orders HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n'
                          f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body
                start = time.perf_counter()
                reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=ctx,
                                                                server_hostname=host)
                try:
                    writer.write(packet)
                    await writer.drain()
                    raw = await reader.read()
                    head, separator, result = raw.partition(b'\r\n\r\n')
                    self.assertTrue(separator)
                    self.assertEqual(head.split()[1], b'403' if kind == 'denial' else b'200')
                    self.assertTrue(result == (b'' if kind == 'denial' else body or b'lab response'))
                    if record:
                        samples[kind].append((time.perf_counter() - start) * 1000)
                finally:
                    writer.close()
                    await writer.wait_closed()

            async def lane(index, cycles, record):
                mix = ['read'] * 8 + ['json'] * 3 + ['denial']
                for step in range(cycles * len(mix)):
                    await exchange(mix[(index + step) % len(mix)], record)

            async def run(cycles, record):
                await asyncio.gather(*(lane(i, cycles, record) for i in range(8)))

            async with asyncio.timeout(90):
                await run(1, False)
                route = self.web.routes[key]
                before = route.status()
                origin = self.calls
                start = time.perf_counter()
                await run(10, True)
                elapsed = time.perf_counter() - start
            after = route.status()
            for field, expected in dict(delivered=880, matches=80, blocked=80, errors=0).items():
                self.assertEqual(after[field] - before[field], expected)
            self.assertEqual(self.calls - origin, 880)
            self.assertEqual(after['reasons']['uninspected'], 0)
            report = dict(clients=8, requests=960, forwarded=880, denied=80,
                          seconds=round(elapsed, 4), requests_per_second=round(960 / elapsed, 2))
            for kind, values in samples.items():
                values.sort()
                report[kind] = dict(count=len(values), **{
                    f'p{p}_ms': round(values[math.ceil(len(values) * p / 100) - 1], 3)
                    for p in (50, 95, 99)})
            print('HTTPS_LISTENER_SMOKE ' + json.dumps(report, sort_keys=True), flush=True)


if __name__ == '__main__':
    unittest.main()
