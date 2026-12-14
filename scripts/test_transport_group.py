import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from pr0tect.__main__ import arguments
from pr0tect.profile import Invalid
from pr0tect.transport_group import Group, serve
from pr0tect.relay import LOCAL
from test_relay import Echo, Client, echo

PLAN = Path(__file__).resolve().parents[1] / 'examples/transport-group.json'


class TransportGroup(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.inv = Mock(tenant='atlas')
        self.plan = json.loads(PLAN.read_bytes())
        self.tcp, self.udp = self.plan['listeners']

    def group(self):
        return Group(json.dumps(self.plan).encode(), 'atlas')

    async def test_independent_tcp_udp_and_shutdown(self):
        server = await asyncio.start_server(echo, LOCAL, 0)
        self.addCleanup(server.close)
        loop = asyncio.get_running_loop()
        origin, _ = await loop.create_datagram_endpoint(Echo, local_addr=(LOCAL, 0))
        self.addCleanup(origin.close)
        self.tcp['upstream'] = server.sockets[0].getsockname()[1]
        self.udp['upstream'] = origin.get_extra_info('sockname')[1]
        group = self.group()
        await group.start(self.inv)
        self.addAsyncCleanup(group.close)
        tcp, udp = group.report()['listeners'].values()
        reader, writer = await asyncio.open_connection(LOCAL, tcp['port'])
        self.addCleanup(writer.close)
        writer.write(b'stream')
        self.assertEqual(await asyncio.wait_for(reader.readexactly(6), 2), b'stream')
        sock, client = await loop.create_datagram_endpoint(Client, remote_addr=(LOCAL, udp['port']))
        self.addCleanup(sock.close)
        sock.sendto(b'datagram')
        self.assertEqual(await asyncio.wait_for(client.messages.get(), 2), b'datagram')
        self.assertEqual([v['active'] for v in group.report()['listeners'].values()], [1, 1])
        await group.close()
        self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
        self.assertNotIn(LOCAL, json.dumps(group.report()))
        self.assertFalse(any(v['active'] or v['listening'] for v in group.report()['listeners'].values()))

    async def test_unwind_conflict(self):
        occupied, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=(LOCAL, 0))
        self.addCleanup(occupied.close)
        self.udp['port'] = occupied.get_extra_info('sockname')[1]
        group = self.group()
        with self.assertRaises(OSError):
            await group.start(self.inv)
        first = group.entries['remote-stream'][0]
        self.assertFalse(first.live)
        self.assertFalse(first.server.is_serving())

    async def test_authorization_and_change(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(folder) / 'plan'
        path.write_bytes(PLAN.read_bytes())
        cli = ['transport-group', str(path)]
        with patch.object(Group, 'start', side_effect=AssertionError):
            receipt = await serve(self.inv, arguments(cli + ['--check']))
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaises(Invalid):
                await serve(self.inv, arguments(cli + ['--approve', receipt['sha256']]))
        self.inv.require.side_effect = [None, Invalid('disabled')]
        group = self.group()
        with self.assertRaises(Invalid):
            await group.start(self.inv)
        self.assertFalse(group.started)

    def test_reject_chains_and_scope(self):
        with self.assertRaises(Invalid):
            Group(PLAN.read_bytes(), 'other')
        self.udp.update(protocol='tcp', port=self.tcp['upstream'])
        with self.assertRaises(Invalid):
            self.group()
        self.udp.update(port=0, name=self.tcp['name'])
        with self.assertRaises(Invalid):
            self.group()
