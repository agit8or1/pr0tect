"""Private RD Gateway companion transport. Never handles desktop protocol contents."""
import asyncio
import socket


class Companion(asyncio.DatagramProtocol):
    def __init__(self, item):
        self.item = item
        self.paths = {}
        self.loop = asyncio.get_running_loop()

    def connection_made(self, transport):
        self.transport = transport

    def connection_lost(self, exc):
        for peer in list(self.paths):
            self.drop(peer)

    def drop(self, peer):
        flow = self.paths.pop(peer,None)
        if flow:
            sock,expiry,_,_ = flow
            expiry.cancel()
            self.loop.remove_reader(sock.fileno())
            sock.close()

    def reply(self, peer):
        if peer not in self.paths:
            return
        sock,_,parent,generation = self.paths[peer]
        if (self.transport.is_closing() or parent.paths.get(peer[0]) is not generation
                or self.item.parent_for(peer[0]) is not parent):
            self.drop(peer)
            return
        try:
            data = sock.recv(4097)
            if 0<len(data)<=4096:
                self.transport.sendto(data,peer)
                if parent.observation and parent.observation.live():
                    parent.observation.transport['udp_received'] += 1
        except BlockingIOError:
            return
        except OSError:
            self.drop(peer)
            self.item.record(peer[0],'errors','Datagram origin error')

    def datagram_received(self, data, peer):
        item = self.item
        client = peer[0]
        parent = item.parent_for(client)
        reason = item.source_denial(client)
        if not parent or not 0<len(data)<=4096 or reason:
            self.drop(peer)
            item.record(client,'blocked',reason or ('No matching TCP session' if not parent else 'Datagram size'))
            return
        if peer in self.paths and self.paths[peer][3] is not parent.paths[client]:
            self.drop(peer)
        fresh = peer not in self.paths
        if fresh:
            customers=getattr(item.routes,'customers',None)
            full=customers.capacity(item) if customers else len(self.paths)>=64
            reason = 'Capacity' if full else item.denial(client)
            if reason:
                item.record(client,'blocked',reason)
                return
        sock = None
        try:
            if fresh:
                sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
                sock.setblocking(False)
                sock.connect((item.c['address'],item.c['upstream']))
                self.loop.add_reader(sock.fileno(),self.reply,peer)
            else:
                sock,expiry,_,_ = self.paths[peer]
                expiry.cancel()
            self.paths[peer] = (sock,self.loop.call_later(30,self.drop,peer),parent,parent.paths[client])
            sock.send(data)
            if parent.observation and parent.observation.live():
                parent.observation.transport['udp_sent'] += 1
            if fresh:
                item.record(client,'forwarded','UDP association opened')
        except OSError:
            if sock and peer not in self.paths:
                sock.close()
            self.drop(peer)
            item.record(client,'errors','Datagram origin error')
