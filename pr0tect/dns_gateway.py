"""Private DNS relay for ordinary single-question UDP lookups with bounded replies."""
import asyncio
import socket
import struct


def question(data, reply=False):
    if not 17 <= len(data) <= 1232:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H',data)
    if bool(flags & 0x8000)!=reply or flags & 0x7800 or qd!=1:
        return None
    pos = 12
    while pos<len(data) and data[pos]:
        size = data[pos]
        if size>63 or pos+1+size>len(data):
            return None
        pos += size+1
    if pos>266 or pos+5>len(data):
        return None
    kind,group = struct.unpack_from('!HH',data,pos+1)
    if group!=1 or kind not in (1,2,5,6,12,15,16,28,33,64,65):
        return None
    end = pos+5
    if not reply:
        if an or ns or ar>1 or flags & ~0x0130:
            return None
        if ar:
            if len(data)<end+11 or data[end:end+3]!=b'\x00\x00\x29':
                return None
            end += 11+int.from_bytes(data[end+9:end+11],'big')
        if end!=len(data):
            return None
    return ident,data[12:pos+5].lower()


async def lookup(c,data):
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        await loop.sock_connect(sock,(c['address'],c['upstream']))
        await loop.sock_sendall(sock,data)
        answer = await asyncio.wait_for(loop.sock_recv(sock,1233),3)
        if question(answer,True)!=question(data):
            raise OSError('Invalid DNS response')
        return answer


class DNS(asyncio.DatagramProtocol):
    def __init__(self,listener):
        self.listener = listener

    def connection_made(self,transport):
        self.transport = transport

    def datagram_received(self,data,peer):
        item = self.listener
        customers=getattr(item.routes,'customers',None)
        full=customers.capacity(item) if customers else len(item.tasks)>=64
        reason = 'Capacity' if full else item.denial(peer[0])
        if reason or not question(data):
            item.record(peer[0], 'blocked', reason or 'Invalid DNS query')
            return
        async def relay():
            try:
                answer = await lookup(item.c,data)
                self.transport.sendto(answer,peer)
                item.record(peer[0], 'forwarded', 'DNS response')
            except (OSError,asyncio.TimeoutError):
                item.record(peer[0], 'errors', 'DNS origin error')
        task = asyncio.create_task(relay())
        item.tasks.add(task)
        task.add_done_callback(item.tasks.discard)
