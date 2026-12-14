"""Synthetic established ESP-in-UDP data path. No raw sockets, kernel policies or IKE."""
import asyncio
import os
from pathlib import Path
import secrets
import socket

from scapy.layers.inet import IP,UDP
from scapy.layers.ipsec import ESP,SecurityAssociation
from scapy.packet import Raw

from pr0tect.relay import LOCAL,Relay


def associations(spi,src,dst):
    key = secrets.token_bytes(20)
    def new():
        return SecurityAssociation(ESP,spi=spi,crypt_algo='AES-GCM',crypt_key=key,
                                   tunnel_header=IP(src=src,dst=dst),
                                   nat_t_header=UDP(sport=4500,dport=4500))
    return new(),new()


def protect(sender,body):
    # The outer network is modeled in memory. Only the UDP payload crosses loopback.
    packet = sender.encrypt(IP(src='192.0.2.1',dst='192.0.2.2')/UDP(sport=9000,dport=9001)/Raw(body))
    wire = bytes(packet[UDP].payload)
    if body in wire or not wire.startswith(sender.spi.to_bytes(4,'big')):
        raise RuntimeError('Missing opaque ESP payload')
    return wire


def confirm(receiver,data,expected):
    outer = receiver.tunnel_header.copy()/UDP(sport=4500,dport=4500)/ESP(data)
    clear = receiver.decrypt(outer,verify=True)
    if bytes(clear[UDP].payload)!=expected:
        raise RuntimeError('Endpoint verification failed')


async def main():
    if (set(os.listdir('/sys/class/net'))!={'lo'} or os.geteuid()==0 or
            not Path('/.dockerenv').exists() or Path('/dev/net/tun').exists()):
        raise RuntimeError('Requires a disposable lab')
    loop = asyncio.get_running_loop()
    tx,rx = associations(1025,'198.51.100.1','198.51.100.2')
    back,verify = associations(1026,'198.51.100.2','198.51.100.1')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as denied:
        for sock in (server,client,denied):
            sock.bind(('127.0.0.2' if sock is denied else LOCAL,0))
            sock.setblocking(False)
        relay = Relay('udp',server.getsockname()[1],allow=[LOCAL],limit=1,idle=10)
        target = (LOCAL,await relay.start())
        try:
            await loop.sock_sendto(denied,b'fixture',target)
            while not relay.stats['denied']:
                await asyncio.sleep(.01)
            for size in (32,512,1200):
                body = secrets.token_bytes(size)
                await loop.sock_sendto(client,protect(tx,body),target)
                data,peer = await loop.sock_recvfrom(server,2048)
                confirm(rx,data,body)
                await loop.sock_sendto(server,protect(back,body),peer)
                reply,addr = await loop.sock_recvfrom(client,2048)
                if addr!=target:
                    raise RuntimeError('Unexpected source')
                confirm(verify,reply,body)
            if (relay.stats['replies']!=3 or relay.stats['admitted']!=1 or
                    relay.stats['denied']!=1 or relay.stats['errors']):
                raise RuntimeError('Unexpected transport counters')
            print('IPsec ESP-in-UDP verified 3 bidirectional payloads, one source refused, no IKE')
        finally:
            await relay.close()


if __name__=='__main__':
    asyncio.run(asyncio.wait_for(main(),15))
