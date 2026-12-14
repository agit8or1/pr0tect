"""Verify outer source policy independently from an in-memory native tunnel exchange."""
import asyncio
import os
from pathlib import Path
import socket

from pr0tect.relay import LOCAL,Relay


async def main():
    if (set(os.listdir('/sys/class/net'))!={'lo'} or os.geteuid()==0 or
            not Path('/.dockerenv').exists() or Path('/dev/net/tun').exists()):
        raise RuntimeError('Requires the disposable WireGuard fixture')
    relay = Relay('udp',18550,allow=[LOCAL],limit=1,idle=20)
    port = await relay.start(18551)
    try:
        async with asyncio.timeout(25):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as denied:
                denied.bind(('127.0.0.2',0))
                denied.sendto(b'fixture',(LOCAL,port))
                while not relay.stats['denied']:
                    await asyncio.sleep(.01)
            if relay.sessions:
                raise RuntimeError('Unapproved peer admitted')
            process = await asyncio.create_subprocess_exec('/lab/pair')
            try:
                if await process.wait()!=0:
                    raise RuntimeError('No native round trip')
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
            if (relay.stats['denied']!=1 or relay.stats['admitted']!=1 or
                    relay.stats['errors'] or relay.stats['replies']<2):
                raise RuntimeError('Unexpected relay counters')
            print('WireGuard outer UDP association verified, one refused source')
    finally:
        await relay.close()


if __name__=='__main__':
    asyncio.run(main())
