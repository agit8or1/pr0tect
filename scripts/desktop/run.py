"""Native RDP fixture. Never attach to a host display or an external network."""
import asyncio
from contextlib import AsyncExitStack
import os
from pathlib import Path
import subprocess
import time

from pr0tect.relay import LOCAL,Relay


def summary(relay,elapsed):
    return dict(admitted=relay.stats['admitted'],denied=relay.stats['denied'],
                active=len(relay.sessions),duration_ms=int(elapsed*1000),
                authentication='unknown',desktop_inspection=False)


async def stop(proc):
    if proc.returncode is None:
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(),2)
        except TimeoutError:
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            pass


async def wait_for(label,condition,processes):
    for _ in range(100):
        for proc in processes:
            if proc.returncode is not None:
                raise RuntimeError(f'{label} process exited {proc.returncode}')
        if condition():
            return
        await asyncio.sleep(.1)
    raise RuntimeError(f'{label} timeout')


async def run():
    if (set(os.listdir('/sys/class/net'))!={'lo'} or os.geteuid()==0 or
            not Path('/.dockerenv').exists() or 'DISPLAY' in os.environ):
        raise RuntimeError('Requires the isolated desktop fixture')
    from PIL import ImageGrab
    async with AsyncExitStack() as stack:
        children = []
        async def spawn(display,*args):
            proc = await asyncio.create_subprocess_exec(*args,env=dict(os.environ,DISPLAY=display),
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
            stack.push_async_callback(stop,proc)
            children.append(proc)
            return proc

        for display in (':41',':42'):
            await spawn(display,'Xvfb',display,'-screen','0','1024x768x24','-nolisten','tcp','-noreset')
            await wait_for('display',lambda:subprocess.run(['xdpyinfo','-display',display],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0,children)
        def paint(color):
            subprocess.run(['xsetroot','-display',':41','-solid',color],check=True)
        def seen(channel):
            with ImageGrab.grab(xdisplay=':42') as image:
                rgb = image.getpixel((160,160))
                return rgb[channel]>180 and sum(rgb)-rgb[channel]<100
        paint('#ff0000')
        await spawn(':41','freerdp-shadow-cli','/port:13389','-auth','/sec:tls')
        await wait_for('server',lambda:any(':'+format(13389,'04X')+' ' in row and row.split()[3]=='0A'
                 for file in ('tcp','tcp6') for row in Path('/proc/net/'+file).read_text().splitlines()[1:]),children)
        relay = Relay('tcp',13389,allow=[LOCAL],limit=1,idle=20)
        port = await relay.start()
        stack.push_async_callback(relay.close)
        reader,writer = await asyncio.open_connection(LOCAL,port,local_addr=('127.0.0.2',0))
        try:
            if await asyncio.wait_for(reader.read(1),2) or relay.stats['denied']!=1 or relay.sessions:
                raise RuntimeError('Unexpected admission')
        finally:
            writer.close()
            await writer.wait_closed()
        start = time.monotonic()
        client = await spawn(':42','xfreerdp',f'/v:{LOCAL}:{port}','/sec:tls',f'/cert:name:{os.uname().nodename},tofu',
                             '/u:fixture','/p:','/size:1024x768','-clipboard','/log-level:ERROR')
        await wait_for('first frame',lambda:seen(0),children)
        paint('#0000ff')
        await wait_for('second frame',lambda:seen(2),children)
        report = summary(relay,time.monotonic()-start)
        if report['active']!=1 or report['admitted']!=1 or relay.stats['errors']:
            raise RuntimeError('Unexpected session counters')
        await stop(client)
        await wait_for('session cleanup',lambda:not relay.sessions,children[:-1])
        print('RDP two colors and interrupted session cleanup verified',report)


if __name__=='__main__':
    asyncio.run(run())
