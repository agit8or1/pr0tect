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
        colors = ('#ff0000', '#00ff00', '#0000ff')
        async def connect(channel):
            paint(colors[channel])
            process = await spawn(':42','xfreerdp',f'/v:{LOCAL}:{port}','/sec:tls',
                                  f'/cert:name:{os.uname().nodename},tofu','/u:fixture','/p:',
                                  '/size:1024x768','-clipboard','/log-level:ERROR')
            await wait_for('fresh frame',lambda:seen(channel),children)
            return process

        async def disconnect(process):
            await stop(process)
            children.remove(process)
            await wait_for('session cleanup',lambda:not relay.sessions,children)

        client = await connect(0)
        start = time.monotonic()
        # Require fresh pixels throughout the same connection, including after one minute.
        for step in range(1,13):
            await asyncio.sleep(5)
            channel = 2 if step % 2 else 0
            paint(colors[channel])
            await wait_for('updated frame',lambda:seen(channel),children)
            if len(relay.sessions)!=1 or relay.stats['admitted']!=1 or relay.stats['errors']:
                raise RuntimeError('Unexpected session counters')
        first = summary(relay,time.monotonic()-start)
        await disconnect(client)
        # Green was never sent to the first client. A stale image cannot pass this check.
        client = await connect(1)
        paint(colors[2])
        await wait_for('post-reconnect update',lambda:seen(2),children)
        if len(relay.sessions)!=1 or relay.stats['admitted']!=2 or relay.stats['denied']!=1:
            raise RuntimeError('Unexpected reconnect counters')
        await disconnect(client)
        print('RDP continuity and fresh client reconnect passed',first,
              'updates=12 final_active=0 rd_gateway=uncovered udp=untested')


if __name__=='__main__':
    asyncio.run(run())
