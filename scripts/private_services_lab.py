"""Linux only. Two native listeners and a read-only OpenSSH subsystem on loopback."""
import asyncio
from contextlib import AsyncExitStack
import json
from pathlib import Path
import secrets
import socket
import sys
import tempfile

from pr0tect.relay import Relay,LOCAL
from ssh_lab import stop,exercise


def require(ok):
    if not ok:
        raise RuntimeError("Private listener check failed.")


async def ready(process,port):
    # Confirm that the child owns the listening socket before any client connects.
    root = Path('/proc')/str(process.pid)
    while process.returncode is None:
        try:
            owned = {str(p.readlink()) for p in (root/'fd').iterdir()}
        except FileNotFoundError:
            await asyncio.sleep(.02)
            continue
        for line in (root/'net/tcp').read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3]=='0A' and 'socket:['+fields[9]+']' in owned:
                require(fields[1]==f'0100007F:{port:04X}')
                return
        await asyncio.sleep(.02)
    require(False)


async def check(kind,folder):
    async with AsyncExitStack() as stack:
        root = stack.enter_context(tempfile.TemporaryDirectory())
        async def launch(*args):
            proc = await asyncio.create_subprocess_exec(folder.resolve()/args[0],*args[1:],
                    cwd=root,env={'HOME':root,'USER':'fixture','NTLM_USER_FILE':root+'/fixture'},stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,stdin=asyncio.subprocess.DEVNULL)
            stack.push_async_callback(stop,proc)
            return proc
        with socket.socket() as sock:
            sock.bind((LOCAL,0))
            target = sock.getsockname()[1]
        if kind=='redis':
            server = await launch('redis-server','--bind',LOCAL,'--port',str(target),
                                  '--save','','--appendonly','no','--protected-mode','yes')
        else:
            (Path(root)/'fixture').write_text('LAB:fixture:'+secrets.token_hex(16))
            server = await launch('server',str(target),'fixture')
        await ready(server,target)
        gateway = Relay('tcp',target,allow=[LOCAL],limit=1,idle=8)
        port = await gateway.start()
        stack.push_async_callback(gateway.close)
        reader,writer = await asyncio.open_connection(LOCAL,port,local_addr=('127.0.0.2',0))
        try:
            require(await reader.read(1)==b'' and gateway.stats['denied']==1 and not gateway.sessions)
        finally:
            writer.close()
            await writer.wait_closed()
        if kind=='redis':
            client = await launch('redis-cli','-h',LOCAL,'-p',str(port),'PING')
            data,_ = await client.communicate()
            require(data.strip()==b'PONG')
        else:
            client = await launch('client',f'smb://LAB;fixture@{LOCAL}:{port}/fixture/')
            data,_ = await client.communicate()
            require(b'junk.txt' in data and b'crap.bin' in data)
        require(client.returncode==0 and gateway.stats['admitted']==1 and not gateway.stats['errors'])
        return dict(transport=kind,source_denied=1,admitted=1,visibility='transport only')


async def run(redis,smb):
    async with asyncio.timeout(30):
        return [await check('redis',redis),await check('smb',smb),await exercise(sftp=True)]


if __name__=='__main__':
    print(json.dumps(asyncio.run(run(Path(sys.argv[1]),Path(sys.argv[2])))))
