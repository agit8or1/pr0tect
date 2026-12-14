"""Disposable OpenSSH interoperability. Requires a non-root Linux test account."""
import asyncio
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import pwd
import socket
import tempfile

from pr0tect.relay import LOCAL
from pr0tect.ssh_monitor import SSHMonitor
from pr0tect.profile import Invalid


def require(ok):
    if not ok:
        raise Invalid('SSH compatibility check failed.')


async def stop(process):
    if process.returncode is None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(),2)
        except TimeoutError:
            process.kill()
            await process.wait()


async def exercise(*,sftp=False):
    require(os.geteuid()!=0)
    async with AsyncExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        async def key(name):
            p = await asyncio.create_subprocess_exec('ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/name))
            stack.push_async_callback(stop,p)
            require(await p.wait()==0)
            return (root/(name+'.pub')).read_text()
        host = await key('host')
        client = await key('client')
        (root/'allowed').write_text('restrict '+client)
        sessions = 'MaxSessions 0'
        if sftp:
            (root/'share').mkdir()
            (root/'share'/'marker.txt').touch()
            sessions = f"""MaxSessions 1
Subsystem sftp internal-sftp
ForceCommand internal-sftp -R -d {root}/share -p realpath,stat,lstat,opendir,readdir,close,limits"""
        (root/'server').write_text(f"""HostKey "{root}/host"
AuthorizedKeysFile "{root}/allowed"
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
DisableForwarding yes
PermitTTY no
PermitUserRC no
AuthenticationMethods publickey
{sessions}
AllowUsers {pwd.getpwuid(os.geteuid()).pw_name}
""")
        sock = stack.enter_context(socket.socket())
        sock.bind((LOCAL,0))
        sock.listen(1)
        sock.setblocking(False)
        origin = sock.getsockname()
        monitor = SSHMonitor(origin[1],allow=[LOCAL],limit=1,idle=8)
        port = await monitor.start()
        stack.push_async_callback(monitor.close)
        async def refused(source):
            reader,writer = await asyncio.open_connection(LOCAL,port,local_addr=(source,0))
            try:
                require(await reader.read(1)==b'')
            finally:
                writer.close()
                await writer.wait_closed()
        await refused('127.0.0.2')
        require(monitor.stats['denied']==1)
        (root/'known').write_text(f'[{LOCAL}]:{port} '+host)
        options = ['-F','/dev/null','-o','BatchMode=yes','-o','IdentitiesOnly=yes',
               '-o','IdentityAgent=none','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null',
               '-o',f'UserKnownHostsFile={root}/known','-i',str(root/'client')]
        cmd = ['ssh','-N','-T',*options,'-p',str(port),LOCAL]
        if sftp:
            cmd = ['sftp','-b','-',*options,'-P',str(port),LOCAL]
        process = await asyncio.create_subprocess_exec(*cmd,stdin=asyncio.subprocess.PIPE,
                  stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
        stack.push_async_callback(stop,process)
        connection,peer = await asyncio.get_running_loop().sock_accept(sock)
        with connection:
            connection.setblocking(True)
            server = await asyncio.create_subprocess_exec('/usr/sbin/sshd','-i','-e','-f',str(root/'server'),
                        stdin=connection,stdout=connection,stderr=asyncio.subprocess.PIPE)
            stack.push_async_callback(stop,server)
        # This single-use daemon has only one accepted socket. Discard raw log lines.
        while line:=await server.stderr.readline():
            if line.startswith(b'Accepted publickey '):
                ref = monitor.reference(origin,peer)
                monitor.observe(origin,peer,ref,'authenticated')
                break
        require(monitor.stats['authenticated']==1)
        await refused(LOCAL)
        require(monitor.stats['full']==1 and monitor.stats['admitted']==1)
        if sftp:
            listing,_ = await process.communicate(b'ls -1\nbye\n')
            require(process.returncode==0 and b'marker.txt' in listing)
        return dict(passed=True,transport='SFTP' if sftp else 'OpenSSH',authenticated=1,source_denied=1,
                    capacity_denied=1,visibility='transport and trusted server outcome')


if __name__=='__main__':
    print(json.dumps(asyncio.run(asyncio.wait_for(exercise(),15))))
