"""Run bounded local regression jobs. No customer traffic or remote models."""
import asyncio
import os
import subprocess
import time

from cryptography.fernet import Fernet, InvalidToken
from .coverage import fingerprint
from .profile import Invalid
from .intel_feeds import require


def credential(owner,token):
    """Separate local encryption key from control.json and its exports."""
    path=owner.folder/'provider.key'
    if not path.exists():
        with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
            f.write(Fernet.generate_key())
            f.flush()
            os.fsync(f.fileno())
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise Invalid('Restrict provider.key to the service account.')
    return Fernet(path.read_bytes()).encrypt(token.encode()).decode()


def unlock(owner):
    value=owner.state.get('credential')
    if not value:
        return
    path=owner.folder/'provider.key'
    try:
        if path.is_symlink() or path.stat().st_mode & 0o077:
            raise ValueError()
        owner.state['token']=Fernet(path.read_bytes()).decrypt(value.encode()).decode()
    except (OSError,InvalidToken,ValueError):
        owner.state.update(token='',provider_check=dict(ok=False,at=int(time.time()),model='Credentials',
                           reason='Restore the provider key or save a new API key.'))
        owner.state['ai']['enabled']=False
        owner.state['jobs']['ai']['paused']=True


async def run(owner,d,actor):
    from .intelligence import binding
    service=d.get('service')
    item=owner.services().get(service)
    require(item is not None,'Choose a current HTTPS service.')
    identity=binding(item)
    require(not owner.lab_lock.locked(),'A lab run is in progress. Retry after it finishes.')
    choices={'pack:'+r['name']:r for r in owner.pack['rules']}
    choices.update({'rule:'+k:r['rule'] for k,r in owner.state['rules'].items()
                    if r['service']==service and r['binding']==identity and r['state']!='retired'})
    key=d.get('target')
    if key=='pack':
        choices={k:r for k,r in choices.items() if k.startswith('pack:')}
    else:
        require(key in choices,'Select a current template or service proposal.')
        choices={key:choices[key]}
    results=[]
    async with owner.lab_lock:
        for target,rule in choices.items():
            require(owner.services().get(service) is item and binding(item)==identity,'Service changed. Run again.')
            start=time.monotonic()
            entry=dict(at=int(time.time()),target=target,name=rule['name'],service=service,
                       cve=rule.get('cve',''),digest=fingerprint(rule),binding=identity)
            try:
                report=await owner.validate_rule(rule,service)
                require(report.get('native'),'Native engine unavailable.')
                entry.update(ok=True,report=report)
            except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
                entry.update(ok=False,error=str(exc)[:180] if isinstance(exc,Invalid) else
                             'Isolated process failed. Check worker health and retry.')
            entry.update(ms=round((time.monotonic()-start)*1000,2))
            results.append(entry)
        require(owner.services().get(service) is item and binding(item)==identity,'Service changed. Run again.')
        failures=sum(not r['ok'] for r in results)
        owner.state['lab']=(results+owner.state.get('lab',[]))[:50]
        owner.event('Lab failure' if failures else 'Lab passed',service,actor,
                    str(failures)+' failed of '+str(len(results)))
        owner.save()
    return owner.view()
