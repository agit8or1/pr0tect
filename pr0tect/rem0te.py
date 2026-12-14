"""Offline verification of a minimal Rem0te Windows patch evidence export."""
import hashlib
import json
import re
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .advisories import _read
from .profile import Invalid, _shape, _unique, _utc, identifier
from .store import utcnow

APPROVAL = {'tenant','service','instance','endpointId','update','request','approvedAt','expiresAt','ruleDigest'}
REPORT = {'approvalDigest','installedAt','collectedAt','patchScannedAt','lastBootAt','liveSampledAt',
          'osBuild','osRevision','rebootRequired','state','updateState','endpointId','update'}


def require(ok):
    if not ok:
        raise Invalid('Invalid Rem0te scope, approval or evidence.')


def wire(kind,record):
    return ('pr0tect/rem0te/v1/'+kind+'\n'+json.dumps(record,sort_keys=True,separators=(',',':'))).encode()


def verify(key,raw,sig):
    require(isinstance(key,str) and re.fullmatch('[0-9a-f]{64}',key) and key!='0'*64)
    require(isinstance(sig,str) and re.fullmatch('[0-9a-f]{128}',sig))
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig),raw)
    except (InvalidSignature,ValueError):
        raise Invalid('Unverified Rem0te evidence.') from None


def assess(inv,service,packet,approver,reporter,*,now=None):
    inv.require(admin=True)
    now = now or utcnow()
    _shape(packet,{'approval','report','approvalSignature','reportSignature'})
    a,r = packet['approval'],packet['report']
    _shape(a,APPROVAL)
    _shape(r,REPORT)
    require(approver!=reporter and all(isinstance(v,str) and len(v)<=80 for v in a.values()))
    require(all(isinstance(v,str) and len(v)<=80 for k,v in r.items()
                if k not in ('osRevision','rebootRequired')))
    require(type(r['osRevision']) is int and 0<=r['osRevision']<2**31
            and type(r['rebootRequired']) is bool and re.fullmatch('[0-9]{1,10}',r['osBuild']))
    require(a['tenant']==inv.tenant and a['service']==service and
            identifier(a['instance']) in {i['instance'] for i in inv.show(service)['profile']['observations']})
    require(identifier(a['endpointId'])==r['endpointId'] and a['update']==r['update']
            and re.fullmatch('KB[0-9]{5,10}',a['update']))
    identifier(a['request'])
    require(re.fullmatch('[0-9a-f]{64}',a['ruleDigest']))
    raw = wire('approval',a)
    verify(approver,raw,packet['approvalSignature'])
    require(hashlib.sha256(raw).hexdigest()==r['approvalDigest'])
    verify(reporter,wire('report',r),packet['reportSignature'])
    start,end = _utc(a['approvedAt']),_utc(a['expiresAt'])
    installed = _utc(r['installedAt'])
    require(start<=installed<end and end-start<=timedelta(hours=24) and installed<=now)
    boot = _utc(r['lastBootAt'])
    collected,scan,sampled = (_utc(r[k]) for k in ('collectedAt','patchScannedAt','liveSampledAt'))
    require(max(boot,collected,scan,sampled)<=now)
    status = 'verified'
    if now-min(collected,scan,sampled)>timedelta(hours=24):
        status = 'unknown'
    elif not installed<boot<min(collected,scan,sampled) or r['rebootRequired']:
        status = 'restart-unverified'
    elif r['state']!='verified' or r['updateState']!='effective':
        status = 'patch-unverified'
    return dict(instance=a['instance'],update=a['update'],status=status,installed_at=r['installedAt'],
                restart=r['lastBootAt'],observed_at=r['collectedAt'],scanned_at=r['patchScannedAt'],
                build=r['osBuild']+'.'+str(r['osRevision']),deployment_authorized=False)


def check_file(inv,args):
    inv.require(admin=True)
    try:
        packet = json.loads(_read(args.file,8192).decode(),object_pairs_hook=_unique)
    except (ValueError,RecursionError):
        raise Invalid('Expected one bounded JSON evidence packet.') from None
    return assess(inv,args.service,packet,args.approver,args.reporter)


def retire_verified(stage,review_id,packet,approver,reporter,retested,residual,approved):
    """Only the single-instance Windows profile is supported by this import."""
    from .verification import retire
    evidence = assess(stage.inv,stage.service,packet,approver,reporter,now=stage.clock())
    require(evidence['status']=='verified' and packet['approval']['ruleDigest']==approved)
    observations = stage.inv.show(stage.service)['profile']['observations']
    require(all(o['instance']==evidence['instance'] and o['build']==evidence['build']
                and o['observed_at']==evidence['observed_at'] for o in observations))
    require(max(_utc(packet['report'][k]) for k in ('liveSampledAt','patchScannedAt','collectedAt'))
            <=_utc(retested))
    return retire(stage,review_id,evidence['installed_at'],True,{evidence['instance']:evidence['restart']},
                  retested,residual,approved)
