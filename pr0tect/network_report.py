"""Join local, verified health transitions to an operator-selected m0nitor projection."""
import json
import math

from .advisories import _read
from .health_watch import latest, view
from .profile import Invalid, _shape, _unique, _utc, identifier
from .store import utcnow

KINDS = ('tcp','icmp','dns','https')
ROLES = ('gateway','upstream','internet','vpn','service')
FIELDS = {'ts','ok','loss','rtt_ms','jitter_ms'}


def require(ok):
    if not ok:
        raise Invalid('Invalid m0nitor projection or scope.')


def number(value,limit):
    return type(value) in (int,float) and 0<=value<=limit and math.isfinite(value)


def validate(packet,tenant,service,site,probe,now):
    _shape(packet,{'tenant','service','site','probe_id','kind','role','interval_s','samples'})
    require(type(probe) is int and 0<probe<2**63 and type(packet['probe_id']) is int)
    require((packet['tenant'],packet['service'],packet['site'],packet['probe_id'])==
            (tenant,identifier(service),identifier(site),probe))
    require(packet['kind'] in KINDS and packet['role'] in ROLES)
    require(type(packet['interval_s']) is int and 30<=packet['interval_s']<=3600)
    require(type(packet['samples']) is list and len(packet['samples'])<=512)
    previous = 0
    for row in packet['samples']:
        _shape(row,FIELDS)
        require(number(row['ts'],now) and row['ts']>previous)
        previous = row['ts']
        require(type(row['ok']) is int and row['ok'] in (0,1) and number(row['loss'],1))
        if row['ok']:
            require(row['loss']<1 and number(row['rtt_ms'],60000))
            require(row['jitter_ms'] is None or number(row['jitter_ms'],60000))
        else:
            require(row['loss']==1 and row['rtt_ms'] is None and row['jitter_ms'] is None)


def correlate(inv,service,site,probe,packet):
    record = view(latest(inv,service))
    validate(packet,inv.tenant,service,site,probe,utcnow().timestamp())
    window = min(packet['interval_s'],120)
    rows = []
    for event in record['history']:
        at = _utc(event['at']).timestamp()
        row = dict(at=event['at'],gateway=event['event'],network='unknown')
        if event['event'] in ('paused','maintenance','stopped'):
            row['network'] = 'not-evaluated'
        else:
            sample = next((s for s in reversed(packet['samples']) if s['ts']<=at),None)
            if sample and at-sample['ts']<=window:
                row.update(network='unreachable' if not sample['ok'] else
                           'partial-loss' if sample['loss'] else 'responding',
                           age_seconds=round(at-sample['ts'],3),loss=sample['loss'],
                           rtt_ms=sample['rtt_ms'],jitter_ms=sample['jitter_ms'])
        rows.append(row)
    return dict(service=service,site=site,probe_id=probe,kind=packet['kind'],role=packet['role'],
                gateway_state=record['state'],window_seconds=window,transitions=rows,
                source='offline operator export',cause='undetermined')


def report(inv,args):
    inv.require(admin=True)
    try:
        packet = json.loads(_read(args.file,131072).decode(),object_pairs_hook=_unique)
    except (ValueError,RecursionError):
        raise Invalid('Expected a bounded m0nitor projection.') from None
    return correlate(inv,args.service,args.site,args.probe,packet)
