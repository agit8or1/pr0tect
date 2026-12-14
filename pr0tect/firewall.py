"""Offline firewall previews only. No device credentials, sockets or configuration writes."""
from datetime import timedelta
import hmac
import json
import secrets

from .profile import Invalid, _utc, identifier
from .sources import Sources, _address
from .store import stamp,utcnow

TARGETS = ('opnsense','pfsense')
ACTIONS = ('approve','reject','rollback','status')


def require(condition):
    if not condition:
        raise Invalid('Invalid firewall preview, evidence or transition.')


def setup(inv):
    inv._db.execute('''CREATE TABLE IF NOT EXISTS firewall_previews(
        tenant TEXT, service TEXT, target TEXT, ref TEXT, payload TEXT NOT NULL, mac TEXT NOT NULL,
        PRIMARY KEY(tenant,service,target,ref))''')


def encode(inv,doc):
    raw = json.dumps(doc,sort_keys=True,separators=(',',':'))
    return raw,inv._mac(doc['service'],'firewall_preview',raw)


def preview(inv,service,target,address,minutes=15):
    with inv._write():
        require(target in TARGETS and type(minutes) is int and 1<=minutes<=60)
        current = inv.show(service,policy=True)
        profile = inv.show(service)
        require(profile['approved_sha256'] and 'sources' in current['policy'])
        sources = Sources(current['policy']['sources'])
        try:
            ip = _address(address)
        except ValueError:
            raise Invalid('Use one source IP address.') from None
        require(not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local))
        results,gaps,origin = sources.evaluate(str(ip),[])
        reasons = sorted(k for k in ('source_country','source_reputation') if results.get(k))
        now = utcnow()
        if sources.feed and (sources.expires<now+timedelta(minutes=minutes)
                             or _utc(sources.feed['imported_at'])>now):
            gaps.append('feed_window')
        if origin!='peer':
            gaps.append('indirect_peer')
        if any(ip in n for n in sources.allowed):
            gaps.append('explicit_allow')
        state = 'pending' if reasons and not gaps else 'held'
        doc = dict(service=service,target=target,ref=secrets.token_hex(16),
                   address_tag=inv._mac(service,'firewall_peer',str(ip)),
                   policy=current['revision'],profile=profile['revision'],snapshot=sources.snapshot,
                   reasons=reasons,gaps=gaps,state=state,created=stamp(now),
                   expires=stamp(now+timedelta(minutes=minutes)),mode='simulation',device_changed=False)
        setup(inv)
        inv._db.execute('INSERT INTO firewall_previews VALUES(?,?,?,?,?,?)',
                        (inv.tenant,service,target,doc['ref'],*encode(inv,doc)))
        inv._event(service,'firewall_preview',dict(ref=doc['ref'],actor=inv.user,target=target,state=state))
        return doc


def transition(inv,service,target,ref,action):
    with inv._write():
        require(target in TARGETS and action in ACTIONS)
        key = inv.tenant,identifier(service),target,identifier(ref)
        setup(inv)
        return _apply(inv, key, action, utcnow())


def reconcile(inv, service, target, after=None):
    """Recheck a page in a single transaction. No external actions or address output."""
    with inv._write():
        require(target in TARGETS)
        service = identifier(service)
        cursor = '' if after is None else identifier(after)
        inv.show(service)
        setup(inv)
        keys = inv._db.execute("""SELECT ref FROM firewall_previews
            WHERE tenant=? AND service=? AND target=? AND ref>?
            ORDER BY ref LIMIT 101""", (inv.tenant, service, target, cursor)).fetchall()
        now = utcnow()
        rows = []
        for key in keys[:100]:
            doc = _apply(inv, (inv.tenant, service, target, key[0]), 'status', now)
            rows.append({k: doc[k] for k in ('ref', 'state', 'expires')})
        return dict(service=service, target=target, checked=stamp(now), records=rows,
                    after=rows[-1]['ref'] if len(keys)>100 else None, device_changed=False)


def _apply(inv, key, action, now):
    _, service, target, ref = key
    row = inv._db.execute('''SELECT payload,mac FROM firewall_previews
        WHERE tenant=? AND service=? AND target=? AND ref=?''',key).fetchone()
    require(row and isinstance(row[1],str) and row[1].isascii() and hmac.compare_digest(inv._mac(service,'firewall_preview',row[0]),row[1]))
    doc = json.loads(row[0])
    require((doc['service'],doc['target'],doc['ref'])==key[1:])
    before = doc['state']
    if before in ('pending','simulated'):
        if now>=_utc(doc['expires']):
            doc['state'] = 'expired'
        elif (now<_utc(doc['created']) or inv.show(service)['revision']!=doc['profile']
              or inv.show(service,policy=True)['revision']!=doc['policy']):
            doc['state'] = 'invalidated'
    if action!='status':
        expected,next_state = {'approve':('pending','simulated'),'reject':('pending','rejected'),
                               'rollback':('simulated','rolled_back')}[action]
        require(doc['state']==expected)
        doc['state'] = next_state
    if before!=doc['state']:
        inv._db.execute('''UPDATE firewall_previews SET payload=?,mac=?
            WHERE tenant=? AND service=? AND target=? AND ref=?''',(*encode(inv,doc),*key))
        inv._event(service,'firewall_preview',dict(ref=ref,target=target,actor=inv.user,state=doc['state']))
    return doc
