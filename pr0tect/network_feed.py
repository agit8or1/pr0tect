"""Opt-in IPv4 reputation checks. Match the actual HTTPS connection peer only."""
import ipaddress
import json
import re
import time

from . import intel_feeds as feeds
from .profile import Invalid


def networks(path):
    grouped={}
    meta=None
    count=0
    with path.open() as stream:
        for line in stream:
            feeds.require(meta is None,'Unexpected data after the network inventory.')
            r=json.loads(line)
            if r.get('type')=='metadata':
                meta=r
                continue
            net=ipaddress.IPv4Network(r['cidr'])
            feeds.require(net.is_global and not net.is_multicast and net.prefixlen>=8 and
                          re.fullmatch('SBL[0-9]+',r['sblid']),'Invalid network in reputation feed.')
            grouped.setdefault(str(net),set()).add(r['sblid'])
            count+=1
    feeds.require(meta and count==meta['records'] and 0<count<=100000 and type(meta['timestamp']) is int
                  and -3600<=time.time()-meta['timestamp']<=7*86400,'Network feed incomplete or expired.')
    for address,refs in grouped.items():
        yield address,', '.join(sorted(refs)),str(meta['timestamp']),None,dict(references=sorted(refs))


def load(folder):
    index={}
    with feeds.connect(folder/'feeds.sqlite') as db:
        db.execute('BEGIN')
        meta=db.execute("SELECT count,at FROM sync WHERE source='drop'").fetchone()
        if not meta:
            return {},None
        stamp=None
        for row in db.execute("SELECT id,updated FROM records WHERE source='drop'"):
            if not row['updated']:
                return {},None  # Pre-upgrade download lacks integrity metadata.
            network=ipaddress.IPv4Network(row['id'])
            feeds.require(network.is_global and not network.is_multicast and network.prefixlen>=8)
            feeds.require(stamp is None or stamp==int(row['updated']))
            stamp=int(row['updated'])
            index.setdefault(int(network.netmask),set()).add(int(network.network_address))
        feeds.require(sum(map(len,index.values()))==meta['count'])
    return index,stamp


class Reputation:
    def __init__(self,owner):
        self.owner=owner
        self.stats={}
        self.rules=owner.state.setdefault('networks',{})
        self.index,self.stamp=load(owner.folder)

    def stale(self):
        return not self.stamp or time.time()-self.stamp>7*86400

    def status(self):
        from .intelligence import binding
        items=self.owner.services()
        return dict(networks=sum(map(len,self.index.values())) or None,published=self.stamp,stale=self.stale(),
                    services={name:dict(mode=rule['mode'],attached=name in items and binding(items[name])==rule['binding'],
                                        **self.stats.get(name,{})) for name,rule in self.rules.items()})

    def change(self,d,actor):
        from .intelligence import binding
        name=d.get('service')
        mode=d.get('mode')
        owner=self.owner
        current=self.rules.get(name)
        updated=dict(self.rules)
        if mode=='off':
            feeds.require(current,'Select an assigned service.')
            del updated[name]
        else:
            feeds.require(mode in ('monitor','block') and name in owner.services(),'Choose an HTTPS service.')
            feeds.require(self.index and not self.stale(),'Synchronize a current DROP network feed first.')
            identity=binding(owner.services()[name])
            if mode=='block':
                feeds.require(current==dict(mode='monitor',binding=identity),'Enable monitoring on this service first.')
            updated[name]=dict(mode=mode,binding=identity)
        history=owner.state['events']
        owner.state['networks']=updated
        owner.event('Network reputation '+mode,name,actor)
        try:
            owner.save()
        except Exception:
            owner.state.update(networks=self.rules,events=history)
            raise
        self.rules=updated
        self.stats.pop(name,None)

    def blocked(self,item,peer,trace):
        from .intelligence import binding
        name=item.c['name']
        rule=self.rules.get(name)
        if not rule or binding(item)!=rule['binding']:
            return False
        stats=self.stats.setdefault(name,dict(checked=0,matches=0))
        if not self.index:
            trace['network_feed']='unavailable'
            return False
        address=int(ipaddress.IPv4Address(peer))
        stats['checked']+=1
        if any(address&mask in entries for mask,entries in self.index.items()):
            stats['matches']+=1
            trace['network_feed']=rule['mode']
            return rule['mode']=='block'
        return False
