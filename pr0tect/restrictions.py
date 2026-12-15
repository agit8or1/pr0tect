"""Explicit, time-limited service restrictions, independent of admin access rules."""
import ipaddress
import secrets
import time
import re

from .admin_security import networks
from .profile import Invalid, _shape, identifier

ACTIONS = {'preview-restriction','approve-restriction','reject-restriction','rollback-restriction'}


def require(value, message):
    if not value:
        raise Invalid(message)


class Restriction:
    def __init__(self, document, security):
        _shape(document,{'networks','countries','issued','expires'})
        self.document = document
        self.security = security
        self.start, self.end = document['issued'],document['expires']
        require(type(self.start) is int and type(self.end) is int and 60<=self.end-self.start<=3600,
                'Choose a restriction lasting 1–60 minutes.')
        self.deadline = time.monotonic()+max(0,self.end-time.time())
        require(all(isinstance(document[k],str) and len(document[k])<=8192 for k in ('networks','countries')),
                'Invalid restriction lists.')
        self.denied = networks(document['networks'])
        self.codes = set(document['countries'].replace(',',' ').upper().split())
        require(self.denied or self.codes,'Enter at least one country or reputation network.')
        require(all(re.fullmatch('[A-Z]{2}',code) for code in self.codes),'Use two-letter country codes.')
        require(all(n.prefixlen for n in self.denied),'A temporary restriction cannot cover the entire IPv4 space.')
        self.finished = False

    def active(self):
        if not self.start <= time.time() < self.end or time.monotonic() >= self.deadline:
            self.finished = True
        return not self.finished

    def reason(self, ip):
        if not self.active():
            return ''
        if any(ip in n for n in self.denied):
            return 'Reputation list'
        if self.codes:
            if not self.security or not self.security.policy.entries:
                return 'Country data unavailable'
            if self.security.policy.country(ip) in self.codes:
                return 'Country restriction'
        return ''


def change(routes, action, data, session):
    require(session, 'Sign in again.')
    fields = {'name','expected'}
    if action=='preview-restriction':
        fields |= {'networks','countries','minutes'}
    elif action!='rollback-restriction':
        fields.add('ticket')
    _shape(data,fields)
    name = identifier(data['name'])
    item = routes.items.get(name)
    require(item and item.version==data['expected'],'Service changed. Reload and review again.')
    security = routes.security
    revision = security.policy.revision if security else None
    if action=='preview-restriction':
        require(not item.restriction or not item.restriction.active(),'Roll back the current restriction first.')
        require(type(data['minutes']) is int and 1<=data['minutes']<=60,'Choose 1–60 minutes.')
        require(all(isinstance(data[k],str) and len(data[k])<=8192 for k in ('networks','countries')),
                'Use a short list of networks and country codes.')
        now = int(time.time())
        rule = Restriction(dict(networks=data['networks'],countries=data['countries'],
                                issued=now,expires=now+60*data['minutes']),security)
        require(not rule.codes or (security and security.policy.entries),'Import country mappings in Admin security first.')
        observed = {e['client'] for e in routes.activity.events if e['instance']==item.instance}
        matches = sum(bool(rule.reason(ipaddress.IPv4Address(peer))) for peer in observed)
        ticket = secrets.token_urlsafe(32)
        item.proposal = (session,ticket,rule,revision,item.version,time.monotonic()+180)
        return dict(ticket=ticket,observed=len(observed),matches=matches,restriction=rule.document)
    if action=='rollback-restriction':
        require(item.restriction and item.restriction.active(),'No active temporary restriction.')
        rule = None
    else:
        pending = item.proposal
        require(pending and pending[:2]==(session,data['ticket']) and pending[3:5]==(revision,item.version)
                and time.monotonic()<pending[5] and pending[2].active(),'Preview expired or replaced. Review again.')
        item.proposal = None
        if action=='reject-restriction':
            return dict(changed=name,**routes.snapshot())
        rule = pending[2]
    previous = item.restriction
    item.restriction = rule
    try:
        routes.save(item,bool(item.server))
    except BaseException:
        item.restriction = previous
        raise
    if item.observation:
        item.observation.finish('restriction changed')
    item.version = secrets.token_hex(12)
    item.proposal = None
    routes.pending = {k:v for k,v in routes.pending.items() if v[2] is not item}
    return dict(changed=name,**routes.snapshot())
