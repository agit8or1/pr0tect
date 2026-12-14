"""Local delegation broker. The administrator owns the connection and the site map."""
from dataclasses import dataclass, field
from datetime import timedelta
import hmac
import json
import re
import secrets

from .profile import Invalid, identifier
from .store import stamp, utcnow

SCHEMA = (
    '''CREATE TABLE IF NOT EXISTS site_map(
        tenant TEXT, service TEXT, site TEXT, PRIMARY KEY(tenant,service))''',
    '''CREATE TABLE IF NOT EXISTS site_grants(
        tenant TEXT, site TEXT, service TEXT, grant_id TEXT PRIMARY KEY, actor TEXT, role TEXT,
        verifier TEXT, expires TEXT, issuer TEXT, revision INTEGER, active INTEGER)''',
    '''CREATE TABLE IF NOT EXISTS site_jobs(
        tenant TEXT, site TEXT, service TEXT, job TEXT, requester TEXT, revision INTEGER,
        result TEXT, signature TEXT, PRIMARY KEY(tenant,site,service,job))''',
)


@dataclass(frozen=True)
class Ticket:
    grant_id: str
    secret: str = field(repr=False)


def require(ok):
    if not ok:
        raise Invalid('Site delegation unavailable.')


class Broker:
    """Trusted control-plane API. No arbitrary queries, file reads or command execution."""
    def __init__(self,inv):
        self.inv = inv
        with inv._write():
            for sql in SCHEMA:
                inv._db.execute(sql)

    def _scope(self,site,service):
        return self.inv.tenant,identifier(site),identifier(service)

    def grant(self,site,service,actor,role,seconds=300):
        scope = self._scope(site,service)
        require(role in ('technician','reviewer') and type(seconds) is int and 30<=seconds<=3600)
        identifier(actor)
        inv = self.inv
        with inv._write():
            revision = inv.show(service)['revision']
            inv._db.execute('INSERT OR IGNORE INTO site_map(tenant,site,service) VALUES(?,?,?)',scope)
            require(inv._db.execute('SELECT 1 FROM site_map WHERE tenant=? AND site=? AND service=?',
                                    scope).fetchone())
            token = Ticket(secrets.token_hex(16),secrets.token_hex(32))
            expires = stamp(utcnow()+timedelta(seconds=seconds))
            verifier = inv._mac(service,'site-ticket:'+token.grant_id,token.secret)
            inv._db.execute('INSERT INTO site_grants VALUES(?,?,?,?,?,?,?,?,?,?,1)',
                            (*scope,token.grant_id,actor,role,verifier,expires,inv.user,revision))
            inv._event(service,'site_grant',dict(site=site,actor=actor,role=role,issuer=inv.user,
                                                grant=token.grant_id,expires=expires))
        return token

    def revoke(self,site,service,grant_id):
        with self.inv._write():
            cursor = self.inv._db.execute('''UPDATE site_grants SET active=0 WHERE tenant=? AND site=?
                AND service=? AND grant_id=? AND active=1''',(*self._scope(site,service),identifier(grant_id)))
            require(cursor.rowcount==1)
            self.inv._event(service,'site_revoke',dict(site=site,grant=grant_id,issuer=self.inv.user))

    def _active(self,scope,grant_id,role):
        row = self.inv._db.execute('''SELECT g.* FROM site_grants g JOIN operators o
            ON g.tenant=o.tenant AND g.issuer=o.name JOIN site_map m
            ON g.tenant=m.tenant AND g.site=m.site AND g.service=m.service
            WHERE g.tenant=? AND g.site=? AND g.service=? AND g.grant_id=? AND g.role=?
            AND g.active=1 AND g.expires>? AND o.enabled=1 AND o.role='admin' ''',
            (*scope,grant_id,role,stamp(utcnow()))).fetchone()
        require(row and self.inv.show(scope[2])['revision']==row['revision'])
        return row

    def _check(self,scope,ticket,role):
        require(type(ticket) is Ticket and type(ticket.secret) is str
                and re.fullmatch('[0-9a-f]{64}',ticket.secret))
        row = self._active(scope,identifier(ticket.grant_id),role)
        require(hmac.compare_digest(row['verifier'],
                self.inv._mac(scope[2],'site-ticket:'+ticket.grant_id,ticket.secret)))
        return row

    def queue(self,site,service,ticket):
        scope = self._scope(site,service)
        with self.inv._write():
            tech = self._check(scope,ticket,'technician')
            job = secrets.token_hex(16)
            self.inv._db.execute('INSERT INTO site_jobs VALUES(?,?,?,?,?,?,NULL,NULL)',
                                 (*scope,job,ticket.grant_id,tech['revision']))
            self.inv._event(service,'site_queued',dict(site=site,actor=tech['actor'],job=job,
                                                       grant=ticket.grant_id))
        return job

    def finish(self,site,service,ticket,job):
        scope = self._scope(site,service)
        key = (*scope,identifier(job))
        with self.inv._write():
            worker = self._check(scope,ticket,'reviewer')
            row = self.inv._db.execute('''SELECT * FROM site_jobs WHERE tenant=? AND site=?
                AND service=? AND job=? AND result IS NULL''',key).fetchone()
            require(row)
            tech = self._active(scope,row['requester'],'technician')
            require(tech['actor']!=worker['actor'] and row['revision']==tech['revision'])
            review = self.inv.show(service)['review']
            result = dict(tenant=scope[0],site=site,service=service,revision=row['revision'],
                          job=job,issues=len(review['issues']),missing=len(review['missing']),
                          bypass=review['bypass'],reviewed_at=stamp(utcnow()))
            raw = json.dumps(result,sort_keys=True)
            sig = self.inv._mac(service,'site-review:'+site+':'+job+':'+row['requester'],raw)
            self.inv._db.execute('''UPDATE site_jobs SET result=?,signature=?
                WHERE tenant=? AND site=? AND service=? AND job=?''',(raw,sig,*key))
            self.inv._event(service,'site_reviewed',dict(site=site,actor=worker['actor'],job=job,
                                                         grant=ticket.grant_id))

    def export(self,site,service,ticket,job):
        scope = self._scope(site,service)
        with self.inv._write():
            tech = self._check(scope,ticket,'technician')
            row = self.inv._db.execute('''SELECT result,signature FROM site_jobs WHERE tenant=?
                AND site=? AND service=? AND job=? AND requester=? AND result IS NOT NULL''',
                (*scope,identifier(job),ticket.grant_id)).fetchone()
            require(row and hmac.compare_digest(row['signature'],self.inv._mac(
                    service,'site-review:'+site+':'+job+':'+ticket.grant_id,row['result'])))
            self.inv._event(service,'site_exported',dict(site=site,actor=tech['actor'],job=job,
                                                         grant=ticket.grant_id))
            return json.loads(row['result'])
