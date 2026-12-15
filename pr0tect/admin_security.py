"""Persistent management policy. The direct IPv4 peer is the only source of identity."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile

from .profile import Invalid, _shape, _unique

DEFAULT = dict(allow='', deny='', countries='', mode='off', unknown=False, mapping='', idle=60)
LIMIT = 256 * 1024


def networks(text):
    items = text.replace(',', ' ').split()
    if len(items)>256:
        raise Invalid('Limit each list to 256 IPv4 addresses or networks.')
    try:
        return tuple(ipaddress.IPv4Network(s) for s in items)
    except ValueError:
        raise Invalid('Use IPv4 addresses or canonical IPv4 networks.') from None


def index(lines):
    table = {}
    for count, line in enumerate(lines, 1):
        if count > 750000 or len(line)>128:
            raise Invalid('Country data exceeds the import limit.')
        if not line.strip() or line.strip().lower() == 'network,country':
            continue
        try:
            cidr, code = (s.strip() for s in line.split(','))
            net = ipaddress.IPv4Network(cidr)
            code = code.upper()
            if not re.fullmatch('[A-Z]{2}',code) or not net.prefixlen:
                raise ValueError
            level = table.setdefault(net.prefixlen,{})
            key = int(net.network_address)
            if key in level:
                raise ValueError
            level[key] = code
        except ValueError:
            raise Invalid(f'Invalid or duplicate country mapping on line {count}.') from None
    return table


class Policy:
    def __init__(self, config, base):
        _shape(config, set(DEFAULT))
        if (any(type(config[k]) is not type(v) for k,v in DEFAULT.items())
                or config['idle'] not in (5,15,30,60,120,240) or config['mode'] not in ('off','allow','block')):
            raise Invalid('Invalid security settings.')
        self.raw = json.dumps(config,sort_keys=True).encode()
        if len(self.raw)>LIMIT:
            raise Invalid('Settings exceed 256 KiB. Use the local country file for larger datasets.')
        self.revision = hashlib.sha256(self.raw).hexdigest()
        self.config = config
        self.allow = networks(config['allow'])
        self.deny = networks(config['deny'])
        self.codes = set(config['countries'].upper().replace(',', ' ').split())
        if any(not re.fullmatch('[A-Z]{2}', code) for code in self.codes):
            raise Invalid('Use two-letter country codes.')
        self.base = base
        self.local = index(config['mapping'].splitlines())
        self.entries = sum(map(len,base.values()))+sum(map(len,self.local.values()))
        if config['mode'] != 'off' and (not self.codes or not self.entries):
            raise Invalid('Add country mappings and a country list before enabling GeoIP.')

    def decision(self, peer):
        addr = ipaddress.IPv4Address(peer)
        if any(addr in net for net in self.deny):
            return 'Blocked by IP rule'
        if self.allow and not any(addr in net for net in self.allow):
            return 'Outside the permitted networks'
        if self.config['mode']=='off':
            return None
        country = self.country(addr)
        if country:
            if (country in self.codes) != (self.config['mode']=='allow'):
                return 'Blocked by country rule'
            return None
        return 'No country mapping' if self.config['unknown'] else None

    def country(self, addr):
        for length in range(32,0,-1):
            key = (int(addr) >> (32-length)) << (32-length)
            country = self.local.get(length,{}).get(key) or self.base.get(length,{}).get(key)
            if country:
                return country
        return None


class Security:
    def __init__(self, path, countries=None):
        self.path = path
        self.denied = 0
        self.base = {}
        if countries and countries.exists():
            if countries.stat().st_size > 32*1024*1024:
                raise Invalid('Country file exceeds 32 MiB.')
            with countries.open(encoding='utf-8-sig') as source:
                self.base = index(source)
        if path.is_symlink() or (path.exists() and path.stat().st_size > LIMIT):
            raise Invalid('Invalid local security settings file.')
        self.policy = Policy(json.loads(path.read_bytes(),object_pairs_hook=_unique)
                             if path.exists() else DEFAULT.copy(),self.base)

    def apply(self, data, peer):
        _shape(data, {'revision','config'})
        if data['revision'] != self.policy.revision:
            raise Invalid('Settings changed in another session. Reload before saving.')
        candidate = Policy(data['config'], self.base)
        if candidate.decision(peer):
            raise Invalid('This change would lock out your browser. Review the address and country rules.')
        with tempfile.TemporaryDirectory(dir=self.path.parent) as tmp:
            pending=Path(tmp)/'security.json'
            with pending.open('xb') as out:
                os.fchmod(out.fileno(),0o600)
                out.write(candidate.raw)
                out.flush()
                os.fsync(out.fileno())
            os.replace(pending,self.path)
        self.policy = candidate
