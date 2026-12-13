"""Bounded, offline source classification and aggregate request budgets."""
import ipaddress
import re
import time

from .profile import Invalid, _shape, _utc, identifier, note


def _address(text):
    if not isinstance(text, str) or '%' in text:
        raise ValueError
    ip = ipaddress.ip_address(text)
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _contains(networks, ip):
    return any(ip in net for net in networks)


def _networks(values):
    if not isinstance(values, list) or len(values) > 256:
        raise Invalid('Use a list of up to 256 source networks.')
    networks = []
    for value in values:
        try:
            if not isinstance(value, str) or '%' in value:
                raise ValueError
            network = ipaddress.ip_network(value, strict=True)
            if network.version == 6 and network.network_address.ipv4_mapped:
                raise ValueError
        except ValueError:
            raise Invalid('Invalid network. Use canonical IPv4 or IPv6 CIDRs.') from None
        networks.append(network)
    return networks


def _country(value):
    if not isinstance(value, str) or not re.fullmatch('[A-Z]{2}', value):
        raise Invalid('Use a two-letter uppercase country code.')
    return value


class Sources:
    def __init__(self, config):
        _shape(config, {'snapshot', 'trusted_proxies', 'allow', 'reputation', 'countries', 'allow_countries'}, {'feed'})
        self.snapshot = identifier(config['snapshot'])
        self.proxies = _networks(config['trusted_proxies'])
        if any(net.prefixlen == 0 for net in self.proxies):
            raise Invalid('A catch-all trusted proxy network is not permitted.')
        self.allowed = _networks(config['allow'])
        self.reputation = _networks(config['reputation'])
        self.feed = config.get('feed')
        if 'feed' in config:
            _shape(self.feed, {'source', 'terms', 'expires', 'sha256', 'imported_at'})
            identifier(self.feed['source'])
            note(self.feed['terms'])
            self.expires = _utc(note(self.feed['expires']))
            if (_utc(note(self.feed['imported_at'])) >= self.expires
                    or not re.fullmatch('[a-f0-9]{64}', note(self.feed['sha256']))):
                raise Invalid('Invalid reputation feed metadata.')
        codes = config['allow_countries']
        if not isinstance(codes, list) or len(codes) > 256:
            raise Invalid('Invalid country list.')
        self.allowed_countries = {_country(c) for c in codes}
        countries = config['countries']
        if not isinstance(countries, dict):
            raise Invalid('A country snapshot must map networks to country codes.')
        self.geo = {}
        for key, network in zip(countries, _networks(list(countries))):
            if network in self.geo:
                raise Invalid('Duplicate country prefix.')
            self.geo[network] = _country(countries[key])
        self.geo = dict(sorted(self.geo.items(), key=lambda pair: -pair[0].prefixlen))

    def client(self, peer, headers):
        # Ignore all forwarding claims unless the connected peer is explicitly trusted.
        try:
            address = _address(peer)
            if not _contains(self.proxies, address):
                return address, 'peer'
            forwarded = [v for k, v in headers if k == b'x-forwarded-for']
            if len(forwarded) != 1 or len(forwarded[0]) > 512:
                return None, 'unknown'
            chain = forwarded[0].decode('ascii').split(',')
            if len(chain) > 8:
                return None, 'unknown'
            for token in reversed(chain):
                address = _address(token.strip())
                if not _contains(self.proxies, address):
                    return address, 'forwarded'
        except ValueError:
            pass
        return None, 'unknown'

    def evaluate(self, peer, headers):
        ip, origin = self.client(peer, headers)
        if ip is None:
            return {}, ['unknown_source'], origin
        from .store import utcnow
        stale = self.feed is not None and self.expires <= utcnow()
        gaps = ['stale_reputation'] if stale else []
        code = next((value for net, value in self.geo.items() if ip in net), None)
        if self.allowed_countries and code is None:
            gaps.append('unknown_country')
        return {
            'source_allow': bool(self.allowed) and not _contains(self.allowed, ip),
            'source_reputation': not stale and _contains(self.reputation, ip),
            'source_country': bool(self.allowed_countries) and code is not None
                              and code not in self.allowed_countries,
        }, gaps, origin


class Budget:
    """One bounded token bucket per service or configured route, independent of client IP."""
    def __init__(self, config):
        _shape(config, {'per_minute', 'burst'})
        if any(type(v) is not int or not 1 <= v <= 1000000 for v in config.values()):
            raise Invalid('Rate and burst must be positive integers up to 1,000,000.')
        self.per_second = config['per_minute'] / 60
        self.capacity = self.tokens = config['burst']
        self.last = time.monotonic()

    def exceeded(self):
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + max(0, now - self.last) * self.per_second)
        self.last = max(now, self.last)
        if self.tokens < 1:
            return True
        self.tokens -= 1
        return False


def reputation_update(inventory, service, raw, source, terms, expires, *, approve=None, reason=None):
    """Review and replace one approved IP/CIDR feed without touching trust or geographic settings."""
    import hashlib
    import json
    from .profile import MAX_BYTES
    from .store import stamp, utcnow
    inventory.require(admin=True)
    current = inventory.show(service, policy=True)
    doc = current['policy']
    now = utcnow()
    if 'sources' not in doc or not raw or len(raw) > MAX_BYTES:
        raise Invalid('Select a source policy and a nonempty bounded reputation feed.')
    if _utc(expires) <= now:
        raise Invalid('The reputation snapshot has expired.')
    try:
        items = [line.partition('#')[0].strip() for line in raw.decode('ascii').splitlines()]
    except UnicodeError:
        raise Invalid('The reputation snapshot must contain ASCII addresses.') from None
    networks = _networks([entry for entry in items if entry])
    if not networks or any(net.prefixlen == 0 for net in networks):
        raise Invalid('An empty or catch-all reputation feed is not permitted.')
    clean = sorted(set(map(str, networks)))
    feed = dict(source=identifier(source), terms=note(terms), expires=expires,
                sha256=hashlib.sha256(raw).hexdigest())
    doc['sources'].update(reputation=clean, feed=feed)
    review = dict(revision=current['revision'], policy=doc)
    digest = hashlib.sha256(json.dumps(review, sort_keys=True).encode()).hexdigest()
    if approve is None:
        return dict(review, approve_sha256=digest, entries=len(clean))
    if approve != digest:
        raise Invalid('The feed, service or policy changed. Review the candidate again.')
    feed['imported_at'] = stamp(now)
    return inventory.save_policy(json.dumps(doc).encode(), current['revision'], note(reason))
