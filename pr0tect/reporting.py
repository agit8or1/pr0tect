"""One-off administrator-approved delivery of a fixed aggregate to a private collector."""
from datetime import timedelta
import hmac
import http.client
import json
import os
import re
import secrets
import ssl
from urllib.parse import urlsplit

from .evidence import encode
from .profile import Invalid, _host
from .store import digest, stamp, utcnow


def _destination(url):
    if (not isinstance(url, str) or len(url) > 512 or
            not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/[a-zA-Z0-9_/.-]*', url)):
        raise Invalid('Use an HTTPS collector URL without credentials, query or fragment.')
    parts = urlsplit(url)
    try:
        _host(parts.hostname)
        if parts.port == 0 or '..' in parts.path.split('/'):
            raise ValueError
    except ValueError:
        raise Invalid('Invalid HTTPS collector.') from None
    return parts


def _kind(channel):
    if channel not in ('private', 'community'):
        raise Invalid('Unknown reporting channel.')
    return 'report_' + channel


def destination(channel, private=None):
    _kind(channel)
    if channel == 'community':
        if private is not None:
            raise Invalid('The community destination must be configured separately.')
        url = os.environ.get('PR0TECT_COMMUNITY_COLLECTOR')
        if not url:
            raise Invalid('Community reporting is unavailable without a configured collector.')
    else:
        url = private
    _destination(url)
    return url


def _material(evidence, url, channel):
    _kind(channel)
    if channel == 'community' and url != destination(channel):
        raise Invalid('The community endpoint changed. Review a new preview.')
    _destination(url)
    items = evidence.entries()
    if not items:
        raise Invalid('No retained observations to report.')
    body = evidence.aggregate(items)
    # Bind consent to the precise source window as well as the visible outgoing JSON.
    fingerprint = digest(encode([*evidence.scope, evidence.inventory.user, channel, url, body,
                                 [item['id'] for item in items]]))
    return body, fingerprint


def preview(evidence, url, *, channel='private'):
    body, fingerprint = _material(evidence, url, channel)
    ticket = secrets.token_hex(24)
    expires = stamp(utcnow() + timedelta(minutes=5))
    with evidence.inventory._write():
        evidence.inventory._event(evidence.scope[1], _kind(channel),
                                 dict(state='preview', expires=expires, approval=digest(ticket.encode()),
                                      fingerprint=fingerprint, operator=evidence.inventory.user))
    return dict(channel=channel, destination=url, outgoing=body, expires=expires, approval=ticket,
                status='Preview only. No data sent.')


def cancel(evidence, *, channel='private'):
    with evidence.inventory._write():
        evidence.inventory._event(evidence.scope[1], _kind(channel),
                                  dict(state='cancelled', operator=evidence.inventory.user))
    return dict(channel=channel, status='Pending approval cancelled.')


def deliver(evidence, url, approval, *, channel='private'):
    dest = _destination(url)
    body, fingerprint = _material(evidence, url, channel)
    with evidence.inventory._write():
        row = evidence.db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                                     AND kind=? ORDER BY id DESC LIMIT 1""",
                                  (*evidence.scope, _kind(channel))).fetchone()
        last = json.loads(row[0]) if row else {}
        if (last.get('state') != 'preview' or last['expires'] <= stamp(utcnow())
                or last['operator'] != evidence.inventory.user or last['fingerprint'] != fingerprint
                or not hmac.compare_digest(last['approval'], digest(approval.encode()))):
            raise Invalid('Approval missing, stale or already used. Review a fresh preview.')
        evidence.inventory._event(evidence.scope[1], _kind(channel),
                                  dict(state='consumed', fingerprint=fingerprint, operator=evidence.inventory.user))
    # No redirects, proxies, ambient cookies, automatic retries or raw event serialization.
    connection = http.client.HTTPSConnection(dest.hostname, dest.port or 443, timeout=5,
                                             context=ssl.create_default_context())
    success = False
    try:
        connection.request('POST', dest.path, body=encode(body),
                           headers={'Content-Type': 'application/json', 'Connection': 'close'})
        with connection.getresponse() as reply:
            success = 200 <= reply.status < 300
    except (OSError, http.client.HTTPException):
        pass
    finally:
        connection.close()
    evidence.audit(_kind(channel) + ('_accepted' if success else '_unconfirmed'), fingerprint)
    if not success:
        raise Invalid('Delivery unconfirmed. No retry scheduled.')
    return dict(channel=channel, status='Collector accepted the report.', observations=body['observations'])
