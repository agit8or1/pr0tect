"""Opt-in foreground retrieval of a single, operator-selected signed recall list."""
import asyncio
from datetime import timedelta
import json
import re
import ssl
from urllib.parse import urlsplit

from . import offline
from .profile import Invalid, _origin, _utc, identifier
from .store import stamp, utcnow

INTERVAL = 300
DEADLINE = 10
FRESH = timedelta(hours=24)
SCHEMA = """CREATE TABLE IF NOT EXISTS recall_checks(
 tenant TEXT, source TEXT, checked TEXT, result TEXT, verified TEXT, issued TEXT, sequence INTEGER, failed TEXT,
 PRIMARY KEY(tenant, source))"""


def _destination(url):
    match = re.fullmatch(r'(https://[^/]+)(/[a-zA-Z0-9/_.-]+)', url) if isinstance(url, str) else None
    if (not match or len(url) > 512 or not url.isprintable() or ' ' in url or
            any(part in ('', '.', '..') for part in match[2][1:].split('/'))):
        raise Invalid('Use an explicit HTTPS file URL without credentials, query or fragment.')
    return urlsplit(_origin(match[1])+match[2])


async def _fetch(dest):
    """One bounded GET. No redirects, environment proxies, cookies or identifying parameters."""
    import h11
    reader, writer = await asyncio.open_connection(
        dest.hostname, dest.port or 443, ssl=ssl.create_default_context(), server_hostname=dest.hostname,
        limit=16384)
    try:
        conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=16384)
        headers = [(b'Host', dest.netloc.encode()), (b'Accept', b'application/json'),
                   (b'Connection', b'close'), (b'Cache-Control', b'no-cache')]
        writer.write(conn.send(h11.Request(method=b'GET', target=dest.path.encode(), headers=headers)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()
        body = bytearray()
        total = 0
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                block = await reader.read(8192)
                total += len(block)
                if total > offline.MAX_PACKET + 32768:
                    raise Invalid('Oversized response.')
                conn.receive_data(block)
            elif isinstance(event, h11.Response):
                types = [v.split(b';',1)[0].strip().lower() for k,v in event.headers if k == b'content-type']
                if (event.status_code != 200 or types != [b'application/json'] or
                        any(k == b'content-encoding' or (k == b'content-length' and
                            (not v.isdigit() or len(v) > 9 or int(v) > offline.MAX_PACKET))
                            for k, v in event.headers)):
                    raise Invalid('Expected a bounded JSON response.')
            elif isinstance(event, h11.Data):
                body.extend(event.data)
                if len(body) > offline.MAX_PACKET:
                    raise Invalid('Oversized recall list.')
            elif isinstance(event, h11.EndOfMessage) and not event.headers:
                return bytes(body)
            else:
                raise Invalid('Unexpected recall response.')
    except h11.ProtocolError:
        raise Invalid('Malformed recall response.') from None
    finally:
        writer.close()


def checks(inv, now):
    """Expose only historical results. No URL, trust keys or claim that a worker is running."""
    if not inv._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recall_checks'").fetchone():
        return {}
    result = {}
    for row in inv._db.execute('SELECT * FROM recall_checks WHERE tenant=?', (inv.tenant,)):
        item = {key: row[key] for key in ('result','checked','verified','issued','sequence','failed')}
        item['attention'] = (item['result'] not in ('updated','unchanged') or
                             not timedelta() <= now - _utc(item['checked']) <= timedelta(seconds=2*INTERVAL) or
                             not timedelta() <= now - _utc(item['issued']) < FRESH)
        result[row['source']] = item
    return result


def _record(inv, source, raw, failure=None, *, approval=None):
    """Only verified packets can modify withdrawals. Persist each result in the same transaction."""
    with inv._write():
        now, db = utcnow(), inv._db
        offline._authority(offline._entry(inv, identifier(source)))
        db.execute(SCHEMA)
        result, verified, issued, seq = failure, None, None, None
        if not failure:
            try:
                packet = offline.parse_packet(raw)
                result = offline._merge_recall(inv, source, packet, now, sync=True, approval=approval)
            except Invalid:
                if approval is not None:
                    raise
                result = 'rejected'
            else:
                issued, seq = packet['data']['issued'], packet['data']['sequence']
                verified = stamp(now)
                # A stale but authentic notice still withdraws unsafe content.
                if now - _utc(issued) >= FRESH:
                    result = 'stale'
        db.execute("""INSERT INTO recall_checks VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(tenant,source) DO UPDATE SET checked=excluded.checked, result=excluded.result,
            issued=coalesce(excluded.issued,issued), sequence=coalesce(excluded.sequence,sequence),
            verified=coalesce(excluded.verified,verified), failed=coalesce(excluded.failed,failed)""",
                   (inv.tenant, source, stamp(now), result, verified, issued, seq, None if verified else stamp(now)))
        return dict(source=source, **checks(inv, now)[source])


async def once(inv, source, url):
    inv.require(admin=True)
    offline._authority(offline._entry(inv, identifier(source)))
    dest = _destination(url)
    try:
        raw = await asyncio.wait_for(_fetch(dest), timeout=DEADLINE)
    except (OSError, asyncio.TimeoutError):
        return _record(inv, source, None, 'unavailable')
    except Invalid:
        return _record(inv, source, None, 'rejected')
    return _record(inv, source, raw)


async def watch(inv, source, url, *, emit=print, pause=asyncio.sleep):
    """A dedicated login owns the loop. Recheck its authority before I/O and on commit."""
    retry = 30
    while True:
        item = await once(inv, source, url)
        failed = item['result'] in ('unavailable', 'rejected')
        delay = retry if failed else INTERVAL
        emit(json.dumps(dict(item, next_check_seconds=delay)), flush=True)
        await pause(delay)
        retry = min(INTERVAL, 2*retry) if failed else 30
