"""Read public certificate metadata without loading private key or TLS dependencies."""
import json
from datetime import timedelta

from .profile import _utc
from .store import utcnow

ROTATE_BEFORE = timedelta(days=7)


def health(item, now):
    remaining = _utc(item['expires']) - now
    status = ('not_yet_valid' if _utc(item['valid_from']) > now else
              'expired' if remaining <= timedelta() else
              'critical' if remaining <= ROTATE_BEFORE else
              'renew_soon' if remaining <= timedelta(days=30) else 'current')
    return dict(item, days_left=remaining.days, status=status)


def assets(inventory, service=None):
    inventory.require()
    query = """SELECT service, metadata FROM events WHERE tenant=? AND kind='certificate_asset'"""
    args = [inventory.tenant]
    if service is not None:
        inventory.show(service)
        query += ' AND service=?'
        args.append(service)
    now, latest = utcnow(), {}
    for row in inventory._db.execute(query + ' ORDER BY id DESC', args):
        entry = json.loads(row['metadata'])
        key = (row['service'], entry['label'])
        if key not in latest:
            latest[key] = health(dict(entry, service=row['service'], deployment='unknown',
                                      verification='unknown'), now)
    return sorted(latest.values(), key=lambda item: (item['expires'], item['service'], item['label']))
