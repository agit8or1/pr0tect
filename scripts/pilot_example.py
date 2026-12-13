"""Reproduce the fictional Atlas example with no network, log input or enforcement."""
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


@dataclass(frozen=True)
class Event:
    tenant: str
    service: str
    event_id: str
    at: datetime
    route: str
    method: str | None


@dataclass(frozen=True)
class Build:
    tenant: str
    service: str
    start: datetime
    end: datetime
    version: str


def look_back(events, builds, *, tenant, service, start, end, version, route, method):
    """Match an exact fictional advisory to the version known at each event."""
    if not tenant or not service or start >= end:
        raise ValueError('A scoped, nonempty time window is required')
    history = [b for b in builds if (b.tenant, b.service) == (tenant, service)]
    seen, leads, unknown = {}, [], Counter()
    for event in events:
        if (event.tenant, event.service) != (tenant, service) or not start <= event.at < end:
            continue
        if event.event_id in seen:
            if seen[event.event_id] != event:
                raise ValueError('Conflicting event records')
            continue
        seen[event.event_id] = event
        if not event.route:
            unknown['missing_route'] += 1
            continue
        if event.route != route:
            continue
        if not event.method:
            unknown['missing_method'] += 1
            continue
        if event.method != method:
            continue
        versions = {b.version for b in history if b.start <= event.at < b.end}
        if len(versions) != 1:
            unknown['missing_or_conflicting_inventory'] += 1
        elif version in versions:
            leads.append(event.at)
    return dict(leads=len(leads), first=min(leads).isoformat() if leads else None,
                last=max(leads).isoformat() if leads else None, unevaluable=dict(unknown))


def compare_policies(events, current, candidate, *, tenant, service):
    """Compare two sets of denied (route, method) pairs for one service."""
    if not tenant or not service:
        raise ValueError('Tenant and service are required')
    counts = dict(newly_denied=0, newly_allowed=0, unchanged=0, unevaluable=0)
    for event in events:
        if (event.tenant, event.service) != (tenant, service):
            continue
        key = event.route, event.method
        if not event.route or not event.method:
            outcome = 'unevaluable'
        elif (key in current) == (key in candidate):
            outcome = 'unchanged'
        else:
            outcome = 'newly_denied' if key in candidate else 'newly_allowed'
        counts[outcome] += 1
    return counts


def example():
    friday = datetime(2026, 12, 11, 17, tzinfo=timezone.utc)
    requested = friday - timedelta(days=7)
    retained = friday - timedelta(days=5)
    gap = friday - timedelta(days=2)
    scope = ('atlas', 'portal')
    # A harmless workflow change illustrates both new allowances and false positives.
    events = [
        Event(*scope, 'a', friday - timedelta(days=3, hours=2, minutes=50), 'publish', 'POST'),
        Event(*scope, 'b', friday - timedelta(days=1), 'publish', 'POST'),
        Event(*scope, 'c', friday - timedelta(hours=3), 'preview', 'GET'),
    ]
    events.extend(Event(*scope, f'read-{i}', retained + timedelta(minutes=i), 'home', 'GET')
                  for i in range(987))
    events.extend(Event(*scope, f'gap-{i}', retained + timedelta(hours=18, minutes=i),
                        'publish', None) for i in range(10))
    builds = [Build(*scope, retained, friday, 'demo-1')]
    control = Event('other', 'portal', 'unrelated', retained, 'publish', 'POST')
    history = look_back([control, *events], builds, tenant=scope[0], service=scope[1],
                        start=retained, end=friday, version='demo-1', route='publish', method='POST')
    return {
        'scenario': 'Fictional Atlas portal. Matches are leads for review only.',
        'requested_from': requested.isoformat(), 'retained_from': retained.isoformat(),
        'until_exclusive': friday.isoformat(),
        'collection_gap': [gap.isoformat(), (gap + timedelta(minutes=20)).isoformat()],
        'history': history, 'sample_size': len(events),
        'simulation': compare_policies([control, *events], {('preview', 'GET')}, {('publish', 'POST')},
                                       tenant=scope[0], service=scope[1]),
    }


if __name__ == '__main__':
    print(json.dumps(example(), indent=2))
