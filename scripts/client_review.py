"""Compare frozen managed gateway counts with independently recorded client outcomes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from pr0tect.profile import identifier, _unique
from pr0tect.service_checks import versions, WORKFLOWS

EXCHANGE = ('sign_in', 'message_readback', 'sign_out', 'autodiscover_settings',
            'initial_sync', 'incremental_sync')
RD = ('sign_in', 'session_over_one_hour', 'reconnect', 'continuity', 'udp')
PATHS = ('direct', 'proxied')


def require(condition, message='Unexpected observation format'):
    if not condition:
        raise ValueError(message)


def shape(value, keys):
    require(isinstance(value, dict) and value.keys() == set(keys))


def counters(value, keys):
    shape(value, keys)
    require(all(type(n) is int and 0 <= n < 2**63 for n in value.values()))


def template(report):
    require(isinstance(report, dict))
    shape(report, ['service', 'gateway', 'observation'] + (['change'] if 'change' in report else []))
    require(report.get('change', 'stop') == 'stop')
    identifier(report['service'])
    require(isinstance(report['gateway'], str) and re.fullmatch('source|[a-f0-9]{40}', report['gateway']))
    o = report['observation']
    require(isinstance(o, dict) and o.get('product') in ('exchange', 'rd'))
    web = o['product'] == 'exchange'
    shape(o, ['product', 'server_build', 'client_version', 'started', 'run', 'state',
              'elapsed_seconds', 'native_verified', 'workflows' if web else 'transport'])
    require(o['state'] in ('stopped', 'expired'), 'Stop the observation before exporting counts')
    require(o['native_verified'] is False and isinstance(o['run'], str)
            and re.fullmatch('[0-9a-f]{24}', o['run']))
    versions(dict(build=o['server_build'], client=o['client_version']))
    require(type(o['started']) is int and 0 < o['started'] < 2**63)
    require(type(o['elapsed_seconds']) is int and 0 <= o['elapsed_seconds'] <= 7200)
    require(o['state'] != 'expired' or o['elapsed_seconds'] == 7200)
    if web:
        shape(o['workflows'], WORKFLOWS)
        for counts in o['workflows'].values():
            counters(counts, ('success', 'redirect', 'challenge', 'other', 'denied'))
    else:
        t = o['transport']
        counters(t, ('opened', 'closed', 'active', 'bidirectional', 'idle_timeouts',
                     'longest_seconds', 'udp_sent', 'udp_received'))
        require(t['opened'] == t['closed'] + t['active'] and t['bidirectional'] <= t['opened']
                and t['idle_timeouts'] <= t['closed'] and t['longest_seconds'] <= o['elapsed_seconds']
                and (t['opened'] or not t['longest_seconds']), 'Inconsistent transport counts')
    digest = hashlib.sha256(json.dumps(report, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(service=report['service'], gateway=report['gateway'], run=o['run'],
                product=o['product'], server_build=o['server_build'], client_version=o['client_version'],
                observation_sha256=digest,
                **{path: dict.fromkeys(EXCHANGE if web else RD, 'untested') for path in PATHS})


def review(report, results):
    expected = template(report)
    shape(results, expected)
    require(all(results[k] == v for k, v in expected.items() if k not in PATHS),
            'Client worksheet belongs to a different observation')
    o = report['observation']
    missing, failures, regressions, gaps = [], [], [], []
    for path in PATHS:
        shape(results[path], expected[path])
        for step, value in results[path].items():
            require(value in ('pass', 'fail', 'untested'), 'Unknown client outcome')
            if value == 'untested':
                missing.append(path + '.' + step)
            if value == 'fail':
                failures.append(path + '.' + step)
    for step in expected['direct']:
        if results['direct'][step] == 'pass' and results['proxied'][step] == 'fail':
            regressions.append(step)
    if 'workflows' in o:
        for route, counts in o['workflows'].items():
            responses = counts['success']
            if route in ('sign_in', 'sign_out'):
                responses += counts['redirect']
            if responses < (2 if route == 'sync_post' else 1):
                gaps.append(route + '.insufficient_responses')
            for field in ('denied', 'other'):
                if counts[field]:
                    gaps.append(route + '.' + field)
        excluded = ['SMTP', 'opaque transports', 'attachments']
    else:
        t = o['transport']
        if t['bidirectional'] < 2 or not t['closed']:
            gaps.append('reconnect')
        if t['longest_seconds'] <= 3600:
            gaps.append('session_over_one_hour')
        if t['idle_timeouts']:
            gaps.append('idle_timeouts')
        if not (t['udp_sent'] and t['udp_received']):
            gaps.append('udp')
        excluded = ['desktop contents']
    return dict(**results, missing=missing, failures=failures, possible_regressions=regressions,
                traffic_gaps=gaps, excluded=excluded, native_verified=False,
                status='incomplete' if missing or failures or gaps else 'needs independent review')


def read(path):
    with path.open('rb') as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, 'Input exceeds 64 KiB')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('counts', type=Path)
    parser.add_argument('worksheet', nargs='?', type=Path, help='omit to generate a blank worksheet')
    args = parser.parse_args()
    try:
        report = read(args.counts)
        output = review(report, read(args.worksheet)) if args.worksheet else template(report)
    except (ValueError, OSError, RecursionError) as error:
        parser.error(str(error))
    print(json.dumps(output, indent=2, sort_keys=True))
    return 1 if output.get('status') == 'incomplete' else 0


if __name__ == '__main__':
    sys.exit(main())
