"""Read-only checks of synthetic isolated-process rollback evidence, not target approval."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import sys

from capacity_evidence import EvidenceError, digest, integer, load_report, number, require, rounded_rate_matches
from recovery_isolated import LOAD, PROTOCOLS, SECONDS, WARM, driver_identity
from pr0tect.monitor import RULE_DIGEST


def assess(data, *, current=False):
    require(type(data) is list and len(data) == 3 and all(type(row) is dict for row in data),
            'Expected metadata and exactly two protocol results.')
    try:
        return _assess(data, current)
    except (KeyError, TypeError, OverflowError, ZeroDivisionError, IndexError):
        raise EvidenceError('Missing or malformed rollback field.') from None


def _assess(data, current):
    meta, *rows = data
    require(meta['scope'] == 'local-loopback' and meta['journal'] == 'WAL' and
            meta['synchronous'] == 'FULL', 'Expected local loopback with durable audit.')
    for name, expected in (('warm', WARM), ('offered', LOAD.rate),
                           ('address_space_gib', LOAD.memory), ('measured_seconds', SECONDS)):
        require(type(meta[name]) is int and meta[name] == expected, 'Wrong workload or memory limit.')
    gateway, origin, client = meta['gateway_cpus'], meta['origin_cpu'], meta['client_cpus']
    require(type(gateway) is list and len(gateway) == LOAD.cpus and type(client) is list and client,
            'Missing CPU allocation.')
    cpus = gateway+[origin]+client
    require(all(integer(cpu) for cpu in cpus) and len(cpus) == len(set(cpus)),
            'CPU allocations must be disjoint.')
    require(digest(meta['source_sha256']) and digest(meta['rules']), 'Missing source or rule hash.')
    require(all(type(meta[k]) is str and 0 < len(meta[k]) <= 200 for k in ('at', 'python', 'tls')),
            'Missing environment information.')
    try:
        stamp = datetime.fromisoformat(meta['at'])
    except ValueError:
        raise EvidenceError('Expected a UTC observation time.') from None
    require(stamp.tzinfo is not None and stamp.utcoffset().total_seconds() == 0,
            'Expected a UTC observation time.')
    if current:
        require(meta['source_sha256'] == driver_identity() and meta['rules'] == RULE_DIGEST,
                'Source or rules do not match the current driver.')

    expected = SECONDS*LOAD.rate
    seen, results, findings = set(), [], []
    for row in rows:
        protocol = row['protocol']
        require(protocol in PROTOCOLS and protocol not in seen, 'Duplicate or unknown protocol.')
        seen.add(protocol)
        require(type(row['seconds']) is int and row['seconds'] == SECONDS and
                type(row['requests']) is int and row['requests'] == expected, 'Wrong workload size.')
        fields = ('on_time', 'observed', 'gaps', 'matches', 'errors', 'lost', 'connections',
                  'before', 'after')
        require(all(integer(row[k]) for k in fields), 'Invalid counter.')
        require(row['on_time'] <= expected and row['observed'] <= expected+2 and
                row['before'] <= row['after'] <= row['observed'] and
                all(row[k] <= row['observed'] for k in ('gaps', 'matches', 'errors', 'lost')),
                'Impossible or inconsistent counters.')
        windows = row['window_completions']
        require(type(windows) is list and len(windows) == 1 and integer(windows[0]) and
                windows[0] == row['on_time'], 'Completion count does not reconcile.')
        require(type(row['control']) is list and len(row['control']) == 2 and
                all(integer(status) and 100 <= status <= 599 for status in row['control']),
                'Invalid control responses.')
        require(type(row['mode']) is str, 'Missing final policy mode.')
        for k in ('elapsed', 'rate', 'peak_mib', 'cpu_seconds', 'cpu_pct_of_four', 'rollback_ms'):
            require(number(row[k]), 'Non-finite or malformed measurement.')
        require(row['elapsed'] >= SECONDS and row['peak_mib'] > 0 and row['cpu_seconds'] > 0 and
                row['rollback_ms'] > 0, 'Invalid duration or resource measurement.')
        require(rounded_rate_matches(row['rate'], expected, row['elapsed'], SECONDS),
                'Drained rate does not reconcile.')
        cpu = row['cpu_pct_of_four']
        require(abs(cpu-100*row['cpu_seconds']/(LOAD.cpus*row['elapsed'])) < .0051,
                'CPU percentage does not reconcile.')
        require(type(row['ms']) is dict and set(row['ms']) == {'read', 'json', 'upload'},
                'Missing workload latency.')
        for values in (row['start_lag_ms'], *row['ms'].values()):
            require(type(values) is list and len(values) == 3 and all(number(v) for v in values)
                    and values == sorted(values), 'Invalid p50/p95/p99 timings.')
        in_window = row['on_time']/SECONDS
        misses = []
        if row['connections'] != LOAD.connections:
            misses.append('connection count')
        if (row['observed'] != expected+2 or row['errors'] != 1 or
                row['gaps'] or row['lost'] or row['matches']):
            misses.append('response/audit integrity')
        if row['control'] != [403, 200] or row['mode'] != 'quarantined':
            misses.append('control recovery')
        if not expected//2 <= row['before'] <= row['after'] < row['observed']:
            misses.append('rollback during background load')
        if row['rate'] < 250:
            misses.append('drained throughput')
        if in_window < 250:
            misses.append('in-window throughput')
        if row['rollback_ms'] >= 30000:
            misses.append('rollback recovery time')
        if cpu > 75:
            misses.append('average CPU')
        if row['peak_mib'] > 4096:
            misses.append('peak RSS')
        results.append(dict(protocol=protocol, in_window_rate=in_window, drained_rate=row['rate'],
                            late=expected-row['on_time'], rollback_ms=row['rollback_ms'],
                            cpu_percent=cpu, peak_mib=row['peak_mib'], observed=row['observed'],
                            connections=row['connections'], misses=misses))
        findings.extend(dict(protocol=protocol, budget=miss) for miss in misses)
    return dict(scope='local-loopback', observed_at=meta['at'], source_sha256=meta['source_sha256'],
                rules=meta['rules'], source_match=True if current else None,
                verdict='MISSED' if findings else 'MEASURED BUDGETS MET',
                target_lab_verified=False, trials=results, findings=findings,
                limitation='Shared host; dedicated gateway, separate target machines, sustained trials and full host recovery remain unverified.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path, help='Synthetic rollback JSONL only.')
    parser.add_argument('--verify-current', action='store_true')
    args = parser.parse_args()
    try:
        result = assess(load_report(args.report), current=args.verify_current)
    except (ValueError, OSError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, EvidenceError) else 'Rollback report unavailable or malformed.'
        print(json.dumps(dict(verdict='INVALID', target_lab_verified=False, error=reason)))
        return 1
    print(json.dumps(result, indent=2))
    return 2 if result['findings'] else 0


if __name__ == '__main__':
    sys.exit(main())
