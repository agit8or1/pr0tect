"""Review immutable method proposals. No publisher or policy access in the optional worker."""
import json
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

from .coverage import fingerprint
from .policy import METHODS
from .profile import Invalid
from .reviews import saved
from .simulation import preview
from .store import stamp, utcnow

ROLES = ('research', 'draft', 'review', 'compatibility', 'incident')
# Provisional single-rule budgets. Measure a batch of all method decisions, in isolation.
MAX_NS = 5_000_000
MAX_ALLOC = 65536
CONTRACTS = {'/preview': {'GET', 'HEAD'}, '/publish': {'POST'}, '/upload': {'POST'}, '/login': {'POST'}}


def permits(rule, route, method):
    return route != rule['route'] or method in rule['methods']


def benchmark(rule):
    if tracemalloc.is_tracing():
        raise Invalid('Use an isolated evaluator to measure allocation.')
    worst = 0
    samples = [(path, method) for path in (rule['route'], '/' + 'x'*127) for method in (*METHODS, 'other')]
    tracemalloc.start()
    try:
        for _ in range(64):
            started = time.process_time_ns()
            for path, verb in samples:
                permits(rule, path, verb)
            worst = max(worst, time.process_time_ns() - started)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return dict(samples=64*len(samples), worst_batch_ns=worst, peak_bytes=peak,
                max_ns=MAX_NS, max_bytes=MAX_ALLOC)


def _roles(report, test):
    fields = [report['version_status'] == 'affected', report['conflict'], report['sources'],
              test['false_positives'], test['missed'], test['untested'],
              set(test['proposed']) - set(test['current']), report['leads']]
    raw = json.dumps([int(bool(x)) for x in fields]).encode()
    try:
        proc = subprocess.run([sys.executable, '-IS', str(Path(__file__).with_name('role_worker.py'))],
                              env={}, input=raw, capture_output=True, timeout=3, check=True)
        result = json.loads(proc.stdout)
        if (type(result) is list and len(result) == 5 and all(type(row) is list and len(row) == 3
                and all(type(s) is str and 0 < len(s) < 48 for s in row) for row in result)
                and tuple(x[0] for x in result) == ROLES and len({x[1] for x in result}) == 5):
            return [dict(role=r, model=m, finding=f) for r, m, f in result]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return []


def evaluate(inventory, service, raw, *, models=False):
    """Persist accepted and quarantined assessments. Models cannot authorize any rule."""
    test = preview(inventory, service, raw)
    doc = test['candidate']
    source = saved(inventory, service, doc['review_id'])
    cost = benchmark(doc)
    roles = _roles(source, test) if models else []
    findings = {r['role']: r['finding'] for r in roles}
    objections, assumptions = [], []
    if models and set(findings) != set(ROLES):
        objections.append('Missing isolated reviews')
    if models and roles:
        for role, expected in [('research', 'evidence'), ('draft', 'restrict'),
                               ('review', 'support'), ('compatibility', 'support')]:
            if findings.get(role) != expected:
                objections.append('Objection from ' + role)
    if test['untested'] or test['missed'] or test['false_positives']:
        objections.append('Regression, missed case or incomplete workflow')
    if (set(test['proposed']) != CONTRACTS.get(doc['route']) or
            not set(test['proposed']) < set(test['current'])):
        objections.append('Unexpected scope or method expansion')
    if source['conflict'] or source['withdrawals']:
        objections.append('Unresolved publisher evidence')
    if source['gaps'] or test['totals']['unevaluable']:
        assumptions.append('Incomplete prior activity')
    if cost['worst_batch_ns'] > MAX_NS or cost['peak_bytes'] > MAX_ALLOC:
        objections.append('Rule cost limit exceeded')
    record = dict(tested=stamp(utcnow()), operator=inventory.user, candidate=doc, digest=test['sha256'],
                  results={k: test[k] for k in ('current', 'proposed', 'routes', 'totals', 'ruleset',
                                                'fixtures', 'missed', 'untested', 'false_positives')},
                  references=[(s['source'], s['revision'], s['sha256']) for s in source['sources']],
                  cost=cost, roles=roles, models=models, objections=objections, assumptions=assumptions,
                  status='quarantined' if objections else 'reviewable')
    record['id'] = fingerprint(record)
    body = json.dumps(record, sort_keys=True)
    with inventory._write():
        inventory._db.execute("""CREATE TABLE IF NOT EXISTS assessments(
              tenant TEXT, service TEXT, id TEXT, body TEXT, mac TEXT, PRIMARY KEY(tenant,service,id))""")
        inventory._db.execute("INSERT OR IGNORE INTO assessments VALUES(?,?,?,?,?)",
                              (inventory.tenant, service, record['id'], body,
                               inventory._mac(service, 'assessment:' + record['id'], body)))
    return json.loads(body)


def assessment(inventory, service, key):
    inventory.require(admin=True)
    row = inventory._db.execute("SELECT body,mac FROM assessments WHERE tenant=? AND service=? AND id=?",
                                (inventory.tenant, service, key)).fetchone()
    if not row or inventory._mac(service, 'assessment:' + key, row[0]) != row[1]:
        raise Invalid('No matching authenticated assessment.')
    return json.loads(row[0])
