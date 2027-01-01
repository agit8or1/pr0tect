import threat
"""Named console identities and appliance preferences. Single writer in control.py."""
import base64
import functools
import hashlib
import subprocess
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time

import console

USERS = Path('/boot/operators.json')
SETTINGS = Path('/boot/settings.json')
DEFAULTS = dict(name='pr0tect', site='Lab', minutes=30, idle=5, refresh=8, memory=85, failures=3)


def save(path, value, writable):
    with writable():
        tmp = path.with_suffix('.new')
        tmp.write_text(json.dumps(value, allow_nan=False))
        os.sync()
        tmp.replace(path)
        os.sync()


def validate(prefs):
    if type(prefs) is not dict or prefs.keys() != DEFAULTS.keys():
        raise ValueError('Invalid settings')
    for key in ('name', 'site'):
        if not isinstance(prefs[key], str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,39}', prefs[key]):
            raise ValueError('Invalid appliance name or site')
    for key, low, high in [('minutes', 5, 30), ('idle', 1, 5), ('refresh', 5, 20),
                           ('memory', 50, 98), ('failures', 1, 5)]:
        if type(prefs[key]) is not int or not low <= prefs[key] <= high:
            raise ValueError('Invalid setting for ' + key)
    return prefs


def settings():
    return validate(json.loads(SETTINGS.read_bytes())) if SETTINGS.exists() else DEFAULTS.copy()


def users():
    records = json.loads(USERS.read_bytes()) if USERS.exists() else {}
    if type(records) is not dict or len(records) > 32:
        raise ValueError('Check operator records')
    return records


def create(writable):
    records = users()
    name = input('New username: ')
    if (not re.fullmatch('[a-z][a-z0-9_-]{2,23}', name) or name in records
            or name in ('admin', 'root', 'viewer') or len(records) >= 32):
        raise ValueError('Use a unique lowercase username (3–24 characters), up to 32 users.')
    role = input('Role (viewer/admin): ')
    if role not in ('viewer', 'admin') or input('Type ' + name + ' to grant ' + role + ': ') != name:
        raise ValueError('Cancelled')
    word = console.password('New password: ')
    if not console.strong(word) or word != console.password('Confirm password: '):
        raise ValueError('Use matching, varied 15–128 character passphrases.')
    salt = secrets.token_bytes(16)
    key = console.derive(word, salt)
    seed = secrets.token_bytes(20)
    print('Private TOTP key for', name, '(SHA1, six digits, 30 seconds)')
    print(base64.b32encode(seed).decode())
    code = console.password('Authenticator code: ')
    step = int(time.time()) // 30
    if not hmac.compare_digest(console.otp(seed, step).encode(), code.encode()):
        raise ValueError('Invalid code. Account was not saved.')
    records[name] = dict(role=role, enabled=True, salt=salt.hex(), key=key.hex(),
                         seed=seed.hex(), last=step)
    save(USERS, records, writable)
    print('Account created. Wait for the next code before signing in.')
    return name


def verify(name, word, writable):
    records = users()
    row = records.get(name)
    key = console.derive(word, bytes.fromhex(row['salt']) if row else bytes(16))
    if not row or row['enabled'] is not True or not hmac.compare_digest(key, bytes.fromhex(row['key'])):
        return None
    code = console.password('Authenticator code: ')
    step = int(time.time()) // 30
    if (row['role'] not in ('viewer', 'admin') or step <= row['last']
            or not hmac.compare_digest(console.otp(bytes.fromhex(row['seed']), step).encode(), code.encode())):
        return None
    row['last'] = step
    save(USERS, records, writable)
    return row['role']


def directory():
    # Never serialize credential material into an RPC response.
    return [dict(name='admin', role='admin', enabled=True, mfa=console.DB.with_suffix('.otp').exists())] + [
        dict(name=name, role=row['role'], enabled=row['enabled'], mfa=True)
        for name, row in sorted(users().items())]


def manage(actor, request, writable):
    if actor != 'admin' or type(request) is not dict or request.get('before') != directory():
        raise ValueError('Requires the local owner and a current user list')
    records = users()
    name = request['name']
    if name == 'admin' or name not in records:
        raise ValueError('Protected or unknown account')
    action = request['action']
    if action == 'remove':
        if records[name]['enabled'] is not False:
            raise ValueError('Disable the user before removal')
        del records[name]
    elif action in ('enable', 'disable'):
        records[name]['enabled'] = action == 'enable'
    else:
        raise ValueError('Unknown user action')
    save(USERS, records, writable)


@functools.lru_cache(maxsize=1)
def update_trust():
    # Read-only identifier of the exact installed public key. This says nothing
    # about possession of the corresponding signing key or channel availability.
    try:
        der=subprocess.check_output(['openssl','pkey','-pubin','-in','/trust.pem','-outform','DER'],
                                    stderr=subprocess.DEVNULL,timeout=3)
        if not 16<=len(der)<=4096:
            raise ValueError('Unexpected key length')
        return dict(state='Installed public key',sha256=hashlib.sha256(der).hexdigest())
    except (OSError,ValueError,subprocess.SubprocessError):
        return dict(state='Unavailable',sha256=None)


def dispatch(net, alerts, actor, role, request, writable, deadline):
    op = request['op']
    if role not in ('admin', 'viewer') or role == 'viewer' and op != 'state':
        raise ValueError('Read-only session')
    if op=='threat_lookup':
        return threat.lookup(request['config'])
    if op=='threat_report_import':
        if net.until:
            raise ValueError('Resolve the active configuration trial first')
        threat.import_report(request['config'])
        alerts.event(actor+' imported workstation intelligence metadata (reference only)')
        request={'op':'state'}
        op='state'
    if op in ('preferences', 'account', 'ack'):
        data = request['config']
        if op == 'preferences':
            if data['before'] != settings():
                raise ValueError('Settings changed. Reload first.')
            save(SETTINGS, validate(data['value']), writable)
            alerts.event(actor + ' changed appliance settings')
        elif op == 'account':
            manage(actor, data, writable)
            alerts.event(actor + ' · ' + data['action'] + ' · ' + data['name'])
        else:
            alerts.acknowledge(data, actor)
        result = net.state()
    else:
        result = net.rpc(request)
        if op not in ('state', 'preview'):
            alerts.event(actor + ' · ' + op)
    if 'nics' in result:
        prefs = settings()
        result.update(operator=actor, preferences=prefs, updateTrust=update_trust(), accounts=directory() if role == 'admin' else [],
                      expires=max(0, int(deadline - time.monotonic())),
                      incidents=alerts.sample(result, prefs['memory']))
    result['role'] = role
    return result

