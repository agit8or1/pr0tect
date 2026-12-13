"""Read only resource ceilings for the live planner. Offline files carry no host information."""
import os
from pathlib import Path
import secrets

ASSETS = Path(__file__).with_name('ui')
GIB = 1 << 30


def _text(path):
    try:
        return path.read_text(encoding='utf-8').strip()
    except (ValueError, OSError):
        return ''


def _positive(value):
    try:
        return max(0, int(value))
    except (ValueError, TypeError):
        return 0


def _parents(root, relative):
    # Container namespaces can expose only the cgroup mount root.
    parts = Path(relative).parts
    if '..' not in parts and relative.startswith('/'):
        for end in range(len(parts), 1, -1):
            yield root.joinpath(*parts[1:end])
    yield root


def ceilings(cpus, memory, groups, root):
    """Take the tightest visible v1/v2 quota, CPU affinity and physical memory ceiling."""
    limits = {'cpu': [cpus], 'memory': [memory]}
    for line in groups.splitlines():
        pieces = line.split(':', 2)
        if len(pieces) != 3:
            continue
        _, controllers, relative = pieces
        names = controllers.split(',')
        if not controllers:
            for folder in _parents(root, relative):
                quota = _text(folder/'cpu.max').split()
                if len(quota) == 2 and _positive(quota[0]) and _positive(quota[1]):
                    limits['cpu'].append(int(quota[0]) / int(quota[1]))
                limits['memory'].append(_positive(_text(folder/'memory.max')))
        if 'memory' in names:
            for folder in _parents(root/'memory', relative):
                limit = _positive(_text(folder/'memory.limit_in_bytes'))
                if limit < (1 << 60):  # v1 uses a large integer to represent unlimited.
                    limits['memory'].append(limit)
        if 'cpu' in names:
            for mount in ('cpu', 'cpu,cpuacct', 'cpuacct,cpu'):
                for folder in _parents(root/mount, relative):
                    quota = _positive(_text(folder/'cpu.cfs_quota_us'))
                    period = _positive(_text(folder/'cpu.cfs_period_us'))
                    if quota and period:
                        limits['cpu'].append(quota / period)
    available = {k: min(filter(bool, values), default=0) for k, values in limits.items()}
    # Round down. Never silently turn a fractional quota into a full core.
    if not available['cpu'] or not available['memory']:
        return None
    return dict(cpu=int(available['cpu']), ram=int(available['memory'] // GIB))


def hardware():
    try:
        cpus = len(os.sched_getaffinity(0))
    except (OSError, AttributeError):
        cpus = os.cpu_count() or 0
    try:
        memory = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
    except (OSError, AttributeError, ValueError):
        memory = 0
    return ceilings(cpus, max(0, memory), _text(Path('/proc/self/cgroup')), Path('/sys/fs/cgroup'))


def asset(name):
    return (ASSETS/name).read_text(encoding='utf-8')


def offline():
    """Exactly the same calculator as the dashboard, without any demo or network code."""
    nonce = secrets.token_hex(18)
    return f"""<!doctype html>
<html lang="en" data-theme="dark"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pr0tect · VM sizing wizard</title>
<style>{asset('dashboard.css')}
{asset('sizing.css')}</style></head>
<body class="sz-alone">
<header class="sz-mast"><strong>pr<span>0</span>tect</strong> <span>Offline planner</span>
<button type="button" id="colorMode">Light theme</button></header>
<main id="workspacePage"></main>
<noscript>Enable JavaScript to calculate your VM test plan locally.</noscript>
<script nonce="{nonce}">
'use strict';
{asset('sizing.js')}
sizingWizard(document.getElementById('workspacePage'), null).open();
document.getElementById('colorMode').onclick = function () {{
 const theme = document.documentElement.dataset;
 theme.theme = theme.theme === 'dark' ? 'light' : 'dark';
 this.textContent = theme.theme === 'dark' ? 'Light theme' : 'Dark theme';
}};
</script></body></html>""".encode()
