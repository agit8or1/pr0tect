"""Manage a single tenant's offline lab inventory."""
import argparse
import json
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from .profile import MAX_BYTES, Invalid
from .report import save_report
from .store import initialize, open_inventory, stamp, utcnow


def demo():
    """Use the real write and read paths in a disposable workspace."""
    now = utcnow()
    base = json.loads((Path(__file__).resolve().parents[1] / 'examples/atlas.json')
                      .read_text(encoding='utf-8'))
    base['reviewed_on'] = now.date().isoformat()
    obs = base['observations'][0]
    obs['observed_at'] = stamp(now - timedelta(days=1))
    direct = dict(base['listeners'][1], via='direct', check='Owner verified direct lab access')
    profiles = [
        dict(base, listeners=[base['listeners'][0], direct],
             observations=[obs, dict(obs, source='config', build='demo-2')]),
        dict(base, service='orders', hostname='orders.atlas.example', product='Nginx',
             upstream='https://api.atlas.example', listeners=[
                 dict(base['listeners'][0], host='orders.atlas.example')],
             observations=[dict(obs, instance='api-01', product='Nginx',
                                observed_at=stamp(now - timedelta(days=10)))]),
        dict(tenant='atlas', service='preview', hostname='preview.atlas.example',
             product='Apache', listeners=[dict(scope='private', host='preview.atlas.example',
                                               port=443, via='unknown')]),
        dict(base, service='support', hostname='support.atlas.example',
             upstream='https://help.atlas.example', listeners=[
                 dict(base['listeners'][0], host='support.atlas.example')],
             observations=[dict(obs, instance='web-02')]),
    ]
    with TemporaryDirectory() as folder:
        state = Path(folder) / 'lab'
        initialize(state, 'atlas')
        with open_inventory(state) as inventory:
            for profile in profiles:
                inventory.apply(json.dumps(profile).encode(), 0, 'Initial fictional lab review')
            snapshot = inventory.snapshot()
            for item in snapshot['services']:
                item['author'] = 'Lab operator'
            return snapshot


def arguments(argv):
    parser = argparse.ArgumentParser(prog='python3 -m pr0tect', description=__doc__, allow_abbrev=False)
    parser.add_argument('--state', type=Path, default=Path('.pr0tect'),
                        help='private tenant directory (default: .pr0tect)')
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init', help='create a new private tenant directory')
    init.add_argument('tenant')
    apply = commands.add_parser('apply', help='save a complete service snapshot')
    apply.add_argument('profile', type=Path)
    apply.add_argument('--expect', required=True, type=int, help='current revision, or 0 to create')
    apply.add_argument('--reason', required=True)
    commands.add_parser('list', help='list current services and review findings')
    show = commands.add_parser('show', help='read one service revision')
    show.add_argument('service')
    show.add_argument('--revision', type=int)
    history = commands.add_parser('history', help='show the change log for one service')
    history.add_argument('service')
    report = commands.add_parser('report', help='write an offline HTML snapshot')
    report.add_argument('output', type=Path)
    sample = commands.add_parser('demo', help='generate a fictional HTML report without saving state')
    sample.add_argument('output', type=Path, nargs='?', default=Path('pr0tect-demo.html'))
    return parser.parse_args(argv)


def run(args):
    if args.command == 'init':
        initialize(args.state, args.tenant)
        return {'tenant': args.tenant, 'state': str(args.state)}
    if args.command == 'demo':
        save_report(args.output, demo(), demo=True)
        return {'report': str(args.output.absolute())}
    with open_inventory(args.state) as inventory:
        if args.command == 'apply':
            with args.profile.open('rb') as stream:
                return inventory.apply(stream.read(MAX_BYTES + 1), args.expect, args.reason)
        if args.command == 'show':
            return inventory.show(args.service, args.revision)
        if args.command == 'history':
            return inventory.history(args.service)
        if args.command == 'list':
            return inventory.snapshot()
        if args.command == 'report':
            save_report(args.output, inventory.snapshot())
            return {'tenant': inventory.tenant, 'report': str(args.output.absolute())}


def main(argv=None):
    try:
        print(json.dumps(run(arguments(argv)), indent=2))
        return 0
    except Invalid as error:
        message = str(error)
    except FileExistsError:
        message = 'Destination exists. Choose a new directory or output file.'
    except FileNotFoundError:
        message = 'File or workspace missing. Check paths and run init for a new tenant.'
    except (OSError, sqlite3.Error, KeyError, ValueError):
        message = 'Operation failed. Check permissions, storage, operator identity and database.'
    print(f'pr0tect: {message}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
