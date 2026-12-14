"""Persist only the synthetic wizard configuration, never sessions or trust material."""
import json
import os
import tempfile

from . import dependencies
from .profile import Invalid, _shape, _unique


def save(services, path):
    inv = services.base.inventory
    rows = []
    links = dependencies.read(inv)
    for key, report in services.records.items():
        profile = inv.show(key)['profile']
        fields = {field: profile[field] for field in ('service', 'hostname', 'owner', 'product')}
        fields.update(build=profile['observations'][0]['build'], path=report['path'])
        watch = services.watches.get(key)
        rows.append(dict(fields=fields, enabled=key in services.active,
                         seconds=watch.interval if watch else 0, requires=links.get(key, [])))
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = os.path.join(tmp, 'services.json')
        with open(pending, 'x', encoding='utf-8') as out:
            os.fchmod(out.fileno(), 0o600)
            json.dump(dict(version=1, services=rows), out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(pending, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


async def restore(services, path):
    if path.is_symlink():
        raise Invalid('Refusing a linked service plan.')
    if not path.exists():
        return
    try:
        with path.open('rb') as stream:
            raw = stream.read(131073)
        if len(raw) > 131072:
            raise Invalid('Service plan too large.')
        doc = json.loads(raw, object_pairs_hook=_unique)
        _shape(doc, {'version', 'services'})
        rows = doc['services']
        if type(doc['version']) is not int or doc['version'] != 1 or not isinstance(rows, list) or len(rows)>8:
            raise Invalid('Invalid service plan.')
        for row in rows:
            _shape(row, {'fields', 'enabled', 'seconds', 'requires'})
            seconds = services.interval(row['seconds'])
            if type(row['enabled']) is not bool or (seconds and not row['enabled']):
                raise Invalid('Invalid service state.')
            # Fresh temporary origin, fresh certificate, fresh tests on every boot.
            result = await services.action('test', row['fields'])
            key = result['service']
            if row['enabled']:
                await services.action('save', dict(ticket=result['ticket'], seconds=seconds))
                if key not in services.active or (seconds and key not in services.watches):
                    raise Invalid('Could not restore a monitor.')
            else:
                services.records[key] = services.wizard.save(result['ticket'])
        for row in rows:
            await services.action('dependencies', dict(service=row['fields']['service'], requires=row['requires']))
    except BaseException:
        await services.close()
        raise
