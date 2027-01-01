"""Local management alerts. Keep open conditions separate from bounded history."""
import time
import storage


class Incidents:
    def __init__(self, path=None):
        self.active = {}
        self.path = path
        self.history = storage.read_history(path) if path else []
        self.serial = max((item["id"] for item in self.history),default=0)
        self.persistence_error = False
        self.last_ids = None

    def event(self, message, level='info'):
        self.serial += 1
        item = dict(id=self.serial, at=int(time.time()), level=level, message=message[:500], ack=None)
        self.history = [item] + self.history[:63]
        self.save()
        return item

    def save(self):
        if self.path:
            try:
                storage.write_history(self.path,self.history)
                self.persistence_error=False
            except (OSError,ValueError):
                self.persistence_error=True

    def acknowledge(self, number, actor):
        for item in [*self.active.values(), *self.history]:
            if type(number) is int and item['id'] == number and item['level'] != 'info' and not item['ack']:
                item['ack'] = actor
                self.event(f'{actor} acknowledged incident #{number}')
                return
        raise ValueError('Incident unavailable or already acknowledged')

    def sample(self, s, threshold):
        current = {}
        c, health = s['config'], s['health']
        if c:
            if not s['forward']:
                current['forward'] = 'IPv4 forwarding is off'
            if s['edge'].get('lease') == 0:
                current['lease'] = 'WAN DHCP lease lost'
            if not health and (c.get('backups') or c.get('advanced', {}).get('probes')):
                current['monitor'] = 'Gateway monitor unavailable'
            if health:
                if health['active'] is None:
                    current['default'] = 'No eligible default route'
                for i, sample in enumerate(health['samples']):
                    if sample <= -3:
                        current['path' + str(i)] = ('Preferred WAN' if i == 0 else f'Backup {i}') + ' probe failed'
            for nic in s['nics']:
                if nic['name'] in (c['wan'], c['lan']) and nic['state'] == 'down':
                    current[nic['name']] = 'Link down on ' + nic['name']
        for key, message in [('services', 'A LAN service stopped'), ('inspection', 'Inspection stopped')]:
            if s[key]['state'] == 'Stopped':
                current[key] = message
        mem = {line.split(':')[0]: int(line.split()[1]) for line in s['mem']}
        usage = None
        if mem.get('MemTotal') and 'MemAvailable' in mem:
            usage = 100 - 100 * mem['MemAvailable'] // mem['MemTotal']
            if usage >= threshold:
                current['ram'] = f'Memory usage reached {threshold}%'
        for key in list(self.active):
            if key not in current:
                item = self.active.pop(key)
                item['resolved'] = True
                self.event('Cleared · ' + item['message'])
        for key, message in current.items():
            if key not in self.active:
                self.active[key] = self.event(message, 'warning' if key == 'ram' else 'critical')
        sightings = s['inspection'].get('alerts', [])
        if sightings and sightings[-1] != self.last_ids:
            self.last_ids = sightings[-1]
            self.event('Suricata · ' + sightings[-1][-1], 'warning')
        return dict(open=list(self.active.values()), history=self.history, memory=usage,persistenceError=self.persistence_error)
