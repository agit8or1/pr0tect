"""Synthetic operators. Advance the authenticator clock instead of sleeping in tests."""
import secrets
from contextlib import contextmanager
from unittest.mock import patch

from pr0tect.access import Login, totp
from pr0tect.store import digest, initialize, open_inventory


class Account:
    def __init__(self, path, tenant='atlas', *, upgrade=False):
        self.path = path
        self.tenant = tenant
        self.seed = secrets.token_bytes(20)
        self.password = secrets.token_hex(20)
        self.step = 51_000_000
        with self.credentials() as login:
            initialize(path, tenant, login, self.seed, upgrade=upgrade)

    @contextmanager
    def credentials(self):
        self.step += 1
        with patch('pr0tect.access._now', return_value=self.step * 30):
            yield Login(self.tenant, 'operator', self.password, totp(self.seed, self.step))

    @contextmanager
    def open(self):
        with self.credentials() as login:
            connection = open_inventory(self.path, login)
            inventory = connection.__enter__()
        try:
            yield inventory
        finally:
            connection.__exit__(None, None, None)


def save(inventory, data, expected=0, reason='Reviewed synthetic profile'):
    return inventory.apply(data, expected, reason, approved=digest(data))
