"""Include the disposable Linux acceptance exercises in normal test discovery."""
import sys


def load_tests(loader, tests, pattern):
    if sys.platform.startswith('linux'):
        from gateway_lab import GatewayAcceptance
        from inventory_lab import InventoryAcceptance
        for case in (InventoryAcceptance, GatewayAcceptance):
            tests.addTests(loader.loadTestsFromTestCase(case))
    return tests
