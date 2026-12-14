"""Run the dashboard from the application package alone, outside the checkout."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class Standalone(unittest.TestCase):
    def test_dashboard_without_companion_apps(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(Path(__file__).resolve().parents[1]/'pr0tect',root/'pr0tect',
                        ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copytree(Path(__file__).resolve().parents[1]/"examples",root/"examples")
        code = """
import sys, runpy
sys.path.insert(0,'.')
class StandaloneOnly:
    def find_spec(self, fullname, path, target=None):
        if fullname.split('.')[0].lower() in {'clientst0r','rem0te','opnmgr','m0nitor',
                                              'agit8or_connect','django','psa'}:
            raise AssertionError(fullname)
sys.meta_path.insert(0,StandaloneOnly())
def local(event, args):
    local_hosts = ('127.0.0.1','::1','localhost')
    if event=='socket.getaddrinfo' and args[0] not in local_hosts:
        raise AssertionError(event)
    if event=='socket.connect' and args[1][0] not in local_hosts:
        raise AssertionError(event)
sys.addaudithook(local)
sys.argv = ['pr0tect','dashboard','--export','dashboard.html']
runpy.run_module('pr0tect',run_name='__main__')
"""
        subprocess.run([sys.executable,'-E','-c',code],cwd=root,check=True,timeout=30,
                       stdout=subprocess.DEVNULL)
        self.assertIn('pr0tect',(root/'dashboard.html').read_text().lower())
