"""Stage a committed candidate with the previous updater in a disposable local directory.

Use only with trusted local revisions. No launcher is executed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from pr0tect import software

ROOT = Path(__file__).resolve().parents[1]


def archive(revision):
    software.require(re.fullmatch('[a-f0-9]{40}', revision))
    return subprocess.check_output(['git', 'archive', '--format=zip',
        '--prefix=pr0tect-' + revision + '/', revision, 'pr0tect', 'requirements.txt', 'examples'], cwd=ROOT)


def manifest(tip):
    software.require(re.fullmatch('[a-f0-9]{40}', tip))
    return software.identity(json.loads(subprocess.check_output(
        ['git', 'show', tip + ':docs/build-subject.json'], cwd=ROOT)))


def stage(before, after):
    old, new = manifest(before), manifest(after)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        prior = root / 'previous'
        software.unpack(archive(old['revision']), old['revision'], prior / 'app')
        software.require(software.table(prior / 'app') == old['package_sha256'])
        (prior / 'build.json').write_text(json.dumps(old))
        (prior / 'run').write_text('#!/bin/sh\nexit 1\n')
        (prior / 'env').symlink_to(sys.prefix)
        (root / 'start').symlink_to(prior / 'run')
        (root / 'candidate.zip').write_bytes(archive(new['revision']))
        (root / 'candidate.json').write_text(json.dumps(new))
        subprocess.run([sys.executable, '-EsB', '-c', STAGE], cwd=prior / 'app',
                       env=dict(os.environ, HOME=directory, PR0TECT_SYSTEMD='1'),
                       timeout=180, check=True)


STAGE = """
from pathlib import Path
import json, time
from pr0tect import software as sw
root = Path.home()
updater = sw.Software(root / 'previous')
updater.browser = True
updater.trust_path = root / 'release-trust.json'
target = json.loads((root / 'candidate.json').read_text())
def local(url, limit):
    sw.require(url == sw.ARCHIVE + target['revision'])
    return (root / 'candidate.zip').read_bytes()
sw.download = local
updater.review = ('install', target, 'local', time.monotonic()+180, None, None)
result = updater.select('install', b'local')
trial = (root / 'start').resolve()
sw.require(result['state'] == 'restart' and trial.name == 'trial' and trial.parent.parent == root)
sw.require(sw.identity(sw.metadata(trial.parent)) == target)
print(sw.version_of(updater.release), 'staged', sw.version_of(trial.parent), target['revision'])
"""

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('previous_tip')
    parser.add_argument('candidate_tip')
    args = parser.parse_args()
    stage(args.previous_tip, args.candidate_tip)
