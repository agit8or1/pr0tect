"""Read-only GitHub discovery against actual packaged versions in a temporary home."""
import argparse
import json
from pathlib import Path
import tempfile

from check_published_update import package, verify_installers
from pr0tect import software as sw


def probe(previous):
    tips={branch:sw.git_tip(branch) for branch in ('main','development')}
    targets={}
    for tip in (*tips.values(),previous):
        sw.require(len(tip)==40 and all(x in '0123456789abcdef' for x in tip))
        data=json.loads(sw.download(sw.MANIFEST.format(tip),256*1024))
        sw.require(data['project']==sw.PROJECT and data['schema']=='pr0tect-reviewed-build-v1')
        targets[tip]=sw.identity(data)
    verify_installers(tips['development'],targets[tips['development']])
    rows=[]
    for branch,tip,decision in [('main',tips['main'],'current'),('development',previous,'review'),
                                ('development',tips['development'],'current')]:
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            release=package(root,targets[tip])
            updater=sw.Software(release)
            updater.browser=True
            updater.trust_path=root/'release-trust.json'
            sw.require(updater.status()['channel']==branch)
            result=updater.check('check')
            sw.require(result['state']==decision)
            if decision=='review':
                sw.require(result['operation']=='install' and sw.identity(result)==targets[tips[branch]])
            rows.append(dict(version=sw.version_of(release),revision=targets[tip]['revision'],
                             channel=branch,decision=decision,offered=result.get('revision')))
    sw.require(all(sw.git_tip(k)==v for k,v in tips.items()))
    return dict(heads=tips,checks=rows,installer_pins='verified')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('previous_development_tip')
    print(json.dumps(probe(parser.parse_args().previous_development_tip),indent=2))
