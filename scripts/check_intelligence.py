"""Read-only verification of an already synchronized development feed directory."""
import json
import sys
from pathlib import Path
from pr0tect import intel_feeds as feeds, patches


def report(folder):
    feeds.verify_db(folder)
    with feeds.connect(folder/'feeds.sqlite') as db:
        rejected = db.execute("""SELECT count(*) FROM records
            WHERE source='cve' AND json_extract(data,'$.status')='REJECTED'""").fetchone()[0]
        history = db.execute('SELECT count(*) FROM revisions').fetchone()[0]
    pack = patches.load_pack()
    return dict(sources=feeds.inspect_db(folder), rejected_cves=rejected, revisions=history,
                integrity='quick_check and counts passed',
                linked_sources_for_CVE_2024_23897=sorted({r['source'] for r in
                    feeds.detail(folder,'cve','CVE-2024-23897')}),
                controls={rule['name']:patches.isolated(rule) for rule in pack['rules']})


if __name__ == '__main__':
    print(json.dumps(report(Path(sys.argv[1])), sort_keys=True, indent=2))
