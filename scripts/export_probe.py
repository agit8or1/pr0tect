"""Read one trusted, offline m0nitor SQLite snapshot. Never export targets or detail."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from pr0tect.network_report import require, validate
from pr0tect.profile import identifier
from pr0tect.store import utcnow


def project(db,tenant,service,site,probe):
    info = db.execute('SELECT kind,role,interval_s FROM probes WHERE id=? AND site=? AND enabled=1',
                      (probe,site)).fetchall()
    require(len(info)==1)
    kind,role,interval = info[0]
    cursor = db.execute('SELECT ts,ok,loss,rtt_ms,jitter_ms FROM probe_results WHERE probe_id=? '
                        'ORDER BY ts DESC LIMIT 512',(probe,))
    fields = [column[0] for column in cursor.description]
    samples = [dict(zip(fields,row)) for row in cursor]
    packet = dict(tenant=identifier(tenant),service=service,site=site,probe_id=probe,kind=kind,
                  role=role,interval_s=interval,samples=samples[::-1])
    validate(packet,tenant,service,site,probe,utcnow().timestamp())
    return packet


def export(snapshot,out,tenant,service,site,probe):
    require(snapshot.is_file() and not snapshot.is_symlink())
    with closing(sqlite3.connect(snapshot.absolute().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        packet = project(db,tenant,service,site,probe)
    raw = json.dumps(packet,allow_nan=False,separators=(',',':')).encode()
    require(len(raw)<=131072)
    with os.fdopen(os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:
        stream.write(raw)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('tenant')
    parser.add_argument('service')
    parser.add_argument('site')
    parser.add_argument('probe',type=int)
    export(**vars(parser.parse_args()))
