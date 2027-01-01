#!/usr/bin/env python3
"""Build a read-only local snapshot from NVD's checked annual feed and CISA KEV."""
import hashlib
import json
import pathlib
import re
import sqlite3
import sys
import feed
root=pathlib.Path(sys.argv[1])
db=root/'threat.db'
if db.exists():
    raise SystemExit('Refusing to reuse an existing output database')
nvd=feed.sync(db,[2026],root)
raw=(root/'kev.json').read_bytes()
if len(raw)>8*1024*1024: raise ValueError('Oversize KEV')
kev=json.loads(raw)
rows=kev['vulnerabilities']
if len(rows)!=kev['count'] or not isinstance(kev['dateReleased'],str):
    raise ValueError('Incomplete KEV')
with sqlite3.connect(db) as conn:
    conn.execute('CREATE TABLE kev(id TEXT PRIMARY KEY, record TEXT NOT NULL)')
    for row in rows:
        if not feed.ID.fullmatch(row['cveID']):
            raise ValueError('Invalid KEV ID')
        conn.execute('INSERT INTO kev VALUES(?,?)',(row['cveID'],json.dumps(row)))
    revision=conn.execute('SELECT digest,modified FROM revisions WHERE year=2026').fetchone()
    assert conn.execute('PRAGMA quick_check').fetchone()==('ok',)
meta={'nvdYear':2026,'nvdCount':nvd,'nvdSHA256':revision[0],
      'nvdModified':json.loads(json.dumps(dict(line.split(':',1) for line in (root/'2026.meta').read_text().splitlines())))['lastModifiedDate'],
      'kevCount':len(rows),'kevReleased':kev['dateReleased'],
      'kevSHA256':hashlib.sha256(raw).hexdigest(),
      'databaseSHA256':hashlib.file_digest(db.open('rb'),'sha256').hexdigest()}
(root/'threat.json').write_text(json.dumps(meta,indent=2)+'\n')
print(meta)
