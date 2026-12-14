from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from export_probe import export
from pr0tect.network_report import validate
from pr0tect.profile import Invalid
from pr0tect.store import utcnow


def fixture(path,now,quality=None):
    with closing(sqlite3.connect(path)) as db,db:
        db.executescript("""
        CREATE TABLE probes(id INTEGER PRIMARY KEY, site TEXT, kind TEXT, role TEXT, interval_s INTEGER,
                            enabled INTEGER,target TEXT);
        INSERT INTO probes VALUES(4,'branch','tcp','gateway',30,1,'private.target'),
                                 (5,'other','dns','service',60,1,'foreign.target');
        CREATE TABLE probe_results(probe_id INTEGER,ts REAL,ok INTEGER,rtt_ms REAL,loss REAL,
                                   jitter_ms REAL,detail TEXT);
        """)
        for offset,values in [(-95,[2,4]),(-65,[None,None]),(-35,[4,None]),(-5,[2,2])]:
            if quality:
                quality.store(db,quality.summarize(4,values,{'raw':'sensitive'},ts=now+offset))
            else:
                got = [n for n in values if n is not None]
                db.execute('INSERT INTO probe_results VALUES(?,?,?,?,?,?,?)',
                           (4,now+offset,int(bool(got)),sum(got)/len(got) if got else None,
                            1-len(got)/2,abs(got[0]-got[1]) if len(got)==2 else None,'sensitive'))
        db.execute('INSERT INTO probe_results VALUES(5,?,1,999,0,NULL,?)',(now,'foreign'))


class Projection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.snapshot = Path(temp.name)/'snapshot'
        self.out = Path(temp.name)/'samples'
        self.now = utcnow().timestamp()
        fixture(self.snapshot,self.now)
        export(self.snapshot,self.out,'atlas','billing','branch',4)
        self.packet = json.loads(self.out.read_bytes())

    def test_bounds(self):
        self.assertEqual(len(self.packet['samples']),4)
        self.assertEqual(self.out.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            export(self.snapshot,self.out,'atlas','billing','branch',4)
        with self.assertRaises(Invalid):
            export(self.snapshot,self.out,'atlas','billing','other',4)
        for marker in ('sensitive','foreign','target','detail'):
            self.assertNotIn(marker,self.out.read_text())

    def test_reject(self):
        for change in (dict(service='other'),dict(site='wrong'),dict(tenant='harbor'),dict(probe_id=True),
                       dict(samples=self.packet['samples']*2),dict(target='unexpected')):
            with self.assertRaises(Invalid):
                validate(dict(self.packet,**change),'atlas','billing','branch',4,self.now)
        for change in (dict(ts=self.now+1),dict(loss=float('nan')),dict(ok=True),dict(detail='raw')):
            with self.assertRaises(Invalid):
                validate(dict(self.packet,samples=[dict(self.packet['samples'][0],**change)]),
                         'atlas','billing','branch',4,self.now)
