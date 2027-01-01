import sqlite3
import tempfile
import unittest
from pathlib import Path
import geoip_reference as g

class GeoIP(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.db=self.root/'geo.db'
        self.edition='GeoLite2-Country'
        self.loc=self.root/(self.edition+'-Locations-en.csv')
        self.v4=self.root/(self.edition+'-Blocks-IPv4.csv')
        self.v6=self.root/(self.edition+'-Blocks-IPv6.csv')
        self.loc.write_text('geoname_id,country_iso_code\n123,US\n456,CA\n789,\n')
        self.v4.write_text('network,geoname_id,registered_country_geoname_id\n8.8.8.0/24,123,456\n9.9.9.0/24,,123\n')
        self.v6.write_text('network,geoname_id,registered_country_geoname_id\n2001:4860::/32,456,123\n')
    def load(self,date='2026-12-15'):
        return g.import_db(self.db,self.root,self.edition,date)
    def test_lookup(self):
        meta=self.load()
        self.assertEqual(meta['counts'],{'4':2,'6':1})
        self.assertEqual(g.status(self.db),meta)
        self.assertEqual(g.lookup(self.db,'8.8.8.8')['located'],'US')
        self.assertEqual(g.lookup(self.db,'8.8.8.8')['registered'],'CA')
        self.assertEqual(g.lookup(self.db,'2001:4860::abcd')['located'],'CA')
        for address in ('10.0.0.1','224.0.0.1','8.8.9.0','9.9.9.9','2001:4861::'):
            self.assertEqual(g.lookup(self.db,address)['state'],'Unknown')
        self.assertEqual(g.lookup(self.db,'9.9.9.9')['registered'],'US')
    def test_rollback(self):
        self.load(); before=self.db.read_bytes()
        with self.v4.open('a') as f:f.write('8.8.8.0/25,456,123\n')
        for date in ('2026-12-16','2026-12-14','2026-12-15'):
            with self.assertRaises((ValueError,sqlite3.IntegrityError)):self.load(date)
            self.assertEqual(self.db.read_bytes(),before)
    def test_invalid_location(self):
        self.v4.write_text('network,geoname_id,registered_country_geoname_id\n8.8.8.0/24,999,456\n')
        with self.assertRaises(ValueError):self.load()
        self.assertFalse(self.db.exists())

if __name__=='__main__':unittest.main()
