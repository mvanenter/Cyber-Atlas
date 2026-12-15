import datetime as dt, json, tempfile, unittest
from pathlib import Path
from contextlib import closing
import atlas5, engine, telemetry
class V5Tests(unittest.TestCase):
 def test_hourly_samples_and_failure(self):
  with tempfile.TemporaryDirectory() as t:
   db=Path(t)/'test.sqlite3'; p={'pairs':[{'originCountryAlpha2':'NZ','targetCountryAlpha2':'AU','value':3.2}]}
   telemetry.run_source(db,'layer7',lambda:p);telemetry.run_source(db,'layer7',lambda:p)
   def fail():raise OSError()
   telemetry.run_source(db,'layer7',fail)
   h=atlas5.history(db);self.assertEqual(len(h['layer7']),1);self.assertEqual(h['layer7'][0]['pairs'],p['pairs']);self.assertEqual(h['layer3'],[])
 def test_months(self):
  self.assertEqual(list(atlas5.month_list('2024-11','2025-02')),['2024-11','2024-12','2025-01','2025-02'])
  with self.assertRaises(ValueError):list(atlas5.month_list('2025-03','2025-02'))
 def test_import_dedupe(self):
  with tempfile.TemporaryDirectory() as t,closing(engine.open_db(Path(t)/'test.sqlite3')) as db:
   payload={'victims':[{'victim':'Fixture','group':'Fixture','country':'NZ','discovered':'2025-02-02'},{'victim':'Wrong month','discovered':'2025-03-01'}]}
   for _ in range(2):self.assertEqual(atlas5.import_claim_month(db,'2025-02',lambda url:payload),(2,1,1))
   self.assertEqual(len(engine.read_rows(db,'claim')),1);self.assertFalse(engine.meta(db,'rw_month:2025-02')['complete'])
 def test_recovery_notes(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'notes.json'; self.assertEqual(atlas5.recovery_notes(p),[]);p.write_text(json.dumps([{'id':'INC-TEST','date':'2025-01-01','status':'contained','note':'Fixture','url':'https://example.com/statement'},{'id':'INC-TEST','date':'2025-01-01','status':'resolved','note':'Fixture','url':'javascript:alert(1)'}]));self.assertEqual(len(atlas5.recovery_notes(p)),1)
if __name__=='__main__':unittest.main()
