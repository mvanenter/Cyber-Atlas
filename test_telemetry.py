import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import telemetry
class TelemetryTests(unittest.TestCase):
 def fixture(self,rows):return {'success':True,'result':{'top_0':rows,'meta':{'normalization':'PERCENTAGE','dateRange':[{'startTime':'2026-12-14T00:00:00Z','endTime':'2026-12-15T00:00:00Z'}],'lastUpdated':'2026-12-15T00:00:00Z'}}}
 def test_cloudflare_valid_pairs(self):
  data=self.fixture([{'originCountryAlpha2':'US','targetCountryAlpha2':'NZ','value':'12.3'},{'originCountryAlpha2':'AU','value':'6.1'},{'originCountryAlpha2':'US','targetCountryAlpha2':'FR','value':'NaN'},{'originCountryAlpha2':'GB','targetCountryAlpha2':'GB','value':'4'}]);r=telemetry.cloudflare(lambda url,token:data,'layer7','fixture-not-real');self.assertEqual(r['returned'],4);self.assertEqual(r['unmapped'],2);self.assertEqual(len(r['pairs']),2);self.assertEqual(r['pairs'][0]['value'],12.3);self.assertEqual(r['window'][0]['endTime'],'2026-12-15T00:00:00Z')
 def test_nonpercentage_rejected(self):
  d=self.fixture([]);d['result']['meta']['normalization']='RAW_VALUES'
  with self.assertRaises(ValueError):telemetry.cloudflare(lambda *args:d,'layer3','fixture')
 def test_dshield(self):
  xml='<dailysummary><daily><date>2026-12-14</date><sources>10</sources><targets>2</targets><reports>1,000</reports></daily></dailysummary>';r=telemetry.parse_dshield(xml);self.assertEqual(r['days'][0]['reports'],1000);self.assertEqual(r['days'][0]['targets'],2)
  with self.assertRaises(ValueError):telemetry.parse_dshield('<dailysummary/>')
 def test_stale_persistence(self):
  with tempfile.TemporaryDirectory() as t:
   db=Path(t)/'test.sqlite3';result=telemetry.run_source(db,'layer7',lambda:dict(pairs=[{'originCountryAlpha2':'AU','targetCountryAlpha2':'NZ','value':7}],unmapped=0));self.assertEqual(result['status'],'connected')
   def fail():raise OSError('fixture error')
   telemetry.run_source(db,'layer7',fail);s=telemetry.snapshot(db)['layer7'];self.assertEqual(s['status'],'stale');self.assertEqual(s['fetched'],result['fetched']);self.assertEqual(s['pairs'],result['pairs']);telemetry.run_source(db,'dshield',fail);self.assertEqual(telemetry.snapshot(db)['dshield']['status'],'unavailable')
 def test_missing_token(self):
  with tempfile.TemporaryDirectory() as t,patch.dict('os.environ',{'CLOUDFLARE_API_TOKEN':''}),patch('telemetry.dshield',return_value={'days':[]}):
   db=Path(t)/'test.sqlite3';telemetry.refresh(db,lambda *args:self.fail('Unexpected network call'));s=telemetry.snapshot(db);self.assertEqual(s['layer3']['status'],'not configured');self.assertEqual(s['layer7']['status'],'not configured');self.assertEqual(s['dshield']['status'],'connected')
if __name__=='__main__':unittest.main()
