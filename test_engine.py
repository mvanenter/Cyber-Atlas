import unittest,tempfile,datetime,json,os
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
import engine,server
class EngineTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'test.sqlite3';self.db=engine.open_db(self.path)
 def tearDown(self):self.db.close();self.tmp.cleanup()
 def raw(self,i,name='Fixture',day='2026-12-10',state='published'):
  return {'id':f'INC-{i}','state':state,'victim':{'name':name,'countries':['NZ'],'sectors':['retail-trade']},'classification':{'confidence':'confirmed','responseStatus':'contained'},'severity':{'level':'medium','score':5},'dates':{'disclosed':day}}
 def test_checkpoint_resume_and_tombstone(self):
  calls=[]
  def get(url):
   calls.append(url)
   if '/incidents?' in url:return {'items':[self.raw(1)]}
   if '1970' in url:return {'items':[self.raw(1),self.raw(2)],'next':'2026-01-01T00:00:00Z','more':True}
   raise OSError('interrupted')
  with patch('engine.time.sleep'):
   with self.assertRaises(OSError):engine.load_incidents(self.db,get,server.normalize)
  self.assertEqual(engine.meta(self.db,'cursor'),'2026-01-01T00:00:00Z');self.assertEqual(len(engine.read_rows(self.db,'incident')),2)
  def resume(url):
   self.assertIn('changes?',url);return {'items':[self.raw(1,state='withdrawn'),self.raw(2),self.raw(3)],'next':'2026-12-10T00:00:00Z','more':False}
  engine.load_incidents(self.db,resume,server.normalize);engine.load_incidents(self.db,resume,server.normalize)
  self.assertEqual({r['id'] for r in engine.read_rows(self.db,'incident')},{'INC-2','INC-3'});self.assertTrue(engine.meta(self.db,'archive_complete'))
 def test_claim_is_not_incident_and_cross_match(self):
  with self.db:engine.upsert(self.db,'Incident Details','incident',server.normalize(self.raw(1,'Example Co')))
  engine.load_claims(self.db,lambda u:[{'victim':'Example Co','group':'FixtureGroup','country':'NZ','discovered':'2026-12-11','activity':'Retail'}]);engine.load_claims(self.db,lambda u:[{'victim':'Example Co','group':'FixtureGroup','country':'NZ','discovered':'2026-12-11','activity':'Retail'}]);snap=engine.snapshot(self.path,[])
  self.assertEqual(snap['db_records'],1);self.assertEqual(snap['claim_count'],1);c=snap['claims'][0];self.assertEqual(c['possible_matches'],['INC-1']);self.assertEqual(c['confidence'],'Claimed');self.assertIsNone(c['score']);self.assertEqual(c['status'],'Unknown')
 def test_failure_retains_cache(self):
  engine.load_kev(self.db,lambda u:{'vulnerabilities':[{'cveID':'CVE-2026-0000','vulnerabilityName':'Fixture','dateAdded':'2026-12-10','requiredAction':'Apply update'}]})
  def fail(db):raise OSError()
  engine.run_source(self.path,'CISA KEV',fail);snap=engine.snapshot(self.path,[]);self.assertEqual(snap['advisory_count'],1);self.assertEqual(snap['feeds'][2]['status'],'stale');self.assertEqual(snap['db_records'],0)
 def test_scale(self):
  # Synthetic fixtures are test-only; no test entries shipped in data or demo.
  with self.db:
   for i in range(55000):engine.upsert(self.db,'Incident Details','incident',server.normalize(self.raw(i)))
   engine.upsert(self.db,'Incident Details','incident',server.normalize(self.raw(0,'Updated fixture')))
  snap=engine.snapshot(self.path,[]);self.assertEqual(snap['db_records'],55000);self.assertFalse(snap['is_preview']);self.assertEqual(len(snap['incidents']),55000)
 def test_empty_preview_not_counted(self):
  snap=engine.snapshot(self.path,server.SEED);self.assertEqual(snap['db_records'],0);self.assertTrue(snap['is_preview']);self.assertEqual(len(snap['incidents']),7)
if __name__=='__main__':unittest.main()
