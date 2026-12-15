import unittest
from unittest.mock import patch
import server
class Tests(unittest.TestCase):
 def test_normalize_irf(self):
  record={'id':'INC-TEST','victim':{'name':'Fixture','countries':['NZ','AU'],'sectors':['retail-trade']},'classification':{'impact':'data-theft','responseStatus':'contained','confidence':'confirmed'},'severity':{'score':5.2,'level':'medium'},'dates':{'disclosed':'2026-12-10'},'impact':{'peopleAffected':10}}
  n=server.normalize(record);self.assertEqual(n['countries'],['NZ','AU']);self.assertEqual(n['severity'],'Medium');self.assertEqual(n['status'],'Contained');self.assertEqual(n['people'],10);self.assertEqual(n['city'],'');self.assertEqual(n['score'],5.2)
 def test_unknowns(self):
  n=server.normalize({'id':'INC-TEST'});self.assertIsNone(n['score']);self.assertEqual(n['status'],'Unknown');self.assertEqual(n['countries'],[])
 def test_envelope(self):self.assertEqual(server.items({'items':[1,2]}),[1,2])
 def test_seed(self):
  self.assertEqual(len(server.SEED),7);self.assertEqual(len({x['id'] for x in server.SEED}),7);self.assertTrue(all(x['url'].startswith('https://www.incidentdetails.com/') for x in server.SEED))
if __name__=='__main__':unittest.main()
