import json, tempfile, unittest
from pathlib import Path
import engine_gateway as eg

class EngineTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.old=eg.DB_PATH
  eg.DB_PATH=Path(tempfile.mkdtemp())/'test.db'
  eg.STORE=eg.Store()
  cls.s=eg.STORE
 def test_ingest_and_evidence(self):
  out=self.s.ingest({'source':'unit-test','host':'node-1','category':'identity','action':'authentication_failure'})
  self.assertTrue(out['accepted']); self.assertTrue(out['event_hash'])
  self.assertGreaterEqual(self.s.overview()['evidence_records'],1)
 def test_auth_burst_detection(self):
  self.s.db.execute('DELETE FROM telemetry'); self.s.db.commit()
  results=[]
  for _ in range(5): results=self.s.ingest({'source':'unit-test','host':'burst-node','category':'identity','action':'authentication_failure'})['detections']
  self.assertTrue(any(x['rule_id']=='AUTH-BURST-01' for x in results))
  again=self.s.ingest({'source':'unit-test','host':'burst-node','category':'identity','action':'authentication_failure'})['detections']
  self.assertFalse(any(x['rule_id']=='AUTH-BURST-01' for x in again))
 def test_evidence_chain_verifies(self):
  self.s.record_evidence('unit-test','subject',{'ok':True})
  result=self.s.verify_ledger()
  self.assertTrue(result['valid'])
  self.assertGreaterEqual(result['checked'],1)
 def test_engine_registry_has_native_custom_engines(self):
  ids={x['id'] for x in self.s.engines()}
  self.assertTrue({'eventweave','xre','drift','ledger','signalmesh','otlp'}.issubset(ids))

if __name__=='__main__': unittest.main()
