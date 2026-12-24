import importlib.util, unittest
from pathlib import Path
P=Path(__file__).parents[1]/'check.py'
s=importlib.util.spec_from_file_location('check',P); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
class TestChecker(unittest.TestCase):
 def test_secret_detected(self):
  f=m.analyze({'nodes':[{'name':'HTTP','type':'n8n-nodes-base.httpRequest','parameters':{'header':'api_key = abcdefghijklmnop'}}]})
  self.assertIn('hardcoded-api-key',[x['code'] for x in f])
 def test_http_request_without_explicit_timeout_is_medium(self):
  f=m.analyze({'nodes':[{'name':'API','type':'n8n-nodes-base.httpRequest','parameters':{'method':'GET','url':'https://api.example.test'}}]})
  finding=next(x for x in f if x['code']=='http-timeout-implicit')
  self.assertEqual(finding['severity'],'medium')
 def test_http_request_with_explicit_timeout_is_not_flagged(self):
  f=m.analyze({'nodes':[{'name':'API','type':'n8n-nodes-base.httpRequest','parameters':{'method':'GET','options':{'timeout':12000}}}]})
  self.assertNotIn('http-timeout-implicit',[x['code'] for x in f])
 def test_non_http_node_is_not_flagged_for_timeout(self):
  f=m.analyze({'nodes':[{'name':'Transform','type':'n8n-nodes-base.set','parameters':{}}]})
  self.assertNotIn('http-timeout-implicit',[x['code'] for x in f])
 def test_webhook_auth(self):
  f=m.analyze({'nodes':[{'name':'Hook','type':'n8n-nodes-base.webhook','parameters':{'authentication':'none'}}]})
  self.assertIn('webhook-no-auth',[x['code'] for x in f])
 def test_unknown_target(self):
  f=m.analyze({'nodes':[{'name':'A','type':'x.trigger'}], 'connections':{'A':{'main':[[{'node':'Missing'}]]}}})
  self.assertIn('unknown-connection-target',[x['code'] for x in f])
 def test_duplicate_names(self):
  f=m.analyze({'nodes':[{'name':'A','type':'x.trigger'},{'name':'A','type':'x.node'}]})
  self.assertIn('duplicate-node-name',[x['code'] for x in f])
 def test_clean_subworkflow_has_no_high_findings(self):
  f=m.analyze({'nodes':[{'name':'Input','type':'n8n-nodes-base.executeWorkflowTrigger'},{'name':'Transform','type':'n8n-nodes-base.set'}], 'connections':{'Input':{'main':[[{'node':'Transform'}]]}}})
  self.assertFalse(any(x['severity'] in ('critical','high') for x in f))
 def test_bad_root(self):
  with self.assertRaises(ValueError): m.analyze([])
 def test_report_summary_is_stable(self):
  f=m.analyze({'nodes':[{'name':'Hook','type':'n8n-nodes-base.webhook','parameters':{'authentication':'none'}}]})
  self.assertEqual(sum(x['severity']=='high' for x in f),1)
 def test_secret_value_not_in_finding_text(self):
  f=m.analyze({'nodes':[{'name':'HTTP','type':'x','parameters':{'header':'api_key = abcdefghijklmnop'}}]})
  self.assertNotIn('abcdefghijklmnop',str(f))
 def test_retrying_side_effect_without_idempotency_is_high(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'POST'}}
  f=m.analyze({'nodes':[node]})
  self.assertIn('retry-after-side-effect',[x['code'] for x in f])
  self.assertEqual(next(x for x in f if x['code']=='retry-after-side-effect')['severity'],'high')
 def test_retrying_side_effect_with_key_is_unverified_not_high(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'POST','headerParameters':{'parameters':[{'name':'Idempotency-Key','value':'={{ $json.eventId }}'}]}}}
  f=m.analyze({'nodes':[node]})
  self.assertIn('retry-idempotency-unverified',[x['code'] for x in f])
  self.assertNotIn('retry-after-side-effect',[x['code'] for x in f])
 def test_email_send_positive_fixture_flags_retry_risk(self):
  fixture=Path(__file__).parents[1]/'examples'/'email-send-retry-risk.json'
  f=m.analyze(__import__('json').loads(fixture.read_text()))
  self.assertIn('retry-after-side-effect',[x['code'] for x in f])
 def test_email_send_negative_fixture_without_retry_is_clean(self):
  fixture=Path(__file__).parents[1]/'examples'/'email-send-no-retry.json'
  f=m.analyze(__import__('json').loads(fixture.read_text()))
  self.assertNotIn('retry-after-side-effect',[x['code'] for x in f])
 def test_disabled_email_send_retry_is_not_flagged_for_retry_risk(self):
  node={'name':'Send customer email','type':'n8n-nodes-base.emailSend','retryOnFail':True,'disabled':True,'parameters':{}}
  f=m.analyze({'nodes':[node]})
  self.assertNotIn('retry-after-side-effect',[x['code'] for x in f])
 def test_read_only_http_retry_is_not_side_effect_warning(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'GET'}}
  f=m.analyze({'nodes':[node]})
  self.assertNotIn('retry-after-side-effect',[x['code'] for x in f])
 def test_volatile_now_idempotency_key_is_high(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'POST','headerParameters':{'parameters':[{'name':'Idempotency-Key','value':'={{ $now.toMillis() }}'}]}}}
  f=m.analyze({'nodes':[node]})
  self.assertIn('retry-idempotency-unstable',[x['code'] for x in f])
  self.assertNotIn('retry-idempotency-unverified',[x['code'] for x in f])
  self.assertEqual(next(x for x in f if x['code']=='retry-idempotency-unstable')['severity'],'high')
 def test_random_uuid_idempotency_key_is_high(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'POST','headerParameters':{'parameters':[{'name':'Idempotency-Key','value':'={{ crypto.randomUUID() }}'}]}}}
  f=m.analyze({'nodes':[node]})
  self.assertIn('retry-idempotency-unstable',[x['code'] for x in f])
 def test_execution_event_key_remains_unverified_not_unstable(self):
  node={'name':'HTTP Request','type':'n8n-nodes-base.httpRequest','retryOnFail':True,'maxTries':3,'parameters':{'method':'POST','headerParameters':{'parameters':[{'name':'Idempotency-Key','value':'={{ $json.eventId }}'}]}}}
  f=m.analyze({'nodes':[node]})
  self.assertIn('retry-idempotency-unverified',[x['code'] for x in f])
  self.assertNotIn('retry-idempotency-unstable',[x['code'] for x in f])
if __name__=='__main__': unittest.main()