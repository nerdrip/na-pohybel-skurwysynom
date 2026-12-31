"""Public contract tests. No network or third-party packages."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import unittest

from tools.check_replay import CASES, reference


ROOT = CASES.parents[1]
CASES_LIST = json.loads(CASES.read_text())
NETS = [ipaddress.ip_network(n) for n in
        ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','2001:db8::/32')]


class Contracts(unittest.TestCase):
    def test_examples(self):
        for case in CASES_LIST:
            with self.subTest(case=case['name']):
                self.assertEqual(reference(case['input']),case['expected'])

    def test_only_synthetic(self):
        digests={hashlib.sha256(v).hexdigest() for v in
                 (b'fictional-demo-new',b'fictional-demo-old',b'other')}
        for c in CASES_LIST:
            for e in c['input']['events']:
                self.assertTrue(e['host'].endswith('.example'))
                for k,v in e['data'].items():
                    if k in ('src','dst'):
                        ip=ipaddress.ip_address(v)
                        ip=getattr(ip,'ipv4_mapped',None) or ip
                        self.assertTrue(any(ip in n for n in NETS))
                    if k in ('image','before'):
                        self.assertIn(v,digests)

    def test_conflicting_ids(self):
        event=CASES_LIST[0]['input']['events'][0]
        with self.assertRaises(ValueError):
            reference({'v':1,'events':[event,dict(event,at=10)]})

    def test_boundaries(self):
        a,b,c=CASES_LIST[1]['input']['events']
        for t,expected in [(600,True),(601,False)]:
            out=reference({'v':1,'events':[a,b,dict(c,at=t)]})
            self.assertEqual(any(h['rule']=='CORR-01' for h in out['hits']),expected)

    def test_links(self):
        for file in ROOT.rglob('*.md'):
            for ref in re.findall(r'\]\(([^)]+)\)',file.read_text()):
                if '://' not in ref:
                    self.assertTrue((file.parent/ref).is_file(),ref)

    def test_ai_examples(self):
        schema=json.loads((ROOT/'contracts/ai-result.schema.json').read_text())
        data,result=[json.loads(s) for s in re.findall(
            r'```json\n(.*?)\n```',(ROOT/'docs/AI.md').read_text(),re.S)]
        self.assertEqual(set(result),set(schema['required']))
        self.assertFalse(schema['additionalProperties'])
        ids={e['id'] for e in data['events']}
        for claim in [result]+result['hypotheses']:
            self.assertTrue(claim['evidence_ids'])
            self.assertTrue(set(claim['evidence_ids'])<=ids)
        for field in ('gaps','next_checks'):
            self.assertTrue(set(result[field])<=set(schema['properties'][field]['items']['enum']))
