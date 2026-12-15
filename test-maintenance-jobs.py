#!/usr/bin/env python3
"""Fixture tests for the PHP/Python shared queue and the fixed dispatcher."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
import maintenance_jobs as worker

SOURCE = Path(__file__).resolve().parent


class JobsTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.directory = Path(self.tmp.name) / 'jobs'
		self.heads = ('a'*40, 'b'*40)
		worker.init_store(self.directory)

	def php(self, code, *args):
		base = 'require dirname($argv[1])."/test-installation.php"; require $argv[1]; $c=new \\Wikidebates\\Mcp\\Config("https://test.auth0.com/",str_repeat("c",64),"client"); $d=$argv[2]; $h=static fn()=>["farm_head"=>str_repeat("a",40),"core_head"=>str_repeat("b",40)]; '
		r = subprocess.check_output(['php','-r',base+code,str(SOURCE/'service.php'),str(self.directory),*args], text=True)
		return json.loads(r)

	def submit(self, task='cache_queue_summary', title='', wiki='fr'):
		return self.php('echo json_encode(\\Wikidebates\\Mcp\\submitJob($c,$argv[3],$argv[4],$argv[5],$h,$d));', task, wiki, title)

	def status(self, identifier, action='status'):
		return self.php('echo json_encode(\\Wikidebates\\Mcp\\processJob($c,$argv[3],$argv[4],$d));',action,identifier)

	def test_php_python_lifecycle(self):
		j = self.submit()
		self.assertEqual(j['status'], 'accepted')
		self.assertEqual(self.submit()['job']['id'], j['job']['id'])
		claim = worker.claim(self.directory,self.heads,int(time.time()))
		self.assertEqual(claim['state'],'running')
		self.assertEqual(self.status(claim['id'],'cancel')['status'],'not_cancellable')
		worker.finish(self.directory,claim,'succeeded',{'total':5,'secret':'do-not-show'},int(time.time()))
		r = self.status(claim['id'])
		self.assertEqual(r['job']['result']['total'],5)
		self.assertNotIn('secret',r['job']['result'])
		self.assertNotIn('owner',r['job'])
		self.assertNotIn('title',r['job'])

	def test_cancel_and_owner(self):
		j = self.submit('parent_navigation','Argument public')['job']
		r = self.php('$other=new \\Wikidebates\\Mcp\\Config("https://test.auth0.com/",str_repeat("d",64),"client"); echo json_encode(\\Wikidebates\\Mcp\\processJob($other,"status",$argv[3],$d));',j['id'])
		self.assertEqual(r['status'],'not_found')
		self.assertEqual(self.status(j['id'],'cancel')['job']['state'],'cancelled')
		self.assertIsNone(worker.claim(self.directory,self.heads,int(time.time())))
		self.assertEqual(self.status('../config.php')['status'],'invalid_request')

	def test_limits(self):
		for task,title,wiki in [('shell','ls','fr'),('cache_queue_summary','extra','fr'),('parent_navigation','--conf','fr'),('parent_navigation','a\nb','fr'),('parent_navigation','x'*256,'fr'),('cache_queue_summary','','de')]:
			self.assertEqual(self.submit(task,title,wiki)['status'],'invalid_request')
		for i in range(4):
			self.assertEqual(self.submit('parent_navigation','Public '+str(i))['status'],'accepted')
		self.assertEqual(self.submit()['status'],'queue_full')

	def test_deployment_and_interruption(self):
		j = self.submit()['job']
		self.assertIsNone(worker.claim(self.directory,('d'*40,'e'*40),int(time.time())))
		self.assertEqual(self.status(j['id'])['job']['state'],'deployment_changed')
		k = self.submit()['job']
		self.assertIsNotNone(worker.claim(self.directory,self.heads,int(time.time())))
		self.assertIsNone(worker.claim(self.directory,self.heads,int(time.time())))
		self.assertEqual(self.status(k['id'])['job']['state'],'interrupted')
		l = self.submit()['job']
		self.assertIsNone(worker.claim(self.directory,self.heads,int(time.time())+worker.TTL+1))
		self.assertEqual(self.status(l['id'])['job']['state'],'expired')

	def test_unicode_parity_and_worker_failure(self):
		j = self.submit('parent_navigation',' Argument ')['job']
		self.assertTrue(worker.valid_parameters('parent_navigation','fr',' Argument '))
		farm = Path(self.tmp.name)/'farm'
		# A missing or changed script fails without invoking the runner.
		calls = []
		state = worker.run_one(self.directory,farm,self.heads,
			lambda *args: calls.append(args),lambda fd: self.heads,None,lambda:True)
		self.assertEqual(state,'failed')
		self.assertEqual(calls,[])
		self.assertEqual(self.status(j['id'])['job']['state'],'failed')

	def test_recent_debate_projection(self):
		r=worker.result_fields('recent_debate_changes',{'language':'fr','status':'available','stage':'complete',
			'control':{'epoch':5,'contract':'private-marker'},
			'native_query':{'status':'available','count':3,'milliseconds':1.5,'author':'private-marker'},
			'items':[{'title':'private-marker'}]},'fr')
		self.assertEqual(r['native_query_count'],3)
		self.assertEqual(r['epoch'],5)
		self.assertNotIn('private-marker',json.dumps(r))
		with self.assertRaises(ValueError):
			worker.result_fields('recent_debate_changes',{'language':'en','status':'available'},'fr')
		self.assertEqual(self.submit('recent_debate_changes','')['status'],'invalid_request')
		self.assertEqual(self.submit('recent_debate_changes','Débat public')['status'],'accepted')

	def test_coverage_projection(self):
		def group(argument, standard=False):
			variants = ['vector'] + (['minerva'] if standard else ['minerva_android', 'minerva_iphone'])
			if argument: variants += ['reading']
			return {'population': 2, 'selected': 2, 'checked': 2, 'excluded_or_changed': 0,
				'joint': {'all-admitted': 1, 'some-admitted': 0, 'none-admitted': 0, 'uncertain': 1},
				'variants': {v: {'admitted': 1, 'busy': 1} for v in variants},
				'page_ids': [123, 456], 'secret': 'private-marker'}
		for standard in (False, True):
			obs = {'mode': 'html', 'complete': True, 'profile_aware': True,
				'context': {'wiki': 'frwikidebates', 'graph_epoch': 5, 'signature': 'private-marker'},
				'groups': {'arguments': group(True, standard), 'other': group(False, standard)}}
			if standard: obs['mobile_profile'] = 'standard'
			raw = {'type': 'wikidebates-cache-regime-observation-v1', 'wiki': 'frwikidebates',
				'preview_only': True, 'execution_authorized': False, 'reason': 'observed', 'observation': obs}
			result = worker.result_fields('cache_coverage', raw, 'fr')
			self.assertTrue(result['complete'])
			self.assertEqual(result['arguments_all_admitted'], 1)
			self.assertFalse(result['durability_observed'])
			self.assertIsNone(result['arguments_all_durable'])
			self.assertEqual(result['arguments_uncertain'], 1)
			self.assertEqual(result['arguments_reading_busy'], 1)
			self.assertEqual(result['arguments_minerva_admitted' if standard else 'arguments_minerva_android_admitted'], 1)
			self.assertIsNone(result['arguments_minerva_android_admitted' if standard else 'arguments_minerva_admitted'])
			self.assertNotIn('private-marker', json.dumps(result))
			self.assertNotIn('page_ids', result)
			for g in obs['groups'].values():
				g['admitted_durability'] = {v: {'independent-elapsed': 1} for v in g['variants']}
				g['durable_joint'] = {'all-durable': 1, 'all-durable-source-elapsed': 1}
			obs['groups']['arguments']['admitted_durability']['reading'] = {'derived-after-source': 1}
			result = worker.result_fields('cache_coverage', raw, 'fr')
			self.assertTrue(result['durability_observed'])
			self.assertEqual(result['arguments_all_durable'], 1)
			self.assertEqual(result['arguments_reading_durable_source_elapsed'], 1)
			self.assertEqual(result['arguments_reading_derived_after_source'], 1)
			self.assertEqual(result['arguments_reading_strict_only'], 0)
			for invalid in ({'strict-only': 1}, {'independent-elapsed': 2},
				{'derived-after-source': 1, 'unexpected': 0}, {}):
				obs['groups']['arguments']['admitted_durability']['reading'] = invalid
				with self.assertRaises(ValueError):
					worker.result_fields('cache_coverage', raw, 'fr')
			obs['groups']['arguments']['admitted_durability']['reading'] = {'derived-after-source': 1}
			obs['groups']['arguments']['admitted_durability']['vector'] = {'derived-after-source': 1}
			with self.assertRaises(ValueError):
				worker.result_fields('cache_coverage', raw, 'fr')
			obs['groups']['arguments']['admitted_durability']['vector'] = {'independent-elapsed': 1}
			for g in obs['groups'].values():
				del g['admitted_durability'], g['durable_joint']
			with self.assertRaises(ValueError):
				worker.result_fields('cache_coverage', raw, 'en')
			obs['groups']['arguments']['joint']['all-admitted'] = 2
			with self.assertRaises(ValueError):
				worker.result_fields('cache_coverage', raw, 'fr')
			obs['groups']['arguments']['joint']['all-admitted'] = 1
			raw['execution_authorized'] = True
			with self.assertRaises(ValueError):
				worker.result_fields('cache_coverage', raw, 'fr')
			raw['execution_authorized'] = False
			raw['reason'] = 'resource-pressure-or-unavailable'
			raw['observation'] = None
			result = worker.result_fields('cache_coverage', raw, 'fr')
			self.assertFalse(result['complete'])
			self.assertIsNone(result['arguments_checked'])
			self.assertIsNone(result['arguments_all_durable'])
		self.assertEqual(self.submit('cache_coverage','--execute')['status'],'invalid_request')
		self.assertEqual(self.submit('cache_coverage')['status'],'accepted')

	def test_sparse_coverage_public_result(self):
		j = self.submit('cache_coverage')['job']
		claim = worker.claim(self.directory, self.heads, int(time.time()))
		self.assertEqual(claim['id'], j['id'])
		worker.finish(self.directory, claim, 'succeeded', {
			'complete': True, 'arguments_vector_strict_only': 0,
			'arguments_all_durable': 12, 'arguments_minerva_iphone_durable': None
		}, int(time.time()))
		with worker.locked_store(self.directory) as rows:
			self.assertNotIn('arguments_minerva_iphone_durable', rows[0]['result'])
			self.assertEqual(rows[0]['result']['arguments_vector_strict_only'], 0)
		result = self.status(j['id'])['job']['result']
		self.assertIs(result['complete'], True)
		self.assertEqual(result['arguments_vector_strict_only'], 0)
		self.assertEqual(result['arguments_all_durable'], 12)
		self.assertIsNone(result['arguments_minerva_iphone_durable'])
		self.assertIsNone(result['durability_observed'])

	def test_coverage_queue_capacity(self):
		# Conservative serialized-size upper bound: deliberately use the
		# maximum widths even for mutually exclusive counts. This tests
		# storage only, not whether these synthetic totals are observable.
		fields = worker.CATALOG['cache_coverage']['fields']
		now = 2**63 - 1
		for profile in ('standard', 'separate'):
			result = {}
			for key, kind in fields.items():
				inactive = (profile == 'standard' and ('_minerva_android_' in key or '_minerva_iphone_' in key)) or (
					profile == 'separate' and '_minerva_' in key and '_minerva_android_' not in key and '_minerva_iphone_' not in key)
				if inactive:
					result[key] = None
				elif key == 'graph_epoch':
					result[key] = now
				elif key.endswith('_population'):
					result[key] = 100000
				elif kind == 'count':
					result[key] = 200
				elif kind == 'bool':
					result[key] = True
				elif key == 'mobile_profile':
					result[key] = profile
				else:
					result[key] = max(kind, key=len)
			result['arguments_vector_strict_only'] = 0
			rows = [{'id': format(i, '032x'), 'owner': 'c'*64, 'farm_head': self.heads[0],
				'core_head': self.heads[1], 'task': 'cache_coverage', 'wiki': 'fr', 'title': '',
				'created': now, 'updated': now, 'state': 'queued', 'result': None}
				for i in range(worker.MAX_RECORDS)]
			worker.save(self.directory, rows)
			for _ in rows:
				job = worker.claim(self.directory, self.heads, now)
				worker.finish(self.directory, job, 'succeeded', result, now)
			with worker.locked_store(self.directory) as stored:
				self.assertEqual(len(stored), worker.MAX_RECORDS)
				self.assertTrue(all(row['state'] == 'succeeded' for row in stored))
				self.assertTrue(all(None not in row['result'].values() for row in stored))
				self.assertTrue(all(row['result']['arguments_vector_strict_only'] == 0 for row in stored))
				self.assertLessEqual((self.directory/'queue.json').stat().st_size, worker.MAX_BYTES)

	def test_coverage_fixed_command(self):
		import hashlib
		from unittest.mock import patch
		farm = Path(self.tmp.name)/'farm'
		entry = worker.CATALOG['cache_coverage']
		script = farm/entry['script']
		script.parent.mkdir(parents=True)
		body = b'x'*73645
		script.write_bytes(body)
		digest = hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body, usedforsecurity=False).hexdigest()
		job = {'task':'cache_coverage','wiki':'fr','title':''}
		with self.assertRaises(PermissionError):
			worker.command_for(farm,job)
		with patch.dict(entry, {'successor_blob':digest}):
			self.assertEqual(worker.command_for(farm,job),
				['/usr/bin/php',str(script),'--wiki','fr','--reviewed-graph','--regime-observation'])
			script.write_bytes(body+b'x')
			with self.assertRaises(PermissionError):
				worker.command_for(farm,job)
			script.write_bytes(body)
		with patch.dict(entry, {'blob':digest}):
			self.assertEqual(worker.command_for(farm,job),
				['/usr/bin/php',str(script),'--wiki','fr','--reviewed-graph','--regime-observation'])
			job['title'] = '--execute'
			with self.assertRaises(ValueError):
				worker.command_for(farm,job)
			job['title'] = ''
			script.write_bytes(b'x'*81921)
			with self.assertRaises(PermissionError):
				worker.command_for(farm,job)

	def census_submit(self, after=0, limit=100, task='redundant_title_census', title='', wiki='fr'):
		return self.php('echo json_encode(\\Wikidebates\\Mcp\\submitJob($c,$argv[3],$argv[4],$argv[5],$h,$d,after:json_decode($argv[6]),limit:json_decode($argv[7])));',
			task, wiki, title, json.dumps(after), json.dumps(limit))

	def test_census_parameters_and_legacy_queue(self):
		for after, limit in [(-1,100),(4294967296,100),(True,100),('0',100),(0,0),(0,1001),(0,True),(0,'1'),(None,1),(0,None)]:
			self.assertEqual(self.census_submit(after,limit)['status'],'invalid_request')
			self.assertFalse(worker.valid_parameters('redundant_title_census','fr','',after,limit))
		self.assertEqual(self.census_submit(task='cache_queue_summary')['status'],'invalid_request')
		self.assertEqual(self.census_submit(title='--write')['status'],'invalid_request')
		self.assertEqual(self.census_submit(wiki='de')['status'],'invalid_request')
		old = self.submit()['job']
		first = self.census_submit()['job']
		self.assertEqual(self.census_submit()['job']['id'],first['id'])
		next_job = self.census_submit(100,50)['job']
		self.assertNotEqual(first['id'],next_job['id'])
		self.assertEqual((next_job['after'],next_job['limit']),(100,50))
		self.assertNotIn('after',old)
		with worker.locked_store(self.directory) as rows:
			self.assertNotIn('after',rows[0])
			self.assertTrue(all(worker.valid_record(row) for row in rows))
			self.assertFalse(worker.valid_record(dict(rows[0],after=0,limit=1)))
		# Claims are ordered by (created, id), not insertion order. Several
		# submissions in one second have random IDs and no FIFO guarantee.
		now = int(time.time())
		for expected in sorted((old, first, next_job), key=lambda job: (job['created_at'], job['id'])):
			claim = worker.claim(self.directory,self.heads,now)
			self.assertIsNotNone(claim)
			self.assertEqual(claim['id'],expected['id'])
			if expected['task'] == 'redundant_title_census':
				self.assertEqual((claim['after'],claim['limit']),(expected['after'],expected['limit']))
			else:
				self.assertNotIn('after',claim)
				self.assertNotIn('limit',claim)
			# This ordering fixture does not execute a diagnostic.
			worker.finish(self.directory,claim,'failed',None,now)
			public = self.status(claim['id'])['job']
			self.assertEqual(public['state'],'failed')
			self.assertEqual(public.get('after'),expected.get('after'))
			self.assertEqual(public.get('limit'),expected.get('limit'))
			self.assertFalse(public['wiki_mutation'])
		self.assertIsNone(worker.claim(self.directory,self.heads,now))

	def test_census_command_and_dependency_pins(self):
		import hashlib
		from unittest.mock import patch
		farm = Path(self.tmp.name)/'farm'
		entry = worker.CATALOG['redundant_title_census']
		def fixture(relative):
			path = farm/relative
			path.parent.mkdir(parents=True,exist_ok=True)
			body = b'<?php /* synthetic reviewed fixture */'
			path.write_bytes(body)
			return path, hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body,usedforsecurity=False).hexdigest()
		script, digest = fixture(entry['script'])
		paths = [fixture(relative) for relative in entry['dependencies']]
		dependencies = {str(path.relative_to(farm)): value for path,value in paths}
		job = {'task':'redundant_title_census','wiki':'en','title':'','after':23,'limit':17}
		with self.assertRaises(PermissionError):
			worker.command_for(farm,job)
		with patch.dict(entry,{'blob':digest,'dependencies':dependencies,'dependency_successors':{}}):
			self.assertEqual(worker.command_for(farm,job),
				['/usr/bin/php',str(script),'--wiki','en','--expected-wiki','enwikidebates',
					'--summary-only','--after','23','--limit','17'])
			with self.assertRaises(ValueError):
				worker.command_for(farm,dict(job,after='--write'))
			paths[0][0].write_text('changed implementation')
			with self.assertRaises(PermissionError):
				worker.command_for(farm,job)


	def test_census_reviewed_writer_successor(self):
		import hashlib
		from unittest.mock import patch
		farm = Path(self.tmp.name)/'farm'
		entry = worker.CATALOG['redundant_title_census']
		relative = 'extensions/Wikidebates/src/ArgumentTargetMaintenance.php'
		self.assertEqual(entry['dependency_successors'], {
			relative:'98ce0c5b6fd6d8c35072032bb602a5718a04dd0b'})
		def put(name, body):
			path = farm/name
			path.parent.mkdir(parents=True,exist_ok=True)
			path.write_bytes(body)
			return hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body,usedforsecurity=False).hexdigest()
		script = put(entry['script'],b'<?php /* audit fixture */')
		old = b'<?php /* old dependency */'
		new = b'<?php /* reviewed successor */'
		dependencies = {name:put(name,old) for name in entry['dependencies']}
		new_digest = put(relative,new)
		put(relative,old)
		with patch.dict(entry,{'blob':script,'dependencies':dependencies,
				'dependency_successors':{relative:new_digest}}):
			for wiki in ('fr','en'):
				job = {'task':'redundant_title_census','wiki':wiki,'title':'','after':0,'limit':1}
				expected = ['/usr/bin/php',str(farm/entry['script']),'--wiki',wiki,
					'--expected-wiki',wiki+'wikidebates','--summary-only','--after','0','--limit','1']
				put(relative,old)
				self.assertEqual(worker.command_for(farm,job),expected)
				put(relative,new)
				self.assertEqual(worker.command_for(farm,job),expected)
				put(relative,b'<?php /* unreviewed */')
				with self.assertRaises(PermissionError):
					worker.command_for(farm,job)
				put(relative,new)
				other = next(name for name in dependencies if name != relative)
				put(other,new)
				with self.assertRaises(PermissionError):
					worker.command_for(farm,job)
				put(other,old)

	def test_census_receipt_projection(self):
		from copy import deepcopy
		job = {'task':'redundant_title_census','wiki':'fr','title':'','after':100,'limit':5}
		raw = {'type':'summary','wiki':'frwikidebates','read_only':True,'authorization':False,
			'start_after':100,'after':109,'limit':5,'scanned':5,'eligible':1,
			'candidate_removals':2,'saved':0,'skipped':0,'end_reached':False,
			'audit':{'unavailable':1,'roots':{'inspected':2,'outside':1,'unparsed':1},
				'ambiguousFields':0,'ambiguousRelations':1,'unverifiedEqual':2,'distinctOrAbsent':3},
			'private':'never-return'}
		project = lambda value: worker.result_fields('redundant_title_census',value,'fr',job)
		result = project(raw)
		self.assertEqual((result['candidate_removals'],result['after'],result['roots_ambiguous']),(2,109,0))
		self.assertNotIn('never-return',json.dumps(result))
		for key, bad in [('wiki','enwikidebates'),('authorization',True),('read_only',False),
				('start_after',99),('after',103),('limit',6),('scanned',6),('scanned',True),
				('saved',1),('skipped',1),('eligible',3),('candidate_removals',0),('end_reached',True)]:
			with self.subTest(key=key):
				with self.assertRaises(ValueError):
					project(dict(raw,**{key:bad}))
		for change in [{'roots':{'inspected':3,'outside':1,'unknown':1}}, {'unavailable':0}, {'ambiguousFields':-1}]:
			bad = deepcopy(raw)
			bad['audit'].update(change)
			with self.assertRaises(ValueError):
				project(bad)
		empty = dict(raw,after=100,scanned=0,eligible=0,candidate_removals=0,end_reached=True,
			audit={'unavailable':0,'roots':[],'ambiguousFields':0,'ambiguousRelations':0,
				'unverifiedEqual':0,'distinctOrAbsent':0})
		self.assertTrue(project(empty)['end_reached'])
		j = self.census_submit(100,5)['job']
		claim = worker.claim(self.directory,self.heads,int(time.time()))
		worker.finish(self.directory,claim,'succeeded',result,int(time.time()))
		public = self.status(j['id'])['job']
		self.assertEqual(public['result'],result)
		self.assertFalse(public['wiki_mutation'])

	def test_unsafe_store(self):
		path = self.directory/'queue.json'
		path.chmod(0o644)
		self.assertEqual(self.submit()['status'],'unavailable')
		path.unlink()
		path.symlink_to(self.directory/'queue.lock')
		self.assertEqual(self.submit()['status'],'unavailable')
		with self.assertRaises(OSError):
			with worker.locked_store(self.directory): pass

	def test_projection_and_script_integrity(self):
		r=worker.result_fields('parent_navigation',{'language':'fr','status':'available','stage':'complete','control':{'epoch':5,'contract':'secret'},'navigation':{'status':'candidate','public_nodes':2,'reason':'secret'}},'fr')
		self.assertEqual(r['epoch'],5)
		self.assertEqual(r['public_nodes'],2)
		self.assertNotIn('secret',json.dumps(r))
		with self.assertRaises(ValueError):
			worker.result_fields('parent_navigation',{'language':'en','status':'available'},'fr')
		farm=Path(self.tmp.name)/'farm'
		script=farm/worker.CATALOG['cache_queue_summary']['script']
		script.parent.mkdir(parents=True)
		script.write_text('<?php echo "changed";')
		with self.assertRaises(PermissionError):
			worker.command_for(farm,{'task':'cache_queue_summary','wiki':'fr','title':''})

	def test_python_runtime_real_dispatch(self):
		# Use the actual collector's bounded subprocess transport, not a
		# simulated result. The ordinary queue and both projectors are used.
		spec = importlib.util.spec_from_file_location('collector', SOURCE/'collect-reports.py')
		collector = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(collector)
		farm = Path(self.tmp.name)/'farm'
		farm.mkdir()
		for wiki in ('fr', 'en'):
			job = self.submit('python_runtime', wiki=wiki)['job']
			self.assertEqual(self.submit('python_runtime', wiki=wiki)['job']['id'], job['id'])
			argv = worker.command_for(farm, {'task':'python_runtime','wiki':wiki,'title':''})
			self.assertEqual(argv, ['/usr/bin/python3','-I','-B',str(SOURCE/'maintenance_jobs.py'),'--python-runtime',wiki])
			state = worker.run_one(self.directory, farm, self.heads,
				lambda cmd, seconds, fd: collector.bounded(cmd, seconds, fd, farm=farm),
				lambda fd: self.heads, None, lambda:True)
			self.assertEqual(state, 'succeeded')
			result = self.status(job['id'])['job']['result']
			self.assertEqual(result['major'], 3)
			self.assertTrue(result['isolated'])
			self.assertTrue(result['bytecode_disabled'])
			self.assertEqual(result['non_root'], os.geteuid() != 0)
			self.assertIs(type(result['cryptography_discoverable']), bool)
			self.assertIs(type(result['jwt_discoverable']), bool)
			self.assertEqual(set(result), set(worker.CATALOG['python_runtime']['fields']))

	def test_python_runtime_rejects_non_catalog_invocations(self):
		from unittest.mock import patch
		farm = Path(self.tmp.name)/'farm'
		entry = worker.CATALOG['python_runtime']
		job = {'task':'python_runtime','wiki':'fr','title':''}
		for bad in ('--help','/tmp/program.py','print(1)'):
			self.assertEqual(self.submit('python_runtime',bad)['status'],'invalid_request')
			with self.assertRaises(ValueError):
				worker.command_for(farm,job | {'title':bad})
		for change in ({'blob':'0'*40},{'script':'other.py'}):
			with patch.dict(entry,change):
				with self.assertRaises((ValueError,PermissionError)):
					worker.command_for(farm,job)
		argv = worker.command_for(farm,job)
		for bad in (argv+['extra'], argv[:-1]+['de'], [argv[0], '-B', *argv[3:]]):
			run = subprocess.run(bad,capture_output=True,timeout=5)
			self.assertNotEqual(run.returncode,0)
			self.assertEqual(run.stdout,b'')

	def test_python_runtime_projection(self):
		raw = {'type':'wikidebates-python-runtime-v1','wiki':'fr','major':3,'minor':13,'micro':5,
			'implementation':'cpython','isolated':True,'bytecode_disabled':True,'non_root':True,
			'jwt_discoverable':False,'cryptography_discoverable':True,'private':'not-returned'}
		result = worker.result_fields('python_runtime',raw,'fr')
		self.assertNotIn('private',result)
		for changed in ({'major':True},{'minor':-1},{'implementation':'private-path'},
			{'isolated':False},{'bytecode_disabled':1},{'non_root':'yes'},{'wiki':'en'},
			{'jwt_discoverable':None},{'cryptography_discoverable':0}):
			with self.assertRaises(ValueError):
				worker.result_fields('python_runtime',raw | changed,'fr')


if __name__ == '__main__':
	unittest.main(verbosity=2)
