#!/usr/bin/env python3
"""Unit-test the fixed report publication and bounded execution without a wiki."""
import importlib.util
import hashlib
import json
import subprocess
import os
import pwd
import shutil
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('collector', Path(__file__).with_name('collect-reports.py'))
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CollectorProfileTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.root = Path(self.tmp.name).resolve()
		self.private = self.root / 'private'
		self.private.mkdir(mode=0o700)
		self.release = self.private / 'release-fixture'
		self.release.mkdir(mode=0o700)
		self.farm = self.root / 'wiki'
		self.farm.mkdir()
		self.lock = self.root / 'deployment.lock'
		self.lock.touch(mode=0o600)
		self.path = self.release / 'collector.local.json'
		self.row = {'account': 'fixture', 'farm': str(self.farm), 'lock': str(self.lock),
			'wikis': {'fr': {'database': 'example_fr', 'wiki_id': 'example-fr'},
				'en': {'database': 'example_en', 'wiki_id': 'example-en'}}}

	def write(self, row=None):
		self.path.write_text(json.dumps(self.row if row is None else row))
		self.path.chmod(0o600)

	def php(self):
		loader = Path(__file__).resolve().with_name('collector-installation.php')
		return subprocess.run(['php', '-d', 'open_basedir=' + str(self.root) + ':' + str(loader.parent),
			'-d', 'disable_functions=proc_open,exec,shell_exec,system,passthru', '-r',
			'require $argv[1]; echo json_encode(\\Wikidebates\\Mcp\\loadCollectorProfile($argv[2]));',
			str(loader), str(self.release)], capture_output=True, text=True)

	def reject(self):
		with self.assertRaises((OSError, ValueError)):
			collector.load_installation(self.release)
		self.assertNotEqual(self.php().returncode, 0)

	def test_valid(self):
		self.write()
		self.assertEqual(collector.load_installation(self.release), self.row)
		result = self.php()
		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(json.loads(result.stdout), self.row)

	def test_missing(self):
		self.reject()

	def test_unsafe(self):
		self.write()
		self.path.chmod(0o644)
		self.reject()
		self.path.unlink()
		target = self.release / 'other.json'
		target.write_text(json.dumps(self.row))
		target.chmod(0o600)
		self.path.symlink_to(target)
		self.reject()
		self.path.unlink()
		os.link(target, self.path)
		self.reject()

	def test_invalid(self):
		for changes in ({'extra': True}, {'account': 12}, {'farm': 'relative'},
			{'farm': str(self.farm) + '/../wiki'}, {'lock': str(self.root / 'missing')},
			{'wikis': {'fr': self.row['wikis']['fr']}},
			{'wikis': {'fr': self.row['wikis']['fr'], 'en': self.row['wikis']['fr']}}):
			with self.subTest(changes=changes):
				self.write(dict(self.row, **changes))
				self.reject()
		self.write()
		self.lock.chmod(0o644)
		self.reject()

	def test_separate_release_owner_cross_uid(self):
		# CI runs on an ephemeral hosted Linux runner. Only synthetic files and
		# a non-root identity are passed to setpriv; never run candidate code as root.
		if os.environ.get('GITHUB_ACTIONS') != 'true':
			self.skipTest('cross-UID fixture is confined to the ephemeral CI runner')
		if os.getuid() == 0 or os.getgid() == 0 or not shutil.which('sudo') or not shutil.which('setpriv'):
			self.fail('cross-UID fixture unavailable on CI')
		uid = pwd.getpwnam('nobody').pw_uid
		self.assertNotEqual(uid, os.getuid())
		gid = os.getgid()
		self.root.chmod(0o755)
		self.private.chmod(0o750)
		self.release.chmod(0o750)
		source = Path(__file__).resolve().parent
		for name in ('collect-reports.py', 'collector-installation.php', 'wikidebia-worker.py', 'maintenance_jobs.py', 'maintenance-catalog.json', 'installation.php'):
			shutil.copyfile(source / name, self.release / name)
			(self.release / name).chmod(0o640)
		state = self.root / 'state'
		state.mkdir(mode=0o700)
		# The fixture remains empty; remove it from its runner-owned parent before
		# TemporaryDirectory tries to traverse a directory owned by nobody.
		self.addCleanup(state.rmdir)
		subprocess.run(['sudo', '-n', 'chown', str(uid) + ':' + str(gid), str(state), str(self.lock)], check=True)
		self.row.update(account='nobody', state_root=str(state))
		self.write()
		self.path.chmod(0o640)
		worker = self.release / 'worker.local.json'
		worker.write_text(json.dumps({'account': 'nobody', 'state_root': str(state),
			'spool': str(state / 'wikidebia-v1'), 'project': str(self.farm)}))
		worker.chmod(0o640)
		profile = (source / 'installation.example.php').read_text().replace('public const GITHUB_APP_ID',
			'public const STATE_UID = ' + str(uid) + ';\n\tpublic const RELEASE_READ_GID = ' + str(gid) + ';\n\tpublic const GITHUB_APP_ID')
		(self.release / 'installation.local.php').write_text(profile)
		(self.release / 'installation.local.php').chmod(0o640)
		(self.private / 'current').symlink_to(self.release.name)
		run = ['sudo', '-n', 'setpriv', '--reuid', str(uid), '--regid', str(gid), '--clear-groups', '--']
		code = '''import importlib.util, sys
from pathlib import Path
release = Path(sys.argv[1])
sys.path.insert(0, str(release))
for name in ('collect-reports', 'wikidebia-worker'):
	spec = importlib.util.spec_from_file_location(name, release / (name + '.py'))
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	row = module.load_installation(release)
	assert row
assert (release.parent / 'current').resolve() == release
'''
		python = [*run, sys.executable, '-B', '-c', code, str(self.release)]
		php = [*run, shutil.which('php'), '-d', 'open_basedir=' + str(self.root), '-r',
			r'require $argv[1]; echo json_encode(\Wikidebates\Mcp\loadCollectorProfile($argv[2]));',
			str(self.release / 'collector-installation.php'), str(self.release)]
		installation = [*run, shutil.which('php'), '-d', 'open_basedir=' + str(self.root), '-r',
			r'require $argv[1]; echo \Wikidebates\Mcp\installationStateUid($argv[1]);',
			str(self.release / 'installation.php')]
		result = subprocess.run(installation, capture_output=True, text=True)
		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(result.stdout, str(uid))
		for cmd in (python, php):
			result = subprocess.run(cmd, capture_output=True, text=True)
			self.assertEqual(result.returncode, 0, result.stderr)
		# A state writer may never write the release profile or replace current.
		probe = [*run, sys.executable, '-B', '-c',
			'import os,sys; assert not os.access(sys.argv[1], os.W_OK); assert not os.access(sys.argv[2], os.W_OK); assert os.access(sys.argv[3], os.W_OK)',
			str(self.path), str(self.private), str(state)]
		subprocess.run(probe, check=True)
		worker.chmod(0o660)
		self.assertNotEqual(subprocess.run(python, capture_output=True).returncode, 0)
		worker.chmod(0o640)
		self.path.chmod(0o660)
		for cmd in (python, php):
			self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
		self.path.chmod(0o640)
		self.write(dict(self.row, state_root=str(self.private)))
		self.path.chmod(0o640)
		for cmd in (python, php):
			self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)


class CollectorTests(unittest.TestCase):
	def setUp(self):
		self.heads = ('a' * 40, 'b' * 40)
		self.raw = {'schema': 1, 'wiki': 'fr', 'observed_at': 100, 'sections': {
			'graph_status': {'status': 'observed', 'epoch': 42, 'pending': -1, 'fence_matches': True,
				'checkpoint': True, 'secret': 'private-marker'},
			'cache_status': {'status': 'observed', 'queue_total': 3, 'backfill_state': 'unexpected-secret'},
		}}

	def test_normalize(self):
		value = collector.normalize(self.raw, 'fr', 100, 101, self.heads)
		self.assertEqual(value['sections']['graph_status']['epoch'], 42)
		self.assertIsNone(value['sections']['graph_status']['pending'])
		self.assertIsNone(value['sections']['graph_status']['checkpoint'])
		self.assertIs(value['sections']['graph_status']['fence_matches'], True)
		self.assertNotIn('secret', value['sections']['graph_status'])
		self.assertIsNone(value['sections']['cache_status']['backfill_state'])
		self.assertEqual(value['sections']['job_queue_status']['status'], 'unavailable')
		self.assertEqual(value['core_head'], self.heads[1])

	def test_dependency_index_marker_projection(self):
		cases = (
			('unmarked', None, None, None), ('generation', True, 138641, None),
			('generation', False, 50142, None), ('build', True, 100, 0),
			('audit', False, 100, 80), ('discard', False, None, None),
		)
		for phase, matches, rows, checked in cases:
			with self.subTest(phase=phase, matches=matches):
				source = dict(status='observed', phase=phase, epoch_matches_observed=matches,
					rows=rows, checked=checked)
				self.raw['sections']['dependency_index_status'] = source | {'page_id': 123, 'secret': 'private-marker'}
				result = collector.normalize(self.raw, 'fr', 100, 101, self.heads)
				self.assertEqual(result['sections']['dependency_index_status'], source)

	def test_dependency_index_marker_refusals(self):
		good = dict(status='observed', phase='audit', epoch_matches_observed=True, rows=100, checked=80)
		cases = ({}, {'status': 'unavailable'}, {'status': 'partial'},
			*({**good, **change} for change in (
				{'phase': 'private-marker'}, {'epoch_matches_observed': 1}, {'rows': True},
				{'rows': '100'}, {'rows': 150001}, {'checked': 101}, {'phase': 'build'},
				{'phase': 'generation'}, {'phase': 'discard'}, {'phase': 'unmarked'})),
			{key: value for key, value in good.items() if key != 'checked'})
		for source in cases:
			with self.subTest(source=source):
				self.raw['sections']['dependency_index_status'] = source
				result = collector.normalize(self.raw, 'fr', 100, 101, self.heads)
				self.assertEqual(result['sections']['dependency_index_status'],
					dict(status='unavailable', phase=None, epoch_matches_observed=None, rows=None, checked=None))
				self.assertEqual(result['sections']['graph_status']['epoch'], 42)

	def test_failure_reason_fields(self):
		self.raw['sections']['cache_status'].update(errors_recent_sampled=7, errors_recent_unknown=1,
			errors_recent_unlisted=0, errors_reason_1='HTTP_5xx', errors_reason_1_count=2,
			errors_reason_2='private-marker', errors_reason_2_count=-1, page_id=123)
		section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_status']
		self.assertEqual(section['errors_recent_sampled'], 7)
		self.assertEqual(section['errors_reason_1'], 'HTTP_5xx')
		self.assertEqual(section['errors_reason_1_count'], 2)
		self.assertIsNone(section['errors_reason_2'])
		self.assertIsNone(section['errors_reason_2_count'])
		self.assertNotIn('page_id', section)
		self.assertIsNone(section['errors_reason_5'])

	def test_failure_attempt_ranges(self):
		self.raw['sections']['cache_status'].update(
			errors_reason_1='BYPASS-parser-revision', errors_reason_1_count=2,
			errors_reason_1_age_minutes_min=0, errors_reason_1_age_minutes_max=15,
			errors_reason_1_attempts_min=1, errors_reason_1_attempts_max=1000000,
			errors_reason_2='BYPASS-parser-proof-missing', errors_reason_2_count=1,
			errors_reason_2_age_minutes_min=2, errors_reason_2_age_minutes_max=1,
			errors_reason_2_attempts_min=True, errors_reason_2_attempts_max=1000001,
			errors_reason_3='private-marker', errors_reason_3_count=1,
			errors_reason_3_age_minutes_min=0, errors_reason_3_age_minutes_max=0,
			last_at=100, page_id=123)
		section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_status']
		self.assertEqual(section['errors_reason_1_age_minutes_min'], 0)
		self.assertEqual(section['errors_reason_1_age_minutes_max'], 15)
		self.assertEqual(section['errors_reason_1_attempts_min'], 1)
		self.assertEqual(section['errors_reason_1_attempts_max'], 1000000)
		for key in ('errors_reason_2_age_minutes_min', 'errors_reason_2_age_minutes_max',
			'errors_reason_2_attempts_min', 'errors_reason_2_attempts_max', 'errors_reason_3_age_minutes_min'):
			self.assertIsNone(section[key])
		self.assertNotIn('last_at', section)
		self.assertNotIn('page_id', section)
		self.raw['sections']['cache_status']['errors_reason_1_age_minutes_max'] = 5256001
		section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_status']
		self.assertIsNone(section['errors_reason_1_age_minutes_min'])
		self.assertIsNone(section['errors_reason_1_age_minutes_max'])

	def test_additional_failure_classes(self):
		for code in ('graph-deferred', 'BYPASS-unapproved-header', 'prior-success-state',
			'BYPASS-parser-proof-missing', 'BYPASS-parser-revision',
			'RETRY_REVIEWED_PARSER_DEADLINE', 'BYPASS-parser-deadline-elapsed'):
			self.raw['sections']['cache_status'].update(errors_reason_1=code, errors_reason_2='BYPASS-header-private-marker')
			section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_status']
			self.assertEqual(section['errors_reason_1'], code)
			self.assertIsNone(section['errors_reason_2'])

	def test_cache_policy(self):
		self.raw['sections']['cache_policy'] = {'status': 'observed', 'parser_backend': 'sql',
			'parser_keyspace_override': True, 'session_backend': 'private-selector',
			'file_replay_mode': 'scoped', 'file_replay_scope_count': 16, 'standard_mobile': 'true',
			'cache_prefix_explicit': True, 'secret_key': 'never-emit'}
		section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_policy']
		self.assertEqual(section['parser_backend'], 'sql')
		self.assertIs(section['parser_keyspace_override'], True)
		self.assertIsNone(section['session_backend'])
		self.assertIsNone(section['standard_mobile'])
		self.assertEqual(section['file_replay_mode'], 'scoped')
		self.assertEqual(section['file_replay_scope_count'], 16)
		self.assertNotIn('secret_key', section)

	def test_reading_policy_flags(self):
		self.raw['sections']['cache_policy'] = {'status': 'observed', 'reading_fragments': False}
		section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_policy']
		self.assertIs(section['reading_fragments'], False)
		self.assertIsNone(section['reading_shared_requested'])
		for value in (True, False, None, 1, 'true', [], 'private-marker'):
			with self.subTest(value=value):
				self.raw['sections']['cache_policy'].update(
					reading_fragments=value, reading_shared_requested=value)
				section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_policy']
				expected = value if type(value) is bool else None
				self.assertIs(section['reading_fragments'], expected)
				self.assertIs(section['reading_shared_requested'], expected)

	def test_terminal_backfill_states(self):
		for state in ('complete', 'retired', 'trial-ended', 'failed'):
			with self.subTest(state=state):
				self.raw['sections']['cache_status'].update(backfill_state=state, backfill_completed=17)
				section = collector.normalize(self.raw, 'fr', 100, 101, self.heads)['sections']['cache_status']
				self.assertEqual(section['backfill_state'], state)
				self.assertEqual(section['backfill_completed'], 17)

	def test_identity_and_time(self):
		for wiki, start, end in [('en', 100, 101), ('fr', 101, 102), ('fr', 98, 99)]:
			with self.assertRaises(ValueError):
				collector.normalize(self.raw, wiki, start, end, self.heads)

	def test_atomic_private_publication(self):
		with tempfile.TemporaryDirectory() as name:
			directory = Path(name)
			report = collector.normalize(self.raw, 'fr', 100, 101, self.heads)
			collector.publish(directory, 'fr', report)
			target = directory / 'fr.json'
			self.assertEqual(target.stat().st_mode & 0o777, 0o600)
			before = target.read_bytes()
			collector.publish(directory, 'fr', report)
			self.assertEqual(target.read_bytes(), before)
			target.chmod(0o644)
			with self.assertRaises(PermissionError):
				collector.publish(directory, 'fr', report)
			target.unlink()
			target.symlink_to(directory / 'missing')
			with self.assertRaises(PermissionError):
				collector.publish(directory, 'fr', report)
			with self.assertRaises(ValueError):
				collector.publish(directory, '../outside', report)

	def test_bounded_execution(self):
		cwd = Path.cwd()
		self.assertEqual(collector.bounded([sys.executable, '-c', 'print("ok")'], 3, cwd=cwd, farm=cwd), b'ok\n')
		with self.assertRaises(ValueError):
			collector.bounded([sys.executable, '-c', 'print("x"*20000)'], 3, cwd=cwd, farm=cwd)
		with self.assertRaises(TimeoutError):
			collector.bounded([sys.executable, '-c', 'import time; time.sleep(10)'], 0.2, cwd=cwd, farm=cwd)
		with self.assertRaises(RuntimeError):
			collector.bounded([sys.executable, '-c', 'raise SystemExit(2)'], 3, cwd=cwd, farm=cwd)




class FpmSourceTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.cache = Path(self.tmp.name).resolve()
		self.deploy = self.cache / 'wikidebates-fpm-deploy'
		self.deploy.mkdir(mode=0o700)
		self.shell = self.deploy / 'collect_fpm_diagnostic.sh'
		self.body = b'#!/bin/sh\n# secret fixture never returned\n'
		self.shell.write_bytes(self.body)
		self.shell.chmod(0o600)
		self.marker = self.deploy / 'internal-workload.enabled'

	def test_observed_fingerprints_and_absence(self):
		result = collector.observe_fpm_sources(self.cache, 1000)
		self.assertEqual(result['directory_status'], 'observed')
		self.assertEqual(result['observed_at'], 1000)
		self.assertEqual(result['sources']['collector'], {
			'status': 'observed', 'bytes': len(self.body), 'mode': '600',
			'sha256': hashlib.sha256(self.body).hexdigest(),
			'git_blob': hashlib.sha1(b'blob ' + str(len(self.body)).encode() + b'\0' + self.body).hexdigest()})
		self.assertEqual(result['sources']['workload_probe'], {'status': 'absent'})
		self.assertEqual(result['opt_in'], 'absent')
		self.assertNotIn('secret fixture', json.dumps(result))
		self.assertNotIn(str(self.cache), json.dumps(result))

	def test_marker_and_owner_only_modes(self):
		self.marker.write_bytes(b'observe-v1\n')
		self.marker.chmod(0o600)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['opt_in'], 'enabled')
		self.marker.write_bytes(b'wrong-value')
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['opt_in'], 'invalid')
		self.marker.chmod(0o644)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['opt_in'], 'unavailable')
		self.shell.chmod(0o700)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['mode'], '700')
		self.shell.chmod(0o644)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['status'], 'unavailable')

	def test_symlink_hardlink_fifo_and_size(self):
		link = self.deploy / 'hardlink'
		os.link(self.shell, link)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['status'], 'unavailable')
		link.unlink()
		self.shell.write_bytes(b'x' * 65537)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['status'], 'unavailable')
		self.shell.unlink()
		self.shell.symlink_to(self.cache / 'missing')
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['status'], 'unavailable')
		self.shell.unlink()
		os.mkfifo(self.shell, 0o600)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['sources']['collector']['status'], 'unavailable')

	def test_disappearing_source_is_not_initial_absence(self):
		fd = os.open(self.deploy, os.O_RDONLY | os.O_DIRECTORY)
		try:
			with mock.patch.object(collector.os, 'open', side_effect=FileNotFoundError):
				with self.assertRaises(ValueError):
					collector.read_monitor_source(fd, self.shell.name, 65536, (0o600,))
			with self.assertRaises(FileNotFoundError):
				collector.read_monitor_source(fd, 'missing.py', 65536, (0o600,))
		finally:
			os.close(fd)

	def test_directory_safety_and_atomic_publication(self):
		self.deploy.chmod(0o755)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['directory_status'], 'unavailable')
		self.deploy.chmod(0o700)
		self.cache.chmod(0o777)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['directory_status'], 'unavailable')
		self.cache.chmod(0o700)
		self.shell.unlink()
		self.deploy.rmdir()
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['directory_status'], 'absent')
		self.deploy.symlink_to(self.cache)
		self.assertEqual(collector.observe_fpm_sources(self.cache, 1000)['directory_status'], 'unavailable')
		report = collector.observe_fpm_sources(self.cache, 1000)
		collector.publish_private_report(self.cache, 'fpm-sources.json', report, 4096)
		path = self.cache / 'fpm-sources.json'
		self.assertEqual(path.stat().st_mode & 0o777, 0o600)
		self.assertEqual(json.loads(path.read_bytes()), report)
		path.unlink()
		path.symlink_to(self.deploy)
		with self.assertRaises(PermissionError):
			collector.publish_private_report(self.cache, 'fpm-sources.json', report, 4096)



class WorkloadReportTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.root = Path(self.tmp.name).resolve()
		self.cache = self.root / 'cache'
		self.cache.mkdir(mode=0o700)
		self.source = self.cache / 'wikidebates-internal-workload'
		self.source.mkdir(mode=0o700)
		self.reports = self.root / 'reports'
		self.reports.mkdir(mode=0o700)
		self.now = collector.workload_day(int(collector.time.time())) + 3600

	def raw(self, at):
		def stamp(value):
			return collector.datetime.datetime.fromtimestamp(value, collector.datetime.timezone.utc).isoformat()
		scan = dict(zip(collector.WORKLOAD_SCAN, [1, 1, 0, 0, False, False]))
		groups = {name: {'processes': 0, 'measured': 0, 'cpu_seconds': None} for name in collector.WORKLOAD_GROUPS}
		groups['ssh_descendant'] = {'processes': 1, 'measured': 1, 'cpu_seconds': 0.75}
		return {'schema': 1, 'scope': 'visible_processes_two_snapshots', 'attribution': 'not_established',
			'notification_policy': 'unchanged', 'started_utc': stamp(at - 1), 'observed_utc': stamp(at),
			'sample_elapsed_seconds': 1.02, 'host': {'total_cpu_seconds': 12, 'busy_cpu_seconds': 1},
			'groups': groups, 'coverage': {'first': scan, 'last': scan,
				'between_samples': 'short_lived_processes_unobservable', **dict.fromkeys(collector.WORKLOAD_CHANGES, 0)},
			'raw': 'secret-test-marker'}

	def write(self, data):
		path = self.source / 'latest.json'
		path.write_text(json.dumps(data))
		path.chmod(0o600)

	def record(self, at):
		return json.loads((self.reports / collector.workload_name(collector.workload_day(at))).read_text())

	def test_dedup_and_projection(self):
		self.write(self.raw(self.now))
		collector.refresh_workload_reports(self.reports, self.cache, self.now)
		collector.refresh_workload_reports(self.reports, self.cache, self.now + 60)
		first = self.record(self.now)
		self.assertEqual(len(first['samples']), 1)
		self.assertEqual(first['samples'][0][4][0], [1, 1, 0.75])
		self.assertNotIn('secret-test-marker', json.dumps(first))
		self.write(self.raw(self.now + 300))
		collector.refresh_workload_reports(self.reports, self.cache, self.now + 300)
		self.assertEqual(len(self.record(self.now)['samples']), 2)

	def test_stale_future_conflict_and_bad_sample(self):
		self.write(self.raw(self.now - 421))
		collector.refresh_workload_reports(self.reports, self.cache, self.now)
		self.assertEqual(list(self.reports.iterdir()), [])
		for change in ({'attribution': 'internal'}, {'sample_elapsed_seconds': float('nan')},
				{'observed_utc': '2099-01-01T00:00:00+00:00'}, {'groups': {}}):
			self.write(dict(self.raw(self.now), **change))
			with self.assertRaises((ValueError, KeyError)):
				collector.refresh_workload_reports(self.reports, self.cache, self.now)
		self.write(self.raw(self.now))
		collector.refresh_workload_reports(self.reports, self.cache, self.now)
		before = self.record(self.now)
		self.write(dict(self.raw(self.now), sample_elapsed_seconds=2))
		with self.assertRaises(ValueError):
			collector.refresh_workload_reports(self.reports, self.cache, self.now + 1)
		self.assertEqual(self.record(self.now), before)

	def test_midnight_and_ring_reuse(self):
		day = collector.workload_day(self.now)
		self.write(self.raw(day - 1))
		collector.refresh_workload_reports(self.reports, self.cache, day + 1)
		self.write(self.raw(day + 300))
		collector.refresh_workload_reports(self.reports, self.cache, day + 300)
		self.assertEqual(len(self.record(day - 1)['samples']), 1)
		self.assertEqual(len(self.record(day)['samples']), 1)
		future = day + 14 * 86400 + 300
		self.write(self.raw(future))
		collector.refresh_workload_reports(self.reports, self.cache, future)
		self.assertEqual(self.record(future)['day'], collector.workload_day(future))

	def test_unsafe_source_and_limit(self):
		self.write(self.raw(self.now))
		path = self.source / 'latest.json'
		path.chmod(0o644)
		with self.assertRaises(ValueError):
			collector.refresh_workload_reports(self.reports, self.cache, self.now)
		path.unlink()
		path.symlink_to(self.root / 'missing')
		with self.assertRaises((OSError, ValueError)):
			collector.refresh_workload_reports(self.reports, self.cache, self.now)
		path.unlink()
		with mock.patch.object(collector, 'WORKLOAD_LIMIT', 2):
			for i in range(3):
				at = self.now + i
				self.write(self.raw(at))
				collector.refresh_workload_reports(self.reports, self.cache, at)
			result = self.record(self.now)
			self.assertTrue(result['limited'])
			self.assertEqual([x[1] for x in result['samples']], [self.now + 1, self.now + 2])



class CgroupCpuTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.directory = Path(self.tmp.name).resolve()
		# Retention uses file mtimes, so keep fixture dates relative to this run.
		self.now = collector.workload_day(int(collector.time.time())) + 3600
		self.boot = '12345678-1234-1234-1234-123456789abc'

	def snapshot(self, offset=0, boot=None):
		return {'schema': 1, 'boot': boot or self.boot, 'at': self.now + offset,
			'monotonic_us': (10000 + offset) * 1000000, 'scan_us': 5000,
			'counters': [[1, i + 10, 1000000 * (100 + i + offset)] for i in range(len(collector.CGROUP_ROLES))]}

	def record(self, at):
		return json.loads((self.directory / f'cgroup-cpu-{at // 86400 % 14}.json').read_text())

	def test_kernel_parser_and_fixed_tree(self):
		self.assertEqual(collector.cgroup_usage(b'usage_usec 12\nuser_usec 10\nsystem_usec 2\n'), 12)
		for bad in (b'', b'usage_usec -1', b'usage_usec 1\nusage_usec 2', b'usage_usec 9007199254740992'):
			with self.assertRaises(ValueError):
				collector.cgroup_usage(bad)
		root = self.directory / 'cg'
		root.mkdir()
		(root / 'cpu.stat').write_text('usage_usec 42\n')
		fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
		try:
			device = os.fstat(fd).st_dev
			line = f'30 20 {os.major(device)}:{os.minor(device)} / /sys/fs/cgroup ro - cgroup2 cgroup rw\n'.encode()
			self.assertTrue(collector.cgroup_mount_matches(line, device))
			self.assertFalse(collector.cgroup_mount_matches(line.replace(b'cgroup2', b'tmpfs'), device))
			self.assertFalse(collector.cgroup_mount_matches(line.replace(b' / /sys/', b' /subtree /sys/'), device))
			self.assertEqual(collector.read_cgroup_counter(fd, root, '', device)[2], 42)
			(root / 'linked').symlink_to(root)
			with self.assertRaises(OSError):
				collector.read_cgroup_counter(fd, root, 'linked', device)
		finally:
			os.close(fd)

	def test_delta_missing_restart_regression_and_boot(self):
		before, after = self.snapshot(), self.snapshot(300)
		after['counters'][4] = None
		after['counters'][5][1] += 1
		after['counters'][6][2] = 0
		state, row = collector.cgroup_interval(before, after)
		self.assertEqual(state, 'observed')
		self.assertEqual(row[2], 300000000)
		self.assertEqual(row[4][0], ['observed', 300000000])
		self.assertEqual(row[4][4:7], [['unavailable', None], ['identity_changed', None], ['counter_regressed', None]])
		self.assertEqual(collector.cgroup_interval(None, after), ('baseline', None))
		missing = self.snapshot(300)
		missing['counters'][0] = None
		self.assertEqual(collector.cgroup_interval(None, missing), ('unavailable', None))
		self.assertEqual(collector.cgroup_interval(before, missing), ('unavailable', None))
		clock = self.snapshot(300)
		clock['at'] += 100
		self.assertEqual(collector.cgroup_interval(before, clock), ('gap_or_clock_change', None))
		self.assertEqual(collector.cgroup_interval(before, self.snapshot(901)), ('gap_or_clock_change', None))
		self.assertEqual(collector.cgroup_interval(before, self.snapshot(300, 'abcdefab-1234-1234-1234-123456789abc')), ('reboot', None))
		after['counters'][0][1] += 1
		self.assertEqual(collector.cgroup_interval(before, after), ('root_changed', None))

	def test_history_baseline_midnight_and_privacy(self):
		day = collector.workload_day(self.now)
		self.now = day - 100
		collector.refresh_cgroup_reports(self.directory, self.snapshot())
		self.assertEqual(self.record(self.now)['collection_status'], 'baseline')
		collector.refresh_cgroup_reports(self.directory, self.snapshot(300))
		record = self.record(self.now + 300)
		self.assertEqual(len(record['intervals']), 1)
		self.assertEqual(record['intervals'][0][:3], [self.now, self.now + 300, 300000000])
		self.assertNotIn(self.boot, json.dumps(record))
		collector.refresh_cgroup_reports(self.directory, self.snapshot(600))
		self.assertEqual(len(self.record(self.now + 600)['intervals']), 2)
		self.assertEqual((self.directory / collector.CGROUP_BASELINE).stat().st_mode & 0o777, 0o600)

	def test_interrupted_history_cannot_overlap(self):
		collector.refresh_cgroup_reports(self.directory, self.snapshot())
		original = collector.publish_private_report
		def interrupt(directory, name, value, maximum):
			if name != collector.CGROUP_BASELINE:
				raise OSError('fixture interruption')
			return original(directory, name, value, maximum)
		with mock.patch.object(collector, 'publish_private_report', side_effect=interrupt):
			with self.assertRaises(OSError):
				collector.refresh_cgroup_reports(self.directory, self.snapshot(300))
		collector.refresh_cgroup_reports(self.directory, self.snapshot(600))
		self.assertEqual(self.record(self.now + 600)['intervals'][0][:2], [self.now + 300, self.now + 600])

	def test_nonprivate_state_refused(self):
		collector.refresh_cgroup_reports(self.directory, self.snapshot())
		path = self.directory / collector.CGROUP_BASELINE
		path.chmod(0o644)
		with self.assertRaises(ValueError):
			collector.refresh_cgroup_reports(self.directory, self.snapshot(300))
		self.assertEqual(self.record(self.now)['intervals'], [])



class RequestCpuTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.directory = Path(self.tmp.name).resolve()
		self.now = collector.workload_day(collector.REQUEST_CF_VALID_FROM - 86400) + 3630
		self.end = (self.now - 30) // 300 * 300
		self.start = self.end - 300

	def stamp(self, at):
		return collector.datetime.datetime.fromtimestamp(at, collector.datetime.timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z').encode('ascii')

	def rid(self, number):
		return ('id_' + str(number).zfill(21)).encode('ascii')

	def apache(self, at, number, host=b'fr.wikidebates.org', method=b'GET', status=b'200'):
		return b' '.join((self.rid(number), str((at - 1) * 1000000).encode(), str(at * 1000000).encode(),
			host, b'192.0.2.1', b'192.0.2.2', method, status, b'"private-agent"'))

	def fpm(self, at, number, *, token=None, method=b'GET', status=b'200', script=b'/srv/farm.wikidebates.org/w/api.php'):
		if token is None:
			token = self.rid(number) + b'|50.00'
		return b' '.join((self.stamp(at), token, b'"' + method + b' /w/api.php?private=value"', status, b'200ms 10KB', script))

	def source(self, rows, truncated=False):
		return rows, sum(len(row) + 1 for row in rows), truncated

	def fixture(self):
		t = self.start + 10
		ap = [self.apache(self.start - 5, 90), self.apache(self.end + 5, 91),
			self.apache(t, 1), self.apache(t, 2, method=b'POST'), self.apache(t, 3), self.apache(t, 3),
			self.apache(t, 4, status=b'403'), self.apache(t, 8, host=b'militotheque.org')]
		fpm = [self.fpm(self.start - 2, 90), self.fpm(self.end + 2, 91),
			self.fpm(t, 1), self.fpm(t, 2, method=b'POST'), self.fpm(t, 3), self.fpm(t, 4),
			self.fpm(t, 5), self.fpm(t, 6, token=b'-|20'), self.fpm(t, 7, token=b'-'),
			self.fpm(t, 8), self.fpm(t, 9, script=b'/srv/other.org/index.php'),
			self.fpm(t, 10, token=b'invalid')]
		return self.source(ap), self.source(fpm)

	def test_stamp_and_parser(self):
		self.assertEqual(collector.request_fpm_stamp(b'14/Dec/2026:14:00:00 +0100'),
			collector.request_fpm_stamp(b'14/Dec/2026:13:00:00 +0000'))
		ap, fpm = self.fixture()
		row = collector.project_request_cpu(ap, fpm, self.start, self.end, self.now)
		self.assertEqual(row[3], 'bracketed')
		self.assertEqual(row[6], [1, 1, 1, 1, 1, 2, 2, 1])
		self.assertEqual(row[7], [640000, 200000, 100000, 1])
		self.assertEqual(row[8], [[0, 2, 200000, 1, 100000, 1, 100000]])
		self.assertEqual(row[9], [[[0, 0, 2, 200000, 0, 0]], [[0, 2, 2, 200000]], [[0, 1, 2, 200000]]])
		self.assertTrue(collector.request_cpu_row_valid(row[:9] + [row[9][:2]], collector.workload_day(self.start), self.now))
		self.assertTrue(collector.request_cpu_row_valid(row[:9], collector.workload_day(self.start), self.now))
		self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(self.start), self.now))
		self.assertNotIn('private', json.dumps(row))
		self.assertNotIn('192.0.2', json.dumps(row))

	def test_family_and_transport_classification(self):
		index = b'/srv/farm.wikidebates.org/w/index.php'
		for path, wanted in (
			(b'/wiki/Sp%C3%A9cial:Recherche', 3), (b'/wiki/Especial:Buscar', 3),
			(b'/wiki/Attribut:Th%C3%A8me', 4), (b'/wiki/Categoria:Test', 5),
			(b'/wiki/Article?action=edit', 6), (b'/w/index.php?title=Special:Search', 7),
			(b'/w/index.php', 7), (b'/rewritten', 8), (b'/wiki/', 10),
			(b'//foreign.invalid/wiki/X', 10), (b'/wiki/%FF', 10),
		):
			self.assertEqual(collector.request_cpu_family(path, index), wanted, path)
		self.assertEqual(collector.request_cpu_family(b'/x', b'/srv/w/rest.php'), 1)
		self.assertEqual(collector.request_cpu_family(b'/x', b'/srv/w/load.php'), 2)
		self.assertEqual(collector.request_cpu_family(b'/x', b'/srv/w/other.php'), 9)
		for client, peer, expected in (
			(b'127.0.0.2', b'::1', 0), (b'::ffff:127.0.0.1', b'127.0.0.1', 0),
			(b'192.0.2.1', b'::1', 1), (b'::1', b'192.0.2.1', 2),
			(b'-', b'::1', 3), (b'::1', b'not-ip', 3),
		):
			self.assertEqual(collector.request_cpu_transport(client, peer), expected)
		t = self.start + 10
		ap = self.apache(t, 12, status=b'403').replace(b'192.0.2.1 192.0.2.2', b'127.0.0.1 ::1')
		fpm = self.fpm(t, 12, status=b'403', script=index).replace(b'/w/api.php?private=value', b'/wiki/Sp%C3%A9cial:Recherche')
		row = collector.project_request_cpu(self.source([ap]), self.source([fpm]), self.start, self.end, self.now)
		self.assertEqual(row[9], [[[0, 3, 1, 100000, 1, 100000]], [[0, 0, 1, 100000]], [[0, 1, 1, 100000]]])
		self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(self.start), self.now))
		self.assertNotIn('Recherche', json.dumps(row))
		self.assertNotIn('127.0.0.1', json.dumps(row))
		for bad in ([[[0, 3, 1, 100000, 1, 100000]], []],
			[[[0, 3, 1, 100000, 0, 1]], [[0, 0, 1, 100000]]],
			[[[0, 3, 1, 100001, 1, 100000]], [[0, 0, 1, 100000]]],
			[[[0, 11, 1, 100000, 1, 100000]], [[0, 0, 1, 100000]]],
			[[[0, 3, 1, 100000, 1, 100000]], [[0, 0, 1, 100000], [0, 0, 1, 100000]]]):
			self.assertFalse(collector.request_cpu_row_valid(row[:9] + [bad], collector.workload_day(self.start), self.now))

	def test_cloudflare_peer_snapshot(self):
		at = collector.REQUEST_CF_VALID_FROM
		for client, peer, expected in (
			(b'192.0.2.1', b'173.245.48.0', 4),
			(b'192.0.2.1', b'173.245.63.255', 4),
			(b'192.0.2.1', b'173.245.64.0', 5),
			(b'192.0.2.1', b'2606:4700::1', 4),
			(b'192.0.2.1', b'::ffff:104.16.0.1', 4),
			(b'104.16.0.1', b'192.0.2.1', 5),
			(b'104.16.0.1', b'::1', 1),
			(b'-', b'104.16.0.1', 3),
		):
			self.assertEqual(collector.request_cpu_transport(client, peer, at), expected)
		for when in (at - 1, collector.REQUEST_CF_VALID_UNTIL, None):
			self.assertEqual(collector.request_cpu_transport(b'192.0.2.1', b'104.16.0.1', when), 2)
		start = at
		end = start + 300
		t = start + 10
		ap = [self.apache(t, 1).replace(b'192.0.2.2', b'104.16.0.1'), self.apache(t, 2)]
		fpm = [self.fpm(t, 1), self.fpm(t, 2)]
		row = collector.project_request_cpu(self.source(ap), self.source(fpm), start, end, end + 30)
		self.assertEqual(row[9][1], [[0, 4, 1, 100000], [0, 5, 1, 100000]])
		self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(start), end + 30))
		self.assertNotIn('104.16.0.1', json.dumps(row))
		self.assertNotIn('192.0.2', json.dumps(row))

	def test_original_route_labels_and_escaped_agent(self):
		t = self.start + 10
		index = b'/srv/farm.wikidebates.org/w/index.php'
		paths = (b'wiki_special:-', b'wiki_property:seen', b'index_category_title:seen',
			b'index_special_title:-', b'-:-')
		ap = [self.apache(t, n) + b' "wd-route-v1:' + label + b'"'
			for n, label in enumerate(paths, 1)]
		# This is a quoted, escaped user agent, NOT an additional log field.
		ap.append(self.apache(t, 6).replace(b'"private-agent"', rb'"agent \"wd-route-v1:wiki_property:seen\""'))
		ap.append(self.apache(t, 7) + b' "wd-route-v1:wiki_special:-"')
		fpm = [self.fpm(t, n, script=index).replace(b'/w/api.php?private=value', b'/w/index.php')
			for n in range(1, 7)] + [self.fpm(t, 7)]
		row = collector.project_request_cpu(self.source(ap), self.source(fpm), self.start, self.end, self.now)
		self.assertEqual(row[6][6], 7)
		self.assertEqual(row[9][0], [[0, 0, 1, 100000, 0, 0], [0, 3, 1, 100000, 0, 0],
			[0, 7, 2, 200000, 0, 0], [0, 11, 1, 100000, 0, 0],
			[0, 14, 1, 100000, 0, 0], [0, 17, 1, 100000, 0, 0]])
		self.assertEqual(row[9][2], [[0, 0, 4, 400000], [0, 1, 3, 300000]])
		self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(self.start), self.now))
		self.assertFalse(collector.request_cpu_row_valid(row[:9] + [row[9][:2]], collector.workload_day(self.start), self.now))
		bad = row[:9] + [row[9][:2] + [[[0, 0, 7, 699999]]]]
		self.assertFalse(collector.request_cpu_row_valid(bad, collector.workload_day(self.start), self.now))
		self.assertNotIn('wd-route-v1', json.dumps(row))
		self.assertEqual(collector.request_cpu_original_route(7, True, b'index_property_title', b'-'), (12, 0))
		self.assertEqual(collector.request_cpu_original_route(0, False, b'wiki_property', b'seen'), (0, 1))

	def test_optional_auth_evidence(self):
		t = self.start + 10
		index = b'/srv/farm.wikidebates.org/w/index.php'
		route = b' "wd-route-v1:index_special_title:-"'
		auth = b' "wd-auth-v1:login:seen"'
		ap = [self.apache(t, 1) + route + auth,
			self.apache(t, 2, method=b'POST', status=b'403') + route + b' "wd-auth-v1:signup:-"',
			self.apache(t, 3, host=b'en.wikidebates.org') + route + b' "wd-auth-v1:mobile:-"',
			self.apache(t, 4) + route,  # old format, no auth evidence
			self.apache(t, 5) + route + b' "wd-auth-v1:-:-"',
			self.apache(t, 6).replace(b'"private-agent"', rb'"agent \"wd-auth-v1:login:seen\""') + route,
			self.apache(t, 7) + route + auth,  # API script, not a special page
			self.apache(t, 8, host=b'de.wikidebates.org') + route + auth,
			self.apache(t, 9) + route + auth, self.apache(t, 9) + route + auth,
			self.apache(t, 10) + b' "wd-route-v1:index_uri:-"' + auth,
			self.apache(t, 11) + route + b' "wd-auth-v1:private-title:seen"']
		fpm = [self.fpm(t, n, script=index).replace(b'/w/api.php?private=value', b'/w/index.php')
			for n in (1, 3, 4, 5, 6, 8, 9, 10, 11)]
		fpm += [self.fpm(t, 2, method=b'POST', status=b'403', script=index), self.fpm(t, 7)]
		row = collector.project_request_cpu(self.source(ap), self.source(fpm), self.start, self.end, self.now)
		self.assertEqual(row[6][6], 9)
		self.assertEqual(row[10], ['unavailable', None, 0, []])
		self.assertEqual(row[11], [[0, 0, 0, 1, 1, 100000, 0, 0],
			[0, 1, 1, 0, 1, 100000, 1, 100000], [0, 3, 0, 0, 1, 100000, 0, 0],
			[1, 2, 0, 0, 1, 100000, 0, 0]])
		day = collector.workload_day(self.start)
		self.assertTrue(collector.request_cpu_row_valid(row, day, self.now))
		self.assertTrue(collector.request_cpu_row_valid(row[:11], day, self.now))
		self.assertNotIn('private', json.dumps(row))
		self.assertNotIn('wd-auth-v1', json.dumps(row))
		for bad in ([], [row[11][0], row[11][0]], list(reversed(row[11])),
			[[0, 0, 0, 1, 200, 100000, 0, 0]], [[0, 0, 0, 1, 1, 999999999, 0, 0]],
			[[0, 4, 0, 1, 1, 100000, 0, 0]], [[0, 0, 3, 1, 1, 100000, 0, 0]],
			[[0, 0, 0, 2, 1, 100000, 0, 0]], [[0, 0, 0, 1, 1, 100000, 0, 1]],
			[[0, 0, 0, 1, 1, 100000, 1, 100001]], [[2, 0, 0, 1, 1, 100000, 0, 0]],
			[[0, 'private-title', 0, 1, 1, 100000, 0, 0]]):
			self.assertFalse(collector.request_cpu_row_valid(row[:11] + [bad], day, self.now))
		# A mixed window does not turn old lines into negative observations.
		legacy = collector.project_request_cpu(self.source([ap[3]]), self.source([fpm[2]]),
			self.start, self.end, self.now)
		self.assertEqual(len(legacy), 10)

	def marker(self, at, n, wiki=b'FR'):
		return b'v1 ' + str(at).encode('ascii') + b' ' + self.rid(n) + b' ' + wiki + b' account-session\n'

	def test_technical_markers_positive_only(self):
		t = self.start + 10
		ap = [self.apache(t, n) for n in range(1, 7)]
		fpm = [self.fpm(t, n) for n in range(1, 6)] + [
			self.fpm(t, 6, script=b'/srv/farm.wikidebates.org/w/index.php')]
		raw = self.marker(t - 1, 1) + self.marker(t, 2, b'EN') + self.marker(t - 2, 3)
		raw += self.marker(t + 1, 4) + self.marker(t - 1, 6) + self.marker(t, 7)
		obs = collector.parse_technical_markers(raw, self.now)
		self.assertEqual(obs[:2], ('observed', [len(raw), 6, 0, 0]))
		row = collector.project_request_cpu(self.source(ap), self.source(fpm), self.start, self.end, self.now, obs)
		self.assertEqual(row[6][6], 6)
		self.assertEqual(row[10], ['observed', [len(raw), 6, 0, 0], 4, [[0, 1, 100000]]])
		self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(self.start), self.now))
		self.assertTrue(collector.request_cpu_row_valid(row[:10], collector.workload_day(self.start), self.now))
		self.assertNotIn(self.rid(1).decode('ascii'), json.dumps(row))
		for bad in (['observed', [len(raw), 6, 0, 0], 4, [[0, 1, 500001]]],
			['observed', [len(raw), 6, 0, 0], 4, [[0, 6, 100000]]],
			['observed', [len(raw), 6, 0, 0], 6, [[0, 1, 100000]]],
			['observed', [len(raw), 6, 0, 0], 0, [[8, 1, 100000]]],
			['observed', [len(raw), 6, 1, 0], 0, [[0, 1, 100000]]],
			['absent', None, 0, [[0, 1, 100000]]],
			['invalid', [len(raw), 6, 1, 0], 0, [[0, 1, 100000]]],
			['unavailable', ['private-id'], 0, []]):
			self.assertFalse(collector.request_cpu_row_valid(row[:10] + [bad], collector.workload_day(self.start), self.now))
		# An ambiguous Apache or FPM match cannot become positive evidence.
		row = collector.project_request_cpu(self.source(ap + [ap[0]]), self.source(fpm),
			self.start, self.end, self.now, obs)
		self.assertEqual(row[10][3], [])
		self.assertEqual(row[6][3], 1)

	def test_technical_marker_invalid_or_missing(self):
		t = self.start + 10
		line = self.marker(t, 1)
		for raw, expected in ((b'', 'empty'), (line + line, 'invalid'),
			(line[:-1], 'invalid'), (line + b'bad\n', 'invalid'),
			(self.marker(self.now + 6, 1), 'invalid')):
			obs = collector.parse_technical_markers(raw, self.now)
			self.assertEqual(obs[0], expected)
			self.assertEqual(obs[2], {})
			row = collector.project_request_cpu(self.source([self.apache(t, 1)]),
				self.source([self.fpm(t, 1)]), self.start, self.end, self.now, obs)
			self.assertEqual(row[10][2:], [0, []])
			self.assertEqual(row[6][6], 1)
			self.assertTrue(collector.request_cpu_row_valid(row, collector.workload_day(self.start), self.now))
		self.assertEqual(collector.parse_technical_markers(b'\n' * 200001, self.now), ('unavailable', None, {}))

	def test_technical_marker_file_boundary(self):
		path = self.directory / 'technical-api.log'
		line = self.marker(self.start + 10, 1)
		# The fixed path is outside the web root and inside FPM open_basedir.
		self.assertEqual(str(collector.TECHNICAL_MARKER_PATH),
			'/home/users/webmaster/files/wikidebates-technical-api-log/technical-api.log')
		from types import SimpleNamespace
		uid = os.geteuid()
		self.assertTrue(collector.technical_marker_parent(SimpleNamespace(st_mode=0o40700, st_uid=uid)))
		self.assertFalse(collector.technical_marker_parent(SimpleNamespace(st_mode=0o40700, st_uid=uid+1)))
		self.assertFalse(collector.technical_marker_parent(SimpleNamespace(st_mode=0o40750, st_uid=uid)))
		self.assertFalse(collector.technical_marker_parent(SimpleNamespace(st_mode=0o40770, st_uid=uid)))
		self.assertEqual(collector.read_technical_markers(self.now, path), ('absent', None, {}))
		path.write_bytes(line)
		path.chmod(0o600)
		self.assertEqual(collector.read_technical_markers(self.now, path)[0], 'observed')
		self.directory.chmod(0o750)
		try:
			self.assertEqual(collector.read_technical_markers(self.now, path)[0], 'unavailable')
		finally:
			self.directory.chmod(0o700)
		link = self.directory / 'link.log'
		link.symlink_to(path)
		self.assertEqual(collector.read_technical_markers(self.now, link)[0], 'unavailable')
		hard = self.directory / 'hard.log'
		hard.hardlink_to(path)
		self.assertEqual(collector.read_technical_markers(self.now, path)[0], 'unavailable')
		hard.unlink()
		path.chmod(0o644)
		self.assertEqual(collector.read_technical_markers(self.now, path)[0], 'unavailable')
		path.chmod(0o600)
		with mock.patch.object(collector, 'TECHNICAL_MARKER_LIMIT', 8):
			self.assertEqual(collector.read_technical_markers(self.now, path)[0], 'unavailable')
		path.write_bytes(b'')
		self.assertEqual(collector.read_technical_markers(self.now, path), ('empty', [0, 0, 0, 0], {}))


	def test_partial_empty_and_duplicate_fpm(self):
		ap, fpm = self.fixture()
		ap[0].append(b'broken')
		fpm[0].append(self.fpm(self.start + 11, 1))
		row = collector.project_request_cpu(ap, fpm, self.start, self.end, self.now)
		self.assertEqual(row[3], 'partial')
		self.assertEqual(row[6][3], 3)
		self.assertEqual(row[6][6], 1)
		empty = collector.project_request_cpu(self.source([]), self.source([]), self.start, self.end, self.now)
		self.assertEqual(empty[7], [None, None, None, 0])
		self.assertTrue(collector.request_cpu_row_valid(empty, collector.workload_day(self.start), self.now))

	def test_bounded_tail_and_link(self):
		path = self.directory / 'log'
		path.write_bytes(b'old-long-line\ncomplete\nunfinished')
		with mock.patch.object(collector, 'REQUEST_CPU_LIMIT', 22):
			lines, size, truncated = collector.request_log_tail(path)
		self.assertTrue(truncated)
		self.assertEqual(size, 22)
		self.assertEqual(lines, [b'complete'])
		linked = self.directory / 'linked'
		linked.symlink_to(path)
		with self.assertRaises(ValueError):
			collector.request_log_tail(linked)

	def test_history_dedup_and_gap(self):
		ap, fpm = self.fixture()
		day = collector.workload_day(self.start)
		path = self.directory / f'request-cpu-{day // 86400 % 14}.json'
		with mock.patch.object(collector, 'read_technical_markers', return_value=('absent', None, {})), \
				mock.patch.object(collector, 'request_log_tail', side_effect=[ap, fpm]) as tail:
			collector.refresh_request_cpu_reports(self.directory, self.now)
			# Simulate an existing pre-upgrade history, retained without invention.
			legacy = json.loads(path.read_text())
			legacy['windows'][0] = legacy['windows'][0][:9]
			path.write_text(json.dumps(legacy))
			collector.refresh_request_cpu_reports(self.directory, self.now + 60)
			self.assertEqual(tail.call_count, 2)
		with mock.patch.object(collector, 'read_technical_markers', return_value=('unavailable', None, {})), \
				mock.patch.object(collector, 'request_log_tail', side_effect=[self.source([]), self.source([])]):
			collector.refresh_request_cpu_reports(self.directory, self.now + 600)
		rows = json.loads(path.read_text())['windows']
		self.assertEqual(len(rows), 2)
		self.assertEqual(rows[1][0] - rows[0][1], 300)
		self.assertEqual(path.stat().st_mode & 0o777, 0o600)
		self.assertEqual(rows[1][7][0], None)
		self.assertEqual(len(rows[0]), 9)
		self.assertEqual(rows[1][9], [[], [], []])
		self.assertEqual(rows[1][10], ['unavailable', None, 0, []])
		rows[0][8][0][2] += 1
		path.write_text(json.dumps({'schema': 1, 'day': day, 'windows': rows}))
		with self.assertRaises(ValueError):
			collector.refresh_request_cpu_reports(self.directory, self.now + 900)


class IncidentReportTests(unittest.TestCase):
	def test_authenticated_traffic_ventilation(self):
		legacy = {'totalRequests': 115, 'rawTotalRequests': 120, 'dynamicRequests': 105}
		extra = dict(zip(collector.INCIDENT_AUTOMATION, (110, 40, 30, 90, 20, 2, 20, 2, 12345, 25, 5, 5)))
		self.assertNotIn('dynamicTotalRequests', collector.incident_traffic(legacy))
		projected = collector.incident_traffic(legacy | extra | {'uid': 'private-marker'})
		self.assertEqual({key: projected[key] for key in extra}, extra)
		self.assertEqual(projected['dynamicRequests'], 105)
		self.assertNotIn('uid', projected)
		for bad in (extra | {'externalApiPostRequests': 21}, extra | {'confirmedInternalApiPostHttp500': 6},
				extra | {'confirmedInternalApiPostCpuUsec': True}, extra | {'legacyExcludedRequests': -1},
				{'dynamicTotalRequests': 110}):
			row = collector.incident_traffic(legacy | bad)
			self.assertTrue(all(row[key] is None for key in extra))
			self.assertEqual(row['rawTotalRequests'], 120)

	def test_archive_projection_and_publication(self):
		with tempfile.TemporaryDirectory() as name:
			root = Path(name).resolve()
			archive = root / 'archive'
			archive.mkdir(mode=0o700)
			reports = root / 'reports'
			reports.mkdir(mode=0o700)
			now = int(collector.datetime.datetime.fromisoformat('2026-12-14T09:00:00+00:00').timestamp())
			def record(stamp, event='alert', pressure=True, recent=False):
				eid = stamp + '-abcdef012345'
				path = archive / ('incident-' + eid + '-' + stamp + '-deadbeef-' + event + '.json')
				at = collector.datetime.datetime.strptime(stamp, '%Y%m%d%H%M%S').replace(tzinfo=collector.datetime.timezone.utc)
				data = {'schema': 1, 'event': event, 'incident_id': eid, 'observed_utc': at.isoformat(),
					'window_minutes': 5, 'pressure_active': pressure,
					'issues': [{'type': 'php-fpm-max-children-increase' if recent else 'php-fpm-active', 'private': 'private-marker'}],
					'server': {'phpFpmActive': 21, 'secret': 'private-marker'},
					'wikis': {'FR': {'dynamicRequests': 99, 'uniqueIps': 20, 'url': 'private-marker'},
						'private-marker': {'uniqueIps': 9}},
					'fpm_probe': {'completed': 0, 'p95_ms': 123.4, 'sources': {'fpm_access': 'truncated'},
						'access_diagnostic': {'state': 'partial_format'},
						'slow_groups': [{'site': 'Autre', 'endpoint': 'Autre PHP', 'count': 1, 'max_ms': 4000, 'url': 'private-marker'},
							{'site': 'private-marker', 'endpoint': 'Autre PHP'}]}}
				path.write_text(json.dumps(data))
				path.chmod(0o600)
				return path
			record('20261213080000')
			record('20261213081500', 'update', False, True)
			record('20261213083000', 'update', False)
			record('20261101080000')
			record('20261213100000', 'recovery')
			(archive / 'incident-20261213090000-abcdef012345-20261213090000-deadbeef-alert.json').symlink_to(record('20261213091000'))
			result = collector.collect_incident_reports(archive, now)
			self.assertEqual(len(result), 10)
			self.assertEqual(result[1]['day'], '2026-12-13')
			self.assertEqual(result[1]['snapshots'], 4)
			self.assertEqual(len(result[1]['windows']), 3)
			self.assertEqual(result[1]['status'], 'partial')
			self.assertGreater(result[1]['scan_invalid'], 0)
			row = result[1]['windows'][0]
			self.assertEqual(row['wikis']['FR']['dynamicRequests'], 99)
			self.assertEqual(row['fpm']['access_source'], 'truncated')
			self.assertEqual(row['fpm']['completed'], 0)
			self.assertNotIn('max_children_events_at', row['fpm'])
			path = record('20261213080000')
			data = json.loads(path.read_text())
			stamp = row['at']
			data['fpm_probe']['end_utc'] = data['observed_utc']
			match = collector.INCIDENT_NAME.fullmatch(path.name)
			for events, expected in (([], []), ([stamp-10, stamp], [stamp-10, stamp]),
					([stamp+1], None), ([stamp-901], None), ([stamp, stamp], None),
					([True], None), (['private-marker'], None), (None, None)):
				data['fpm_probe']['max_children_events_at'] = events
				_, projected = collector.project_incident(data, match, now)
				self.assertEqual(projected['fpm']['max_children_events_at'], expected)
			self.assertEqual(len(row['fpm']['slow_groups']), 1)
			self.assertNotIn('private-marker', json.dumps(result))
			self.assertNotIn('incident_id', json.dumps(result))
			self.assertTrue(result[1]['windows'][1]['recent_saturation'])
			collector.refresh_incident_reports(reports, archive, now)
			published = reports / 'incidents-2.json'
			self.assertEqual(json.loads(published.read_text()), result[1])
			self.assertEqual(published.stat().st_mode & 0o777, 0o600)
			self.assertEqual(collector.collect_incident_reports(root / 'missing', now)[0]['status'], 'unavailable')



	def test_api_post_claims_are_sample_only_and_preserve_errors(self):
		body = """Diagnostic détaillé
### FR ###
Requêtes pertinentes récentes
2026-12-13 08:59:51 CET | IP=192.0.2.1 | POST /w/api.php | HTTP=500 | bytes=123 | UA=Wikidebia lot publication and revision verification
2026-12-13 08:59:52 CET | IP=192.0.2.2 | POST /w/api.php | HTTP=200 | bytes=123 | UA=ChatGPT/-c (wikidebates:fr; User:ChatGPT) Pywikibot/10.0
2026-12-13 08:59:53 CET | IP=192.0.2.3 | POST /w/api.php | HTTP=500 | bytes=123 | UA=curl/8.14.1
2026-12-13 08:59:54 CET | IP=192.0.2.4 | POST /w/api.php | HTTP=200 | bytes=123
2026-12-13 08:59:55 CET | IP=192.0.2.5 | POST /w/api.php | HTTP=200 | bytes=123 | UA=ChatGPT/wikidebia_update Pywikibot/10.0
2026-12-13 08:59:56 CET | IP=192.0.2.6 | GET /w/api.php | HTTP=200 | bytes=123 | UA=Wikidebia lot publication and revision verification
2026-12-13 08:59:57 CET | IP=192.0.2.7 | POST /wiki/Other | HTTP=200 | bytes=123 | UA=Pywikibot/10.0
### EN ###
URL dynamiques les plus demandées
1 requête(s) | 1 IP | /w/api.php
""".encode()
		window = {'wikis': {'FR': {'rawTotalRequests': 10, 'totalRequests': 7, 'dynamicRequests': 7},
			'EN': {'rawTotalRequests': 1, 'totalRequests': 2}}}
		result = collector.project_incident_details(body, window)
		fr = result['wikis']['FR']
		self.assertEqual(fr['api_post_sample_claims'], dict(wikidebia_claimed=1, pywikibot_claimed=1,
			other_or_unknown=3, http_500=2))
		self.assertEqual(fr['sample_lines'], 7)
		self.assertEqual(fr['legacy_excluded_requests'], 3)
		self.assertEqual(fr['recognized_internal_excluded'], 3)
		self.assertEqual(fr['dynamic_requests'], 7)
		self.assertEqual(sum(r['sample_lines'] for r in fr['sample_groups'] if r['http_status'] == 500), 2)
		self.assertIsNone(result['wikis']['EN']['legacy_excluded_requests'])
		self.assertIsNone(result['wikis']['EN']['api_post_sample_claims'])
		self.assertNotIn('192.0.2.', json.dumps(result))
		self.assertNotIn('ChatGPT', json.dumps(result))
		self.assertNotIn('publication and revision', json.dumps(result))


	def test_request_detail_projection_and_bounds(self):
		with tempfile.TemporaryDirectory() as name:
			archive = Path(name).resolve()
			now = int(collector.datetime.datetime.fromisoformat('2026-12-14T09:00:00+00:00').timestamp())
			stamp = '20261213080000'
			eid = stamp + '-abcdef012345'
			path = archive / ('incident-' + eid + '-' + stamp + '-deadbeef-alert.json')
			path.write_text(json.dumps({'schema': 1, 'event': 'alert', 'incident_id': eid,
				'observed_utc': '2026-12-13T08:00:00+00:00', 'window_minutes': 5, 'pressure_active': True,
				'issues': [], 'wikis': {'FR': {'dynamicRequests': 99, 'rawTotalRequests': 105, 'totalRequests': 99}}}))
			path.chmod(0o600)
			details = path.with_suffix('.txt')
			details.write_text("""Instantané au déclenchement
Scoreboard mod_status : W=7, K=19, _=2
Requêtes Apache en cours — regroupées par vhost et chemin :
	5 worker(s) | wiki=FR | private-host | GET /w/index.php | modes=W=1, K=4 | clients=3
Diagnostic détaillé
===================
### FR ###
URL dynamiques les plus demandées
---------------------------------

25 requête(s) | 4 IP | /w/index.php?title=Sp%C3%A9cial%3AAjouterDonn%C3%A9es%2Fprivate-marker&token=private-marker
10 requête(s) | 2 IP | /wiki/Special:RunQuery/private-marker
5 requête(s) | 1 IP | /w/index.php?title=Attribut:private-marker&offset=2
4 requête(s) | 2 IP | /w/index.php?title=private-marker&action=history
3 requête(s) | 2 IP | /w/index.php?title=Special:private-marker

Requêtes pertinentes récentes
-----------------------------

2026-12-13 08:59:51 CET | IP=192.0.2.1 | GET /w/index.php?title=Special:FormEdit/private-marker | HTTP=200 | bytes=123 | UA=private-marker
2026-12-13 08:59:52 CET | IP=192.0.2.1 | GET /w/index.php?title=Special:FormEdit/private-marker | HTTP=200 | bytes=123 | UA=private-marker
2026-12-13 08:59:53 CET | IP=192.0.2.2 | GET /w/index.php?title=Special:FormEdit/private-marker | HTTP=429 | bytes=123 | UA=private-marker
""")
			details.chmod(0o600)
			report = collector.collect_incident_reports(archive, now)[1]
			result = report['windows'][0]['request_details']
			self.assertEqual(result['status'], 'observed')
			self.assertEqual(result['scoreboard_modes']['K'], 19)
			self.assertEqual(result['apache_groups'][0]['modes']['W'], 1)
			row = result['wikis']['FR']
			self.assertEqual(row['top_url_requests'], 47)
			self.assertEqual(row['recognized_internal_excluded'], 6)
			self.assertEqual(row['top_groups'][0]['special'], 'form-edit')
			self.assertEqual(row['top_groups'][2]['namespace'], 'property')
			self.assertTrue(row['top_groups'][2]['pagination'])
			self.assertEqual(row['top_groups'][3]['action'], 'history')
			self.assertEqual(row['top_groups'][4]['special'], 'other')
			self.assertEqual(row['sample_groups'][0]['sample_lines'], 2)
			self.assertEqual(row['sample_groups'][0]['sample_distinct_ips'], 1)
			self.assertEqual(row['sample_groups'][1]['http_status'], 429)
			self.assertNotIn('private-marker', json.dumps(result))
			self.assertNotIn('private-host', json.dumps(result))
			self.assertNotIn('192.0.2.', json.dumps(result))
			details.chmod(0o644)
			self.assertEqual(collector.collect_incident_reports(archive, now)[1]['windows'][0]['request_details']['status'], 'unavailable')
			details.unlink()
			details.symlink_to(path)
			self.assertEqual(collector.collect_incident_reports(archive, now)[1]['windows'][0]['request_details']['status'], 'unavailable')


if __name__ == '__main__':
	unittest.main(verbosity=2)
