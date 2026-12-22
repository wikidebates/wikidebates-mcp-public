#!/usr/bin/env python3
"""Offline durable-worker tests using an installed synthetic adapter."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('worker', Path(__file__).with_name('wikidebia-worker.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

ADAPTER = """
import fcntl
import json
import os
from pathlib import Path
import sys
import time
request = json.load(sys.stdin)
supports_handoff = Path('support-handoff').exists()
if '--project-lock-fd' in sys.argv:
	fd = int(sys.argv[sys.argv.index('--project-lock-fd') + 1])
	assert supports_handoff
	assert os.fstat(fd).st_ino == Path('.git/wikidebia-deploy.lock').stat().st_ino
	fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
	Path('inherited-lock-used').touch()
def emit(value):
	print(json.dumps(value), flush=True)
if request['operation'] == 'catalog':
	if supports_handoff:
		fd = int(os.environ['WIKIDEBIA_MCP_PROJECT_LOCK_FD'])
		assert os.fstat(fd).st_ino == Path('.git/wikidebia-deploy.lock').stat().st_ino
		fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		Path('catalog-lock-used').touch()
	emit({'ok': True, 'result': {'scope': 'wikidebates:wikidebia:operate', 'commands': ['doctor'],
		'inherited_project_lock': supports_handoff, 'idle_maintenance': supports_handoff}})
elif request['operation'] == 'maintenance':
	assert '--project-lock-fd' in sys.argv
	Path('maintenance-ran').touch()
	emit({'ok': True, 'result': {'expired': 0, 'reclaimed_bytes': 0, 'staging_removed': 0, 'skipped': 0}})
elif request.get('argv') == ['invalid']:
	print('not a protocol event', flush=True)
elif request.get('argv') == ['wait']:
	emit({'event': 'output', 'stream': 'stdout', 'text': 'first line'})
	until = time.monotonic() + 10
	while not Path('continue').exists() and time.monotonic() < until:
		time.sleep(0.02)
	emit({'event': 'output', 'stream': 'stderr', 'text': 'second line'})
	emit({'event': 'result', 'envelope': {'ok': True, 'result': {'returncode': 0}}})
else:
	emit({'ok': True, 'result': {'returncode': 3 if request.get('argv') == ['fail'] else 0}})
"""


class InstallationTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.root = Path(self.tmp.name).resolve()
		self.private = self.root / 'private'
		self.private.mkdir(mode=0o700)
		self.release = self.private / 'release-fixture'
		self.release.mkdir(mode=0o700)
		self.project = self.root / 'project'
		self.project.mkdir()
		self.profile = self.release / 'worker.local.json'
		self.row = {'account': 'fixture', 'spool': str(self.private / 'spool'), 'project': str(self.project)}

	def write(self, row=None):
		module.atomic_json(self.profile, self.row if row is None else row)

	def test_valid(self):
		self.write()
		self.assertEqual(module.load_installation(self.release),
			('fixture', self.private / 'spool', self.project))

	def test_missing(self):
		with self.assertRaises(OSError):
			module.load_installation(self.release)


	def test_release_marker_legacy_and_split(self):
		marker = self.release / 'SOURCE_COMMIT'
		marker.write_text('a' * 40 + '\n')
		marker.chmod(0o600)
		self.assertEqual(module.release_commit(self.release), 'a' * 40)
		if os.getuid() == 0 or os.getgid() == 0:
			self.skipTest('non-root release owner and group fixture required')
		# Use real file modes and ownership, simulating the distinct runtime UID.
		code = self.release / 'wikidebia-worker.py'
		code.write_text('# synthetic code identity\n')
		code.chmod(0o640)
		self.private.chmod(0o750)
		self.release.chmod(0o750)
		marker.chmod(0o640)
		runtime_uid = 5001 if os.getuid() != 5001 else 5002
		with patch.object(module, '__file__', str(code)), patch.object(module.os, 'geteuid', return_value=runtime_uid):
			self.assertEqual(module.release_commit(self.release), 'a' * 40)
			marker.chmod(0o644)
			with self.assertRaises(PermissionError):
				module.release_commit(self.release)
			marker.chmod(0o640)
			marker.write_text('b' * 40 + '\nextra')
			with self.assertRaises(PermissionError):
				module.release_commit(self.release)
			marker.unlink()
			marker.symlink_to(code)
			with self.assertRaises(OSError):
				module.release_commit(self.release)

	def test_unsafe_profile(self):
		self.write()
		self.profile.chmod(0o644)
		with self.assertRaises(PermissionError):
			module.load_installation(self.release)
		self.profile.unlink()
		target = self.release / 'other.json'
		module.atomic_json(target, self.row)
		self.profile.symlink_to(target)
		with self.assertRaises(OSError):
			module.load_installation(self.release)
		self.profile.unlink()
		os.link(target, self.profile)
		with self.assertRaises(PermissionError):
			module.load_installation(self.release)

	def test_invalid_profile_values(self):
		for changes in ({'extra': True}, {'account': ''}, {'account': 12},
			{'spool': 'relative'}, {'spool': str(self.root / 'outside')},
			{'spool': str(self.release)}, {'spool': str(self.private / 'current')},
			{'project': str(self.release)}, {'project': str(self.root / 'missing')},
			{'project': str(self.project) + '/..'}, {'project': False}):
			with self.subTest(changes=changes):
				self.write(dict(self.row, **changes))
				with self.assertRaises(ValueError):
					module.load_installation(self.release)


class WorkerTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.root = Path(self.tmp.name).resolve()
		self.private = self.root / 'private'
		self.private.mkdir(mode=0o700)
		self.project = self.root / "Wikidéb'IA"
		(self.project / 'deploy').mkdir(parents=True)
		(self.project / '.venv/bin').mkdir(parents=True)
		(self.project / '.venv/bin/python').symlink_to(sys.executable)
		(self.project / 'deploy/mcp_kit.py').write_text(ADAPTER)
		self.git('init', '-q')
		self.git('config', 'user.name', 'Fixture')
		self.git('config', 'user.email', 'fixture@example.test')
		self.git('add', 'deploy/mcp_kit.py')
		self.git('commit', '-qm', 'Fixture')
		self.worker = module.Worker(self.private / 'spool', self.project)
		self.worker.initialize()
		self.counter = 0

	def git(self, *args):
		return subprocess.check_output(['/usr/bin/git', '-C', str(self.project), *args],
			env=dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null'), text=True).strip()

	def submit(self, argv):
		self.counter += 1
		job_id = f'{self.counter:032x}'
		path = self.worker.jobs / job_id
		path.mkdir(mode=0o700)
		now = int(time.time())
		identity = {'version': 1, 'id': job_id, 'owner': 'a' * 64, 'created': now}
		module.atomic_json(path / 'request.json', dict(identity, payload={'operation': 'command.run', 'argv': argv}))
		module.atomic_json(path / 'status.json', dict(identity, state='queued', updated=now, operation='command.run'))
		return path

	def state(self, path):
		return module.read_json(path / 'status.json', module.MAX_STATE)

	def test_legacy_final_envelope_and_catalog(self):
		path = self.submit(['doctor'])
		self.assertEqual(self.worker.run(), 'ready')
		self.assertEqual(self.state(path)['state'], 'succeeded')
		self.assertEqual(module.read_json(path / 'result.json', module.MAX_RESULT)['result']['returncode'], 0)
		snapshot = module.read_json(self.worker.directory / 'catalog.json', module.MAX_RESULT)
		self.assertEqual(snapshot['kit_commit'], self.git('rev-parse', 'HEAD'))
		self.assertEqual(snapshot['catalog']['commands'], ['doctor'])

	def test_nonzero_command_is_not_success(self):
		path = self.submit(['fail'])
		self.worker.run()
		self.assertEqual(self.state(path)['state'], 'failed')
		self.assertEqual(self.state(path)['returncode'], 3)

	def test_restart_never_replays_previous_claim(self):
		path = self.submit(['doctor'])
		sha = self.worker.refresh_catalog()
		with module.locked(self.worker.directory / 'worker.lock'):
			self.worker.claim(sha)
		self.worker.run()
		self.assertEqual(self.state(path)['state'], 'interrupted')
		self.assertFalse((path / 'result.json').exists())
		self.worker.run()
		self.assertEqual(self.state(path)['state'], 'interrupted')

	def test_progressive_output_before_completion(self):
		path = self.submit(['wait'])
		thread = threading.Thread(target=self.worker.run)
		thread.start()
		try:
			until = time.monotonic() + 5
			while time.monotonic() < until:
				if (path / 'output.ndjson').exists() and (path / 'output.ndjson').stat().st_size:
					break
				time.sleep(0.02)
			self.assertEqual(self.state(path)['state'], 'running')
			self.assertIn('first line', (path / 'output.ndjson').read_text())
			self.assertFalse((path / 'result.json').exists())
		finally:
			(self.project / 'continue').touch()
			thread.join(12)
		self.assertFalse(thread.is_alive())
		self.assertEqual(self.state(path)['state'], 'succeeded')
		self.assertEqual(self.state(path)['events'], 2)

	def test_protocol_failure_is_unknown_not_replayed(self):
		path = self.submit(['invalid'])
		self.worker.run()
		self.assertEqual(self.state(path)['state'], 'interrupted')
		self.assertEqual(self.state(path)['reason'], 'result_unknown')
		self.assertFalse((path / 'result.json').exists())

	def test_output_bound_does_not_stop_command(self):
		path = self.submit(['wait'])
		(self.project / 'continue').touch()
		with patch.object(module, 'MAX_LOG_BYTES', 1):
			self.worker.run()
		self.assertEqual(self.state(path)['state'], 'succeeded')
		self.assertTrue(self.state(path)['log_truncated'])

	def test_mismatched_owner_is_not_executed(self):
		path = self.submit(['doctor'])
		request = module.read_json(path / 'request.json', module.MAX_REQUEST)
		module.atomic_json(path / 'request.json', dict(request, owner='b' * 64))
		self.worker.run()
		self.assertEqual(self.state(path)['state'], 'failed')
		self.assertFalse((path / 'result.json').exists())

	def test_busy_worker_leaves_queue_untouched(self):
		path = self.submit(['doctor'])
		with module.locked(self.worker.directory / 'worker.lock'):
			self.assertEqual(self.worker.run(), 'busy')
		self.assertEqual(self.state(path)['state'], 'queued')

	def test_completed_upload_request_is_compacted(self):
		path = self.submit(['doctor'])
		row = self.state(path)
		row.update(operation='file.put', request_sha256='e' * 64, state='succeeded')
		request = module.read_json(path / 'request.json', module.MAX_REQUEST)
		request['payload'] = {'operation': 'file.put', 'content_base64': 'YQ=='}
		module.atomic_json(path / 'request.json', request)
		module.atomic_json(path / 'status.json', row)
		self.worker.run()
		self.assertFalse((path / 'request.json').exists())
		self.assertEqual(self.state(path)['request_sha256'], 'e' * 64)

	def test_retention_preserves_idempotency_and_uncertain_jobs(self):
		now = int(time.time())
		cases = [
			('file.read', 'succeeded', module.RETENTION_FILE + 1, True),
			('command.run', 'succeeded', module.RETENTION_COMMAND + 1, True),
			('command.run', 'failed', module.RETENTION_COMMAND + 1, True),
			('command.help', 'cancelled', module.RETENTION_COMMAND + 1, True),
			('command.run', 'interrupted', module.RETENTION_COMMAND + 1, False),
			('command.run', 'running', module.RETENTION_COMMAND + 1, False),
			('file.read', 'succeeded', module.RETENTION_FILE - 1, False),
		]
		for operation, state, age, retired in cases:
			with self.subTest(operation=operation, state=state, age=age):
				path = self.submit(['doctor'])
				row = dict(self.state(path), operation=operation, state=state,
					created=now-age-2, finished=now-age, request_sha256='e' * 64)
				module.atomic_json(path / 'status.json', row)
				module.atomic_json(path / 'result.json', {'ok': True, 'result': {}})
				(path / 'output.ndjson').touch(mode=0o600)
				self.worker.retire_completed(now)
				self.assertEqual('retired_at' in self.state(path), retired)
				self.assertEqual(self.state(path)['state'], state)
				self.assertEqual(self.state(path)['request_sha256'], 'e' * 64)
				for name in ('request.json', 'result.json', 'output.ndjson'):
					self.assertEqual((path / name).exists(), not retired)
				if retired:
					# Simulate a crash after status publication, before deletion.
					(path / 'output.ndjson').touch(mode=0o600)
					self.worker.retire_completed(now)
					self.assertFalse((path / 'output.ndjson').exists())


	def test_retention_reports_actual_cleanup_and_no_double_count(self):
		path = self.submit(['doctor'])
		now = int(time.time())
		row = dict(self.state(path), state='succeeded', created=now-module.RETENTION_COMMAND-10,
			finished=now-module.RETENTION_COMMAND-1, request_sha256='e' * 64)
		module.atomic_json(path / 'status.json', row)
		module.atomic_json(path / 'result.json', {'ok': True, 'result': {}})
		(path / 'output.ndjson').write_bytes(b'12345')
		names = ('request.json', 'result.json', 'output.ndjson')
		size = sum((path / name).stat().st_size for name in names)
		self.assertEqual(self.worker.retire_completed(now),
			{'archived': 1, 'removed_files': 3, 'reclaimed_bytes': size})
		self.assertEqual(self.worker.retire_completed(now),
			{'archived': 0, 'removed_files': 0, 'reclaimed_bytes': 0})
		(path / 'output.ndjson').write_bytes(b'12')
		self.assertEqual(self.worker.retire_completed(now),
			{'archived': 0, 'removed_files': 1, 'reclaimed_bytes': 2})

	def test_maintenance_observations_survive_restart_and_catalog_only(self):
		(self.project / 'support-handoff').touch()
		self.assertEqual(self.worker.run(), 'ready')
		status = module.read_json(self.worker.directory / 'worker-status.json', module.MAX_STATE)
		reports = status['maintenance']
		self.assertEqual(reports['retention']['status'], 'succeeded')
		self.assertEqual(reports['retention']['archived'], 0)
		self.assertEqual(reports['transfers']['status'], 'succeeded')
		self.assertEqual(reports['transfers']['expired'], 0)
		worker = module.Worker(self.worker.directory, self.project)
		self.assertEqual(worker.run(catalog_only=True), 'ready')
		self.assertEqual(module.read_json(worker.directory / 'worker-status.json', module.MAX_STATE)['maintenance'], reports)

	def test_maintenance_failure_and_partial_results_are_truthful(self):
		def fail():
			raise OSError('private diagnostic must not be copied')
		self.worker.observe_maintenance('retention', fail)
		self.worker.observe_maintenance('transfers', lambda: {
			'expired': 2, 'reclaimed_bytes': 50, 'staging_removed': 1, 'skipped': 3,
			'private_path': '/private/not-public'})
		self.worker.health('ready')
		status = module.read_json(self.worker.directory / 'worker-status.json', module.MAX_STATE)['maintenance']
		self.assertEqual(set(status['retention']), {'updated', 'status'})
		self.assertEqual(status['retention']['status'], 'failed')
		self.assertEqual(status['transfers']['status'], 'partial')
		self.assertEqual(status['transfers']['skipped'], 3)
		self.assertNotIn('private_path', status['transfers'])
		for invalid in ({}, {'archived': True, 'removed_files': 0, 'reclaimed_bytes': 0},
				{'archived': -1, 'removed_files': 0, 'reclaimed_bytes': 0}):
			self.worker.observe_maintenance('retention', lambda: invalid)
			self.assertEqual(self.worker.maintenance_status['retention']['status'], 'failed')
		self.assertEqual(module.maintenance_snapshot({'retention': {'updated': 1,
			'status': 'succeeded', 'archived': 0}}), {})

	def test_retention_failure_does_not_consume_or_block_an_editorial_job(self):
		path = self.submit(['doctor'])
		with patch.object(self.worker, 'retire_completed', side_effect=OSError('synthetic')):
			self.assertEqual(self.worker.run(), 'ready')
		self.assertEqual(self.state(path)['state'], 'succeeded')
		status = module.read_json(self.worker.directory / 'worker-status.json', module.MAX_STATE)
		self.assertEqual(status['maintenance']['retention']['status'], 'failed')

	def test_legacy_record_without_digest_is_not_retired(self):
		path = self.submit(['doctor'])
		now = int(time.time())
		module.atomic_json(path / 'status.json', dict(self.state(path),
			state='succeeded', created=now-module.RETENTION_COMMAND-10,
			finished=now-module.RETENTION_COMMAND-1))
		self.worker.retire_completed(now)
		self.assertNotIn('retired_at', self.state(path))
		self.assertTrue((path / 'request.json').exists())

	def test_catalog_only_never_executes_or_recovers_jobs(self):
		queued = self.submit(['doctor'])
		running = self.submit(['doctor'])
		row = self.state(running)
		module.atomic_json(running / 'status.json', dict(row, state='running'))
		self.assertEqual(self.worker.run(catalog_only=True), 'ready')
		self.assertEqual(self.state(queued)['state'], 'queued')
		self.assertEqual(self.state(running)['state'], 'running')
		self.assertFalse((queued / 'result.json').exists())
		self.assertFalse((running / 'result.json').exists())

	def test_busy_project_leaves_job_queued(self):
		path = self.submit(['doctor'])
		with self.worker.project_lock():
			self.assertEqual(self.worker.run(), 'project_busy')
			self.assertEqual(self.state(path)['state'], 'queued')
			self.assertFalse((path / 'output.ndjson').exists())
		self.assertEqual(self.worker.run(), 'ready')
		self.assertEqual(self.state(path)['state'], 'succeeded')

	def test_unvalidated_checkout_does_not_claim(self):
		path = self.submit(['doctor'])
		marker = self.project / '.state/deployed-commit'
		marker.parent.mkdir()
		marker.write_text('a' * 40 + '\n')
		marker.chmod(0o600)
		self.assertEqual(self.worker.run(), 'unavailable')
		self.assertEqual(self.state(path)['state'], 'queued')
		marker.write_text(self.git('rev-parse', 'HEAD') + '\n')
		self.assertEqual(self.worker.run(), 'ready')
		self.assertEqual(self.state(path)['state'], 'succeeded')

	def test_handoff_protects_active_job_and_runs_idle_maintenance(self):
		(self.project / 'support-handoff').touch()
		path = self.submit(['wait'])
		thread = threading.Thread(target=self.worker.run)
		thread.start()
		try:
			until = time.monotonic() + 5
			while time.monotonic() < until:
				if (self.project / 'inherited-lock-used').exists():
					break
				time.sleep(0.02)
			self.assertTrue((self.project / 'inherited-lock-used').exists())
			self.assertEqual(self.state(path)['state'], 'running')
			with self.assertRaises(BlockingIOError):
				with self.worker.project_lock():
					pass
			self.assertFalse((self.project / 'maintenance-ran').exists())
		finally:
			(self.project / 'continue').touch()
			thread.join(12)
		self.assertFalse(thread.is_alive())
		self.assertEqual(self.state(path)['state'], 'succeeded')
		self.assertTrue((self.project / 'maintenance-ran').exists())
		with self.worker.project_lock():
			pass

	def test_catalog_only_skips_maintenance_even_if_supported(self):
		(self.project / 'support-handoff').touch()
		self.assertEqual(self.worker.run(catalog_only=True), 'ready')
		self.assertTrue((self.project / 'catalog-lock-used').exists())
		self.assertFalse((self.project / 'maintenance-ran').exists())

	def test_first_catalog_after_legacy_revision_uses_same_lock(self):
		self.assertEqual(self.worker.run(catalog_only=True), 'ready')
		self.assertFalse((self.project / 'catalog-lock-used').exists())
		(self.project / 'support-handoff').touch()
		self.git('commit', '--allow-empty', '-qm', 'New adapter revision')
		self.assertEqual(self.worker.run(catalog_only=True), 'ready')
		self.assertTrue((self.project / 'catalog-lock-used').exists())
		row = module.read_json(self.worker.directory / 'catalog.json', module.MAX_RESULT)
		self.assertTrue(row['catalog']['inherited_project_lock'])

	def test_missing_adapter_does_not_claim(self):
		path = self.submit(['doctor'])
		(self.project / 'deploy/mcp_kit.py').unlink()
		self.assertEqual(self.worker.run(), 'unavailable')
		self.assertEqual(self.state(path)['state'], 'queued')


if __name__ == '__main__':
	unittest.main(verbosity=2)
