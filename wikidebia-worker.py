#!/usr/bin/env python3
"""Persistent local executor for the reviewed, installed Wikidéb’IA adapter.

The PHP endpoint only writes request records and reads status/results. No shell,
arbitrary executable, project root or environment is supplied by an MCP caller.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import tempfile
import time

SCOPE = 'wikidebates:wikidebia:operate'
MAX_REQUEST = 2 * 1024 * 1024
MAX_RESULT = 2 * 1024 * 1024
MAX_STATE = 8192
MAX_EVENT = 8192
MAX_LOG_BYTES = 16 * 1024 * 1024
RETENTION_COMMAND = 30 * 24 * 60 * 60
RETENTION_FILE = 24 * 60 * 60
RETENTION_INTERVAL = 60
MAINTENANCE_INTERVAL = 600
MAINTENANCE_COUNTERS = {
	'retention': ('archived', 'removed_files', 'reclaimed_bytes'),
	'transfers': ('expired', 'reclaimed_bytes', 'staging_removed', 'skipped'),
}
STATES = {'queued', 'running', 'succeeded', 'failed', 'interrupted', 'cancelled'}


def hex_id(value, size):
	return isinstance(value, str) and re.fullmatch('[a-f0-9]{' + str(size) + '}', value) is not None


def private_dir(path, *, create=False):
	if create:
		path.mkdir(mode=0o700, exist_ok=True)
	info = path.lstat()
	if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or path.resolve() != path:
		raise PermissionError('unsafe private directory')


def safe_open(path, flags, limit=None):
	fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
	try:
		info = os.fstat(fd)
		if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
				or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
				or (limit is not None and info.st_size > limit)):
			raise PermissionError('unsafe private file')
		return fd
	except BaseException:
		os.close(fd)
		raise


def read_json(path, limit):
	fd = safe_open(path, os.O_RDONLY, limit)
	with os.fdopen(fd, 'rb') as stream:
		raw = stream.read(limit + 1)
	if len(raw) > limit:
		raise ValueError('record too large')
	return json.loads(raw)


def sync_directory(path):
	fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		os.fsync(fd)
	finally:
		os.close(fd)


def encode(value):
	return (json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def atomic_json(path, value, limit=MAX_STATE):
	raw = encode(value)
	if len(raw) > limit:
		raise ValueError('record too large')
	fd, name = tempfile.mkstemp(prefix='.record-', dir=path.parent)
	try:
		with os.fdopen(fd, 'wb') as stream:
			stream.write(raw)
			stream.flush()
			os.fsync(stream.fileno())
		os.replace(name, path)
		sync_directory(path.parent)
	finally:
		Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def locked(path, *, nonblocking=False):
	fd = safe_open(path, os.O_RDWR | os.O_CREAT)
	try:
		fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
		yield fd
	finally:
		os.close(fd)


def permitted_operation(value):
	return isinstance(value, str) and (
		value in {'command.run', 'command.help'} or
		re.fullmatch(r'file\.[a-z][a-z0-9_.-]{0,63}', value) is not None
	)


def state_valid(value, job_id):
	return (isinstance(value, dict) and value.get('version') == 1
		and value.get('id') == job_id and hex_id(value.get('owner'), 64)
		and type(value.get('created')) is int and value['created'] > 0
		and type(value.get('updated')) is int and value['updated'] >= value['created']
		and value.get('state') in STATES and permitted_operation(value.get('operation')))


def request_valid(value, state):
	return (isinstance(value, dict)
		and set(value) == {'version', 'id', 'owner', 'created', 'payload'}
		and value['version'] == 1 and value['id'] == state['id']
		and value['owner'] == state['owner'] and value['created'] == state['created']
		and isinstance(value['payload'], dict)
		and value['payload'].get('operation') == state['operation'])


def envelope_valid(value):
	if not isinstance(value, dict):
		return False
	if value.get('ok') is True:
		return set(value) == {'ok', 'result'} and isinstance(value['result'], dict)
	if value.get('ok') is False:
		return set(value) == {'ok', 'error'} and isinstance(value['error'], str) and len(value['error']) <= 1024
	return False


def maintenance_counters(kind, value):
	# A fixed, bounded projection; never copy paths or diagnostics.
	if not isinstance(value, dict):
		return None
	keys = MAINTENANCE_COUNTERS[kind]
	if any(type(value.get(key)) is not int or not 0 <= value[key] <= 2**63 - 1
			for key in keys):
		return None
	return {key: value[key] for key in keys}


def maintenance_snapshot(value):
	if not isinstance(value, dict):
		return {}
	result = {}
	for kind in MAINTENANCE_COUNTERS:
		row = value.get(kind)
		if not isinstance(row, dict):
			continue
		updated = row.get('updated')
		if type(updated) is not int or not 0 < updated <= 2**63 - 1:
			continue
		if row.get('status') == 'failed':
			result[kind] = {'updated': updated, 'status': 'failed'}
			continue
		counts = maintenance_counters(kind, row)
		if counts is None:
			continue
		status = 'partial' if kind == 'transfers' and counts['skipped'] else 'succeeded'
		if row.get('status') == status:
			result[kind] = {'updated': updated, 'status': status, **counts}
	return result


class Worker:
	def __init__(self, directory, project):
		self.directory = directory
		self.project = project
		self.jobs = directory / 'jobs'
		self.maintenance_status = {}

	def initialize(self):
		private_dir(self.directory.parent)
		private_dir(self.directory, create=True)
		private_dir(self.jobs, create=True)
		for name in ('queue.lock', 'worker.lock'):
			fd = safe_open(self.directory / name, os.O_RDWR | os.O_CREAT)
			os.close(fd)

	def records(self):
		for path in sorted(self.jobs.iterdir()):
			if not hex_id(path.name, 32):
				continue
			try:
				private_dir(path)
				state = read_json(path / 'status.json', MAX_STATE)
				if state_valid(state, path.name):
					yield path, state
			except (OSError, ValueError, TypeError):
				# A malformed record cannot authorize execution.
				continue

	def save(self, path, previous, **changes):
		value = dict(previous, **changes)
		value['updated'] = max(previous['updated'], int(time.time()))
		atomic_json(path / 'status.json', value)
		return value

	def recover(self):
		# Only the process holding worker.lock may recover orphaned claims.
		# No previous running record is ever returned to queued.
		with locked(self.directory / 'queue.lock'):
			for path, state in self.records():
				if state['state'] == 'running':
					state = self.save(path, state, state='interrupted',
						reason='worker_restarted', finished=int(time.time()))
				self.compact_completed_request(path, state)

	def claim(self, kit_commit):
		with locked(self.directory / 'queue.lock'):
			rows = sorted(self.records(), key=lambda row: (row[1]['created'], row[1]['id']))
			for path, state in rows:
				if state['state'] != 'queued':
					continue
				try:
					request = read_json(path / 'request.json', MAX_REQUEST)
					if not request_valid(request, state):
						raise ValueError('request mismatch')
				except (OSError, ValueError, TypeError):
					self.save(path, state, state='failed', reason='invalid_request_record',
						finished=int(time.time()))
					continue
				now = int(time.time())
				state = self.save(path, state, state='running', started=now,
					kit_commit=kit_commit, output_bytes=0, events=0, log_truncated=False)
				return path, state, request['payload']
		return None

	@contextlib.contextmanager
	def project_lock(self):
		# The same lock is used by the installed kit and its Debian updater.
		path = self.project / '.git' / 'wikidebia-deploy.lock'
		if path.parent.resolve() != path.parent:
			raise PermissionError('unsafe deployment lock directory')
		fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
		try:
			info = os.fstat(fd)
			target = path.lstat()
			if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
					or info.st_nlink != 1 or info.st_mode & 0o022
					or (info.st_dev, info.st_ino) != (target.st_dev, target.st_ino)
					or not stat.S_ISREG(target.st_mode)):
				raise PermissionError('unsafe deployment lock')
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
			yield fd
		finally:
			os.close(fd)

	def validated_revision(self):
		# Called with project_lock held. A failed post-merge installation
		# must not run a job with partially installed dependencies.
		sha = self.revision()
		marker = self.project / '.state' / 'deployed-commit'
		if marker.exists() or marker.is_symlink():
			if marker.parent.resolve() != marker.parent:
				raise PermissionError('unsafe deployment marker directory')
			fd = safe_open(marker, os.O_RDONLY, 128)
			with os.fdopen(fd, 'rb') as stream:
				validated = stream.read(129).decode('ascii').strip()
			if validated != sha:
				raise ValueError('kit deployment is not validated')
		# Legacy installations without the marker remain supported.
		return sha

	def command(self, stream=False, project_fd=None):
		python = self.project / '.venv/bin/python'
		adapter = self.project / 'deploy/mcp_kit.py'
		if self.project.resolve() != self.project or not python.is_file() or not adapter.is_file() or adapter.is_symlink() or adapter.resolve() != adapter:
			raise FileNotFoundError('installed adapter unavailable')
		args = [str(python), '-E', '-s', '-u', str(adapter)] + (['--stream'] if stream else [])
		if project_fd is not None:
			args.extend(['--project-lock-fd', str(project_fd)])
		return args

	def revision(self):
		result = subprocess.run(
			['/usr/bin/git', '-C', str(self.project), 'rev-parse', '--verify', 'HEAD'],
			stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
			timeout=10, check=True,
		)
		sha = result.stdout.decode('ascii').strip()
		if not hex_id(sha, 40):
			raise ValueError('invalid kit revision')
		return sha

	def refresh_catalog(self, project_fd=None, worker_fd=None):
		if project_fd is None:
			with self.project_lock() as fd:
				return self.refresh_catalog(fd, worker_fd)
		sha = self.validated_revision()
		command = self.command()
		try:
			old = read_json(self.directory / 'catalog.json', MAX_RESULT)
			if old.get('kit_commit') == sha and isinstance(old.get('catalog'), dict):
				return sha
		except (OSError, ValueError, TypeError, AttributeError):
			pass
		# Only this short discovery operation has a deadline. Command jobs do not.
		# No new CLI flag at cold discovery: older adapters ignore this
		# launcher-only environment; new ones adopt the inherited lock.
		env = dict(os.environ, WIKIDEBIA_MCP_PROJECT_LOCK_FD=str(project_fd))
		fds = (project_fd,) if worker_fd is None else (worker_fd, project_fd)
		with tempfile.TemporaryFile() as output:
			run = subprocess.run(command, input=encode({'operation': 'catalog'}),
				stdout=output, stderr=subprocess.DEVNULL, cwd=self.project, env=env,
				pass_fds=fds, timeout=60, check=False)
			output.seek(0)
			raw = output.read(MAX_RESULT + 1)
		if run.returncode != 0 or len(raw) > MAX_RESULT or self.validated_revision() != sha:
			raise ValueError('catalog unavailable')
		envelope = json.loads(raw)
		if not envelope_valid(envelope) or not envelope['ok']:
			raise ValueError('invalid catalog envelope')
		catalog = envelope['result']
		if catalog.get('scope') != SCOPE or not isinstance(catalog.get('commands'), list):
			raise ValueError('invalid catalog')
		atomic_json(self.directory / 'catalog.json', {'version': 1, 'kit_commit': sha,
			'updated': int(time.time()), 'catalog': catalog}, MAX_RESULT)
		return sha

	def execute(self, path, state, payload, worker_fd, project_fd=None):
		result = None
		protocol_error = False
		output_bytes = 0
		events = 0
		truncated = False
		last_save = time.monotonic()
		# Create the append-only, private log before invoking the operation.
		try:
			log_fd = safe_open(path / 'output.ndjson', os.O_WRONLY | os.O_CREAT | os.O_EXCL)
			with os.fdopen(log_fd, 'wb', buffering=0) as log, tempfile.TemporaryFile() as request:
				request.write(encode(payload))
				request.seek(0)
				fds = (worker_fd,) if project_fd is None else (worker_fd, project_fd)
				with subprocess.Popen(self.command(stream=True, project_fd=project_fd), cwd=self.project,
						stdin=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
						shell=False, pass_fds=fds) as process:
					# The adapter owns validation, execution, and output sanitization.
					# Its legacy single JSON response is supported during migration.
					while True:
						raw = process.stdout.readline(MAX_RESULT + 1)
						if not raw:
							break
						if len(raw) > MAX_RESULT:
							protocol_error = True
							while raw and not raw.endswith(b'\n'):
								raw = process.stdout.readline(MAX_RESULT + 1)
							continue
						try:
							event = json.loads(raw)
							if not isinstance(event, dict):
								raise ValueError('invalid event')
							if event.get('event') == 'output':
								if (result is not None or set(event) != {'event', 'stream', 'text'}
										or event['stream'] not in {'stdout', 'stderr'}
										or not isinstance(event['text'], str)
										or len(event['text'].encode('utf-8')) > MAX_EVENT):
									raise ValueError('invalid output event')
								line = encode(event)
								if not truncated and output_bytes + len(line) <= MAX_LOG_BYTES:
									log.write(line)
									output_bytes += len(line)
									events += 1
								else:
									truncated = True
							else:
								envelope = event.get('envelope') if set(event) == {'event', 'envelope'} and event['event'] == 'result' else event
								if result is not None or not envelope_valid(envelope):
									raise ValueError('invalid result event')
								result = envelope
						except (ValueError, TypeError, UnicodeError):
							protocol_error = True
						if time.monotonic() - last_save >= 2:
							state = self.save(path, state, output_bytes=output_bytes,
								events=events, log_truncated=truncated)
							last_save = time.monotonic()
					returncode = process.wait()
				os.fsync(log.fileno())
			changes = {'finished': int(time.time()), 'output_bytes': output_bytes,
				'events': events, 'log_truncated': truncated, 'adapter_returncode': returncode}
			if protocol_error or result is None or (result.get('ok') is True and returncode != 0):
				return self.save(path, state, state='interrupted', reason='result_unknown', **changes)
			atomic_json(path / 'result.json', result, MAX_RESULT)
			if result['ok']:
				code = result['result'].get('returncode') if payload['operation'] == 'command.run' else 0
				if type(code) is not int:
					return self.save(path, state, state='interrupted', reason='result_unknown', **changes)
				changes['returncode'] = code
				return self.save(path, state, state='succeeded' if code == 0 else 'failed',
					reason='complete' if code == 0 else 'command_failed', **changes)
			return self.save(path, state, state='failed', reason='adapter_rejected', **changes)
		except (OSError, ValueError, TypeError, subprocess.SubprocessError):
			# Even an I/O failure after a possible publication is not permission
			# to repeat it. The operator/kit must reconcile the previous result.
			return self.save(path, state, state='interrupted', reason='execution_unknown',
				finished=int(time.time()), output_bytes=output_bytes, events=events,
				log_truncated=truncated)

	def compact_completed_request(self, path, state):
		# Preserve permanent idempotency in status, but not a second base64
		# copy of each already processed upload chunk.
		if state.get('state') not in {'succeeded', 'failed', 'interrupted', 'cancelled'} or not hex_id(state.get('request_sha256'), 64):
			return
		try:
			request = read_json(path / 'request.json', MAX_REQUEST)
			if (request_valid(request, state) and state['operation'].startswith('file.')
					and any(key in request['payload'] for key in ('content_base64', 'content_text'))):
				(path / 'request.json').unlink()
				sync_directory(path)
		except (OSError, ValueError, TypeError):
			pass

	def retire_completed(self, now=None):
		# Retain the original job directory and status forever, including on
		# rollback to older gateways. Never delete an idempotency key.
		now = int(time.time()) if now is None else now
		counts = {'archived': 0, 'removed_files': 0, 'reclaimed_bytes': 0}
		with locked(self.directory / 'queue.lock'):
			for path, state in self.records():
				if state['state'] not in {'succeeded', 'failed', 'cancelled'}:
					continue
				if not hex_id(state.get('request_sha256'), 64):
					continue
				finished = state.get('finished')
				if type(finished) is not int or finished < state['created']:
					continue
				if 'retired_at' not in state:
					age = RETENTION_FILE if state['operation'].startswith('file.') else RETENTION_COMMAND
					if now - finished < age:
						continue
					# Publish the permanent status before removing any payload.
					# A crash after this point can only leave extra retained data.
					state = self.save(path, state, retired_at=now)
					counts['archived'] += 1
				if type(state['retired_at']) is not int or state['retired_at'] < finished:
					continue
				removed = False
				for name in ('request.json', 'result.json', 'output.ndjson'):
					try:
						item = path / name
						info = item.lstat()
						item.unlink()
						removed = True
						counts['removed_files'] += 1
						# Logical bytes of deleted records, not filesystem free space.
						if stat.S_ISREG(info.st_mode):
							counts['reclaimed_bytes'] += info.st_size
					except FileNotFoundError:
						pass
				if removed:
					sync_directory(path)
		return counts

	def maintenance(self, worker_fd, project_fd):
		# A fixed optional control operation, not a queued editorial task.
		# The kit owns the cleanup policy and all path validation.
		try:
			with tempfile.TemporaryFile() as output:
				run = subprocess.run(self.command(project_fd=project_fd),
					input=encode({'operation': 'maintenance'}), stdout=output,
					stderr=subprocess.DEVNULL, cwd=self.project,
					pass_fds=(worker_fd, project_fd), timeout=60, check=False)
				output.seek(0)
				raw = output.read(MAX_RESULT + 1)
			if run.returncode != 0 or len(raw) > MAX_RESULT:
				return None
			result = json.loads(raw)
			if envelope_valid(result) and result['ok']:
				return maintenance_counters('transfers', result['result'])
		except (OSError, ValueError, TypeError, UnicodeError, subprocess.SubprocessError):
			pass
		return None

	def load_maintenance(self):
		# Preserve the last observation through worker restarts and catalog-only
		# runs, without creating an additional log or retention receipt.
		try:
			row = read_json(self.directory / 'worker-status.json', MAX_STATE)
			self.maintenance_status = maintenance_snapshot(row.get('maintenance')) if isinstance(row, dict) else {}
		except (OSError, ValueError, TypeError, UnicodeError):
			self.maintenance_status = {}

	def observe_maintenance(self, kind, callback):
		try:
			counts = maintenance_counters(kind, callback())
		except (OSError, ValueError, TypeError, UnicodeError, subprocess.SubprocessError):
			counts = None
		status = 'failed' if counts is None else (
			'partial' if kind == 'transfers' and counts['skipped'] else 'succeeded')
		# On failure, effects may be partial; never report invented zero counts.
		self.maintenance_status[kind] = {
			'updated': int(time.time()), 'status': status, **(counts or {})}

	def health(self, status, sha=None):
		row = {'version': 1, 'status': status, 'kit_commit': sha, 'updated': int(time.time())}
		try:
			row['mcp_commit'] = release_commit(Path(__file__).resolve().parent)
		except (OSError, ValueError, UnicodeError):
			pass
		if self.maintenance_status:
			row['maintenance'] = maintenance_snapshot(self.maintenance_status)
		atomic_json(self.directory / 'worker-status.json', row)

	def run(self, serve=False, release_changed=lambda: False, catalog_only=False):
		self.initialize()
		try:
			with locked(self.directory / 'worker.lock', nonblocking=True) as worker_fd:
				self.load_maintenance()
				next_retention = 0
				next_maintenance = 0
				if not catalog_only:
					self.recover()
				while True:
					# Finish the claimed job first. Restart only at a safe boundary
					# when the atomic active MCP release changes.
					if release_changed():
						return 'release_changed'
					with contextlib.ExitStack() as stack:
						try:
							# Keep one lock from discovery through the claim and
							# execution, including the first catalog of a new kit.
							project_fd = stack.enter_context(self.project_lock())
							sha = self.refresh_catalog(project_fd, worker_fd)
							catalog = read_json(self.directory / 'catalog.json', MAX_RESULT)['catalog']
							if not isinstance(catalog, dict):
								raise ValueError('invalid kit catalog')
							inherited = catalog.get('inherited_project_lock') is True
						except (OSError, ValueError, TypeError, KeyError, UnicodeError, subprocess.SubprocessError) as exc:
							stack.close()
							status = 'project_busy' if isinstance(exc, BlockingIOError) else 'unavailable'
							self.health(status)
							if not serve:
								return status
							time.sleep(2 if status == 'project_busy' else 15)
							continue
						self.health('ready', sha)
						if catalog_only:
							return 'ready'
						if time.monotonic() >= next_retention:
							self.observe_maintenance('retention', self.retire_completed)
							self.health('ready', sha)
							next_retention = time.monotonic() + RETENTION_INTERVAL
						if release_changed():
							return 'release_changed'
						job = self.claim(sha)
						if job is not None:
							if not inherited:
								# Historical adapters acquire their own exclusive lock.
								stack.close()
							terminal = self.execute(*job, worker_fd, project_fd=project_fd if inherited else None)
							self.compact_completed_request(job[0], terminal)
							continue
						if inherited and catalog.get('idle_maintenance') is True and time.monotonic() >= next_maintenance:
							self.observe_maintenance('transfers', lambda: self.maintenance(worker_fd, project_fd))
							self.health('ready', sha)
							next_maintenance = time.monotonic() + MAINTENANCE_INTERVAL
					if not serve:
						return 'ready'
					time.sleep(2)
		except BlockingIOError:
			return 'busy'


def release_bytes(release, name, limit):
	"""Read only a fixed installation artifact, using the release owner's identity."""
	path = release / name
	named = path.lstat()
	isolated = stat.S_IMODE(named.st_mode) == 0o640
	if isolated:
		code = Path(__file__).resolve().lstat()
		uid, gid = code.st_uid, code.st_gid
		if (not stat.S_ISREG(code.st_mode) or code.st_nlink != 1 or code.st_mode & 0o022
				or uid in (0, os.geteuid()) or gid == 0):
			raise PermissionError('unsafe release identity')
		for directory in (release, release.parent):
			info = directory.lstat()
			if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o750
					or (info.st_uid, info.st_gid) != (uid, gid) or directory.resolve() != directory):
				raise PermissionError('unsafe release directory')
	else:
		private_dir(release)
		uid, gid = os.geteuid(), None
	fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
	with os.fdopen(fd, 'rb') as stream:
		info = os.fstat(stream.fileno())
		if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit
				or info.st_uid != uid or stat.S_IMODE(info.st_mode) != (0o640 if isolated else 0o600)
				or (isolated and info.st_gid != gid)
				or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
			raise PermissionError('unsafe installation profile')
		raw = stream.read(limit + 1)
	if len(raw) > limit:
		raise ValueError('oversized installation artifact')
	return raw, isolated


def release_profile(release, name):
	raw, isolated = release_bytes(release, name, 8192)
	return json.loads(raw), isolated


def release_commit(release):
	raw, _ = release_bytes(release, 'SOURCE_COMMIT', 41)
	value = raw.decode('ascii')
	if not value.endswith('\n') or not hex_id(value[:-1], 40):
		raise ValueError('invalid installed release marker')
	return value[:-1]


def runtime_root(release, row, isolated):
	if not isolated:
		return release.parent
	raw = row['state_root']
	if type(raw) is not str or not re.fullmatch(r'/[A-Za-z0-9._/-]+', raw):
		raise ValueError('invalid state root')
	root = Path(raw)
	if (not root.is_absolute() or root == Path('/') or str(root) != raw or root.resolve() != root
			or root == release.parent or root in release.parents or release.parent in root.parents):
		raise ValueError('invalid state root')
	private_dir(root)
	return root


def load_installation(release):
	"""Read only the operator-provisioned, release-local profile."""
	row, isolated = release_profile(release, 'worker.local.json')
	expected = {'account', 'spool', 'project'} | ({'state_root'} if isolated else set())
	if type(row) is not dict or set(row) != expected:
		raise ValueError('invalid worker profile')
	if type(row['account']) is not str or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}', row['account']):
		raise ValueError('invalid worker account')
	if any(type(row[key]) is not str for key in ('spool', 'project')):
		raise ValueError('invalid worker path')
	spool, project = Path(row['spool']), Path(row['project'])
	for path, raw in ((spool, row['spool']), (project, row['project'])):
		if not path.is_absolute() or path == Path('/') or path.resolve() != path or str(path) != raw:
			raise ValueError('invalid worker path')
	root = runtime_root(release, row, isolated)
	if spool.parent != root or spool == release or spool == root / 'current':
		raise ValueError('invalid worker spool')
	if not project.is_dir() or project == release.parent or release.parent in project.parents:
		raise ValueError('invalid worker project')
	return row['account'], spool, project


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	mode = parser.add_mutually_exclusive_group(required=True)
	mode.add_argument('--init', action='store_true')
	mode.add_argument('--drain', action='store_true')
	mode.add_argument('--catalog-only', action='store_true')
	mode.add_argument('--serve', action='store_true')
	args = parser.parse_args()
	os.umask(0o077)
	installed_release = Path(__file__).resolve().parent
	account, spool, project = load_installation(installed_release)
	if os.geteuid() == 0 or pwd.getpwuid(os.geteuid()).pw_name != account:
		raise PermissionError('wrong account')
	worker = Worker(spool, project)
	if args.init:
		worker.initialize()
		print('WIKIDEBIA_WORKER_INITIALIZED=yes')
		return 0
	active_release = installed_release.parent / 'current'
	if args.serve and active_release.resolve() != installed_release:
		raise PermissionError('worker must start from the active release')
	status = worker.run(serve=args.serve, release_changed=(
		lambda: active_release.resolve() != installed_release
	) if args.serve else (lambda: False), catalog_only=args.catalog_only)
	print('WIKIDEBIA_WORKER_STATUS=' + status)
	return 1 if status in {'unavailable', 'project_busy'} else 0


if __name__ == '__main__':
	try:
		raise SystemExit(main())
	except (OSError, ValueError, subprocess.SubprocessError):
		print('WIKIDEBIA_WORKER_BLOCKED', flush=True)
		raise SystemExit(1)
