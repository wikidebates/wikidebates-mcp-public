#!/usr/bin/env python3
"""Publish two fixed, aggregate, deployment-bound reports. CLI only."""
import fcntl
from functools import partial
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
import maintenance_jobs

MAX_OUTPUT = 16384
FAILURE_CODES = (
		'REJECTED_SHORT_OUTPUT', 'RETRY_PUBLIC_IDENTITY_CHANGED', 'RETRY_PAGE_CHANGED',
		'WRITE_FAILED', 'RETRY_MISSING_TOC', 'RETRY_LEGACY_SHORTDESC',
		'RETRY_REVIEWED_LEGACY_OPTIONS', 'RETRY_REVIEWED_DISABLED', 'RETRY_REVIEWED_ORIGIN',
		'RETRY_REVIEWED_TRANSPORT', 'RETRY_REVIEWED_RESPONSE', 'RETRY_REVIEWED_COOKIE_CHRONOLOGY',
		'RETRY_REVIEWED_COOKIE_OTHER', 'RETRY_REVIEWED_COOKIE_UNOBSERVED', 'RETRY_REVIEWED_GRAPH_PROOF',
		'RETRY_REVIEWED_PARSER_PROOF', 'RETRY_REVIEWED_PARSER_EXPIRY', 'RETRY_REVIEWED_PARSER_DEADLINE',
		'RETRY_REVIEWED_NOT_STORED',
		'RETRY_REVIEWED_NO_HEADER', 'RETRY_REVIEWED_BYPASS', 'invalid-vector-report',
		'empty-vector-status', 'invalid-reading-report', 'invalid-reading-count',
		'reading-not-prepared', 'deferred-reviewed-html', 'invalid-minerva-report',
		'invalid-minerva-json', 'invalid-minerva-count', 'minerva-not-prepared',
		'NO_HEADER', 'UNKNOWN_HEADER', 'BYPASS-invalid-reason',
		'BYPASS-storage-error', 'BYPASS-busy', 'BYPASS-mobile-profile',
		'BYPASS-not-stored', 'BYPASS-not-public', 'BYPASS-parser-expiry',
		'BYPASS-parser-proof-missing', 'BYPASS-parser-revision', 'BYPASS-parser-deadline-elapsed',
		'BYPASS-header-set-cookie', 'BYPASS-headers-sent', 'BYPASS-http-status',
		'BYPASS-response', 'BYPASS-extension-veto', 'BYPASS-page',
		'BYPASS-redirect', 'BYPASS-query', 'BYPASS-session',
		'BYPASS-cookie', 'BYPASS-request-headers', 'BYPASS-variant',
		'BYPASS-method', 'subprocess-unavailable', 'subprocess-output-too-large',
		'subprocess-time-limit', 'subprocess-exit', 'command-exit',
		'HTTP_1xx', 'HTTP_2xx', 'HTTP_3xx',
		'HTTP_4xx', 'HTTP_5xx', 'retry',
		'retry-page-changed', 'public-identity-changed', 'invalid-outcome',
		'graph-deferred', 'interrupted', 'superseded',
		'BYPASS-html', 'BYPASS-nonce', 'BYPASS-header-connection',
		'BYPASS-cache-control', 'BYPASS-vary', 'BYPASS-csp-nonce',
		'BYPASS-transport', 'BYPASS-content-type', 'BYPASS-unapproved-header',
		'prior-success-state',
)
FIELDS = {
	'cache_status': {
		'queue_total': 'count', 'schema_1': 'count', 'schema_2': 'count',
		'legacy_ready': 'count', 'legacy_blocked': 'count', 'disappeared': 'count',
		'backfill_state': ('running', 'paused', 'stopped', 'complete', 'failed', 'retired', 'trial-ended', 'no_checkpoint', 'unknown'),
		'backfill_completed': 'count', 'backfill_skipped': 'count', 'backfill_deferred': 'count',
		'errors_open': 'count', 'errors_resolved': 'count',
		'errors_recent_sampled': 'count', 'errors_recent_unknown': 'count', 'errors_recent_unlisted': 'count',
		'errors_reason_1': FAILURE_CODES, 'errors_reason_1_count': 'count',
		'errors_reason_1_age_minutes_min': 'failure-age', 'errors_reason_1_age_minutes_max': 'failure-age',
		'errors_reason_1_attempts_min': 'failure-attempts', 'errors_reason_1_attempts_max': 'failure-attempts',
		'errors_reason_2': FAILURE_CODES, 'errors_reason_2_count': 'count',
		'errors_reason_2_age_minutes_min': 'failure-age', 'errors_reason_2_age_minutes_max': 'failure-age',
		'errors_reason_2_attempts_min': 'failure-attempts', 'errors_reason_2_attempts_max': 'failure-attempts',
		'errors_reason_3': FAILURE_CODES, 'errors_reason_3_count': 'count',
		'errors_reason_3_age_minutes_min': 'failure-age', 'errors_reason_3_age_minutes_max': 'failure-age',
		'errors_reason_3_attempts_min': 'failure-attempts', 'errors_reason_3_attempts_max': 'failure-attempts',
		'errors_reason_4': FAILURE_CODES, 'errors_reason_4_count': 'count',
		'errors_reason_4_age_minutes_min': 'failure-age', 'errors_reason_4_age_minutes_max': 'failure-age',
		'errors_reason_4_attempts_min': 'failure-attempts', 'errors_reason_4_attempts_max': 'failure-attempts',
		'errors_reason_5': FAILURE_CODES, 'errors_reason_5_count': 'count',
		'errors_reason_5_age_minutes_min': 'failure-age', 'errors_reason_5_age_minutes_max': 'failure-age',
		'errors_reason_5_attempts_min': 'failure-attempts', 'errors_reason_5_attempts_max': 'failure-attempts',
	},
	'cache_policy': {
		'main_backend': ('disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown'), 'main_keyspace_override': 'bool',
		'parser_backend': ('disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown'), 'parser_keyspace_override': 'bool',
		'message_backend': ('disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown'), 'message_keyspace_override': 'bool',
		'session_backend': ('disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown'), 'session_keyspace_override': 'bool',
		'stash_backend': ('disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown'), 'stash_keyspace_override': 'bool',
		'cache_prefix_explicit': 'bool',
		'wan_cache_override': 'bool',
		'wan_options_present': 'bool',
		'database_messages': 'bool',
		'local_message_cache': 'bool',
		'sidebar_cache': 'bool',
		'site_css': 'bool',
		'site_js': 'bool',
		'user_css': 'bool',
		'user_js': 'bool',
		'parent_retention': 'bool',
		'indirect_requested': 'bool',
		'independent_deadline_requested': 'bool',
		'standard_mobile': 'bool',
		'standard_vector': 'bool',
		'reading_fragments': 'bool',
		'reading_shared_requested': 'bool',
		'profile_transition_requested': 'bool',
		'file_replay_mode': ('disabled', 'scoped', 'global', 'invalid'), 'file_replay_scope_count': 'count',
	},
	'graph_status': {
		'reader_enabled': 'bool', 'configured_contract_valid': 'bool', 'epoch': 'count',
		'checkpoint': 'count', 'valid_until': 'count', 'contract_matches': 'bool',
		'pending': 'count', 'quarantine': 'bool', 'fence_matches': 'bool',
	},
	'job_queue_status': {'queued': 'count'},
}


def private_dir(path):
	info = path.lstat()
	if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or path.resolve() != path:
		raise PermissionError('unsafe private directory')


def private_file(info):
	return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1


def load_installation(release):
	"""Only the private release-local profile may select installation values."""
	private_dir(release)
	private_dir(release.parent)
	path = release / 'collector.local.json'
	fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
	with os.fdopen(fd, 'rb') as stream:
		info = os.fstat(stream.fileno())
		if not private_file(info) or info.st_size > 8192:
			raise PermissionError('unsafe collector profile')
		raw = stream.read(8193)
	if len(raw) > 8192:
		raise ValueError('oversized collector profile')
	row = json.loads(raw)
	if type(row) is not dict or set(row) != {'account', 'farm', 'lock', 'wikis'}:
		raise ValueError('invalid collector profile')
	if type(row['account']) is not str or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}', row['account']):
		raise ValueError('invalid collector account')
	for key in ('farm', 'lock'):
		raw_path = row[key]
		if type(raw_path) is not str or not re.fullmatch(r'/[A-Za-z0-9._/-]+', raw_path):
			raise ValueError('invalid collector path')
		value = Path(raw_path)
		if value == Path('/') or str(value) != raw_path or value.resolve() != value:
			raise ValueError('invalid collector path')
	if not Path(row['farm']).is_dir() or not private_file(Path(row['lock']).lstat()):
		raise PermissionError('invalid collector installation')
	wikis = row['wikis']
	if type(wikis) is not dict or set(wikis) != {'fr', 'en'}:
		raise ValueError('invalid collector wikis')
	for wiki in wikis.values():
		if type(wiki) is not dict or set(wiki) != {'database', 'wiki_id'} or any(
			type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,127}', value)
			for value in wiki.values()
		):
			raise ValueError('invalid collector wiki identity')
	if any(wikis['fr'][key] == wikis['en'][key] for key in ('database', 'wiki_id')):
		raise ValueError('ambiguous collector wiki identity')
	return row


def inherited_lock(lock):
	value = os.environ.get('WD_FARM_DEPLOY_LOCK_FD', '')
	if not re.fullmatch(r'[1-9][0-9]{0,8}', value) or os.environ.get('WD_FARM_DEPLOY_LOCK_MODE') not in ('shared', 'exclusive'):
		raise PermissionError('run through the farm shared-lock wrapper')
	fd = int(value)
	if fd < 3:
		raise PermissionError('invalid lock descriptor')
	named, actual = lock.lstat(), os.fstat(fd)
	if not private_file(named) or not private_file(actual) or (named.st_dev, named.st_ino) != (actual.st_dev, actual.st_ino):
		raise PermissionError('invalid deployment lock inode')
	mode = fcntl.LOCK_SH if os.environ['WD_FARM_DEPLOY_LOCK_MODE'] == 'shared' else fcntl.LOCK_EX
	fcntl.flock(fd, mode | fcntl.LOCK_NB)
	return fd


def bounded(command, deadline_seconds, fd=None, cwd=None, *, farm):
	"""Collect only capped stdout, never stderr. Kill a timed-out child group."""
	with subprocess.Popen(command, cwd=farm if cwd is None else cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=() if fd is None else (fd,),
		env=os.environ | {'MW_INSTALL_PATH': str(farm)}) as proc:
		data = bytearray()
		end = time.monotonic() + deadline_seconds
		try:
			with selectors.DefaultSelector() as selector:
				selector.register(proc.stdout, selectors.EVENT_READ)
				while True:
					remaining = end - time.monotonic()
					if remaining <= 0 or not selector.select(remaining):
						raise TimeoutError('collection budget exceeded')
					chunk = os.read(proc.stdout.fileno(), min(4096, MAX_OUTPUT + 1 - len(data)))
					if not chunk:
						break
					data.extend(chunk)
					if len(data) > MAX_OUTPUT:
						raise ValueError('oversized observation')
			if proc.wait(timeout=max(0.01, end - time.monotonic())) != 0:
				raise RuntimeError('observer failed')
			return bytes(data)
		finally:
			if proc.poll() is None:
				try:
					os.killpg(proc.pid, signal.SIGKILL)
				except ProcessLookupError:
					pass
				proc.wait(timeout=5)


def revisions(fd, *, farm):
	values = []
	for path in (farm, farm / 'extensions/Wikidebates'):
		value = bounded(['/usr/bin/git', '-C', str(path), 'rev-parse', '--verify', 'HEAD'], 3, fd, farm=farm).decode('ascii').strip()
		if not re.fullmatch(r'[a-f0-9]{40}', value):
			raise ValueError('invalid installed revision')
		values.append(value)
	return tuple(values)


def normalize(raw, lang, start, now, heads):
	if not isinstance(raw, dict) or type(raw.get('schema')) is not int or raw['schema'] != 1 or raw.get('wiki') != lang:
		raise ValueError('invalid report identity')
	observed = raw.get('observed_at')
	if type(observed) is not int or not start <= observed <= now or not isinstance(raw.get('sections'), dict):
		raise ValueError('invalid report time or sections')
	sections = {}
	for name, fields in FIELDS.items():
		source = raw['sections'].get(name, {})
		if not isinstance(source, dict) or source.get('status') not in ('observed', 'partial', 'unavailable'):
			source = {'status': 'unavailable'}
		result = {'status': source['status']}
		for key, kind in fields.items():
			value = source.get(key)
			if result['status'] == 'unavailable':
				value = None
			elif kind == 'count':
				value = value if type(value) is int and 0 <= value <= 2**63 - 1 else None
			elif kind == 'failure-age':
				value = value if type(value) is int and 0 <= value <= 5256000 else None
			elif kind == 'failure-attempts':
				value = value if type(value) is int and 1 <= value <= 1000000 else None
			elif kind == 'bool':
				value = value if type(value) is bool else None
			else:
				value = value if type(value) is str and value in kind else None
			result[key] = value
		if name == 'cache_status':
			for i in range(1, 6):
				prefix = f'errors_reason_{i}'
				for suffix in ('age_minutes', 'attempts'):
					low, high = f'{prefix}_{suffix}_min', f'{prefix}_{suffix}_max'
					count = result[f'{prefix}_count']
					if (result[prefix] is None or count is None or not 1 <= count <= 30 or
							result[low] is None or result[high] is None or result[low] > result[high]):
						result[low] = result[high] = None
		sections[name] = result
	return {'schema': 1, 'wiki': lang, 'observed_at': observed, 'farm_head': heads[0],
		'core_head': heads[1], 'sections': sections}


def publish(directory, lang, report):
	if lang not in ('fr', 'en'):
		raise ValueError('invalid wiki')
	private_dir(directory)
	target = directory / (lang + '.json')
	if target.exists() or target.is_symlink():
		if not private_file(target.lstat()):
			raise PermissionError('unsafe existing report')
	body = json.dumps(report, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
	if len(body) > 8192:
		raise ValueError('oversized normalized report')
	fd, name = tempfile.mkstemp(prefix='.report-', dir=directory)
	try:
		with os.fdopen(fd, 'wb') as stream:
			stream.write(body)
			stream.flush()
			os.fsync(stream.fileno())
		os.replace(name, target)
	finally:
		if os.path.exists(name):
			os.unlink(name)


def main():
	os.umask(0o077)
	release = Path(__file__).resolve().parent
	private = release.parent
	if os.geteuid() == 0:
		raise PermissionError('wrong account')
	if not re.fullmatch(r'release-[A-Za-z0-9][A-Za-z0-9-]{0,100}', release.name) or (private / 'current').resolve() != release:
		raise PermissionError('collector must belong to the current private release')
	profile = load_installation(release)
	if pwd.getpwuid(os.geteuid()).pw_name != profile['account']:
		raise PermissionError('wrong account')
	farm = Path(profile['farm'])
	run = partial(bounded, farm=farm)
	current_heads = partial(revisions, farm=farm)
	fd = inherited_lock(Path(profile['lock']))
	directory = private / 'reports'
	directory.mkdir(mode=0o700, exist_ok=True)
	private_dir(directory)
	guard = os.open(directory / '.collect.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
	try:
		if not private_file(os.fstat(guard)):
			raise PermissionError('unsafe collection lock')
		fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
		heads = current_heads(fd)
		success = True
		for lang in ('fr', 'en'):
			start = int(time.time())
			try:
				raw = json.loads(run(['/usr/bin/php', str(release / 'collect-wiki.php'), '--wiki', lang, '--language', lang], 25, fd))
				report = normalize(raw, lang, start, int(time.time()), heads)
			except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
				report = normalize({'schema': 1, 'wiki': lang, 'observed_at': start, 'sections': {}}, lang, start, int(time.time()), heads)
				success = False
			if current_heads(fd) != heads or (private / 'current').resolve() != release:
				raise RuntimeError('release changed during observation')
			publish(directory, lang, report)
			states = [name + '=' + value['status'] for name, value in report['sections'].items()]
			print('MCP_COLLECTED ' + lang + ' ' + ' '.join(states), flush=True)
			if any(value['status'] != 'observed' for value in report['sections'].values()):
				success = False
		try:
			state = maintenance_jobs.run_one( private / 'jobs-v1', farm, heads, run, current_heads, fd,
				lambda: (private / 'current').resolve() == release )
			print('MCP_MAINTENANCE_JOB='+state, flush=True)
		except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
			# A broken or busy job queue must not invalidate published reports.
			print('MCP_MAINTENANCE_QUEUE_UNAVAILABLE', flush=True)
		return 0 if success else 1
	finally:
		os.close(guard)


if __name__ == '__main__':
	try:
		raise SystemExit(main())
	except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
		# Do not reveal raw filesystem paths, database errors or command output.
		print('MCP_COLLECTION_BLOCKED', flush=True)
		raise SystemExit(2)
