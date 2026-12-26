#!/usr/bin/env python3
"""Publish two fixed, aggregate, deployment-bound reports. CLI only."""
import datetime
import fcntl
from functools import partial
import hashlib
import ipaddress
import json
import math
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
import urllib.parse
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
	'dependency_index_status': {
		'phase': ('unmarked', 'generation', 'build', 'audit', 'discard'),
		'epoch_matches_observed': 'bool', 'rows': 'count', 'checked': 'count',
	},
	'job_queue_status': {'queued': 'count'},
}


def private_dir(path):
	info = path.lstat()
	if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or path.resolve() != path:
		raise PermissionError('unsafe private directory')


def private_file(info):
	return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1


def release_profile(release, name):
	"""Read a private legacy profile or a separate owner's non-secret read-only profile."""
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
		private_dir(release.parent)
		uid, gid = os.geteuid(), None
	fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
	with os.fdopen(fd, 'rb') as stream:
		info = os.fstat(stream.fileno())
		if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 8192
				or info.st_uid != uid or stat.S_IMODE(info.st_mode) != (0o640 if isolated else 0o600)
				or (isolated and info.st_gid != gid)
				or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
			raise PermissionError('unsafe installation profile')
		raw = stream.read(8193)
	if len(raw) > 8192:
		raise ValueError('oversized installation profile')
	return json.loads(raw), isolated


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
	"""Only the operator-provisioned release-local profile selects installation values."""
	row, isolated = release_profile(release, 'collector.local.json')
	expected = {'account', 'farm', 'lock', 'wikis'} | ({'state_root'} if isolated else set())
	if type(row) is not dict or set(row) != expected:
		raise ValueError('invalid collector profile')
	runtime_root(release, row, isolated)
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


def valid_dependency_index_projection(row):
	if not all(key in row for key in ('phase', 'epoch_matches_observed', 'rows', 'checked')):
		return False
	phase, matches, rows, checked = (row[key] for key in ('phase', 'epoch_matches_observed', 'rows', 'checked'))
	if phase == 'unmarked':
		return matches is None and rows is None and checked is None
	if type(matches) is not bool:
		return False
	if phase == 'discard':
		return rows is None and checked is None
	if type(rows) is not int or not 0 <= rows <= 150000:
		return False
	if phase == 'generation':
		return checked is None
	if phase == 'build':
		return type(checked) is int and checked == 0
	return phase == 'audit' and type(checked) is int and 0 <= checked <= rows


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
		if name == 'dependency_index_status' and (source['status'] != 'observed' or
				not valid_dependency_index_projection(source)):
			result = {'status': 'unavailable'} | dict.fromkeys(fields)
		sections[name] = result
	return {'schema': 1, 'wiki': lang, 'observed_at': observed, 'farm_head': heads[0],
		'core_head': heads[1], 'sections': sections}


# Fixed diagnostic projection. Archives remain private; no raw lines, identities,
# arbitrary paths, URLs or request values enter the report.
INCIDENT_NAME = re.compile(r'incident-(?P<id>[0-9]{14}-[a-f0-9]{12})-(?P<stamp>[0-9]{14})-[a-f0-9]{8}-(?P<event>alert|update)\.json')
INCIDENT_WIKIS = ('FR', 'EN', 'DE', 'ES', 'IT', 'PT', 'DEV', 'FARM', 'MILITOTHÈQUE')
INCIDENT_SERVER = ('apacheBusyWorkers', 'apacheIdleWorkers', 'https', 'phpFpmActive',
	'phpFpmListenQueue', 'phpFpmMaxChildrenReached')
INCIDENT_TRAFFIC = ('totalRequests', 'rawTotalRequests', 'uniqueIps', 'dynamicRequests',
	'dynamicUniqueIps', 'ordinaryPageRequests', 'ordinaryPageFileCacheConfirmedRequests',
	'fastRejectedRequests', 'http429Requests', 'apiGetRequests', 'apiPostRequests',
	'traffic_special', 'traffic_index', 'traffic_api', 'traffic_load')
# Optional atomic ventilation from the corrected monitor; old archives have
# none of these fields. Never reinterpret the historical counters.
INCIDENT_AUTOMATION = ('dynamicTotalRequests', 'apiPostTotalRequests', 'apiGetTotalRequests',
	'externalDynamicRequests', 'externalApiPostRequests', 'externalSuspiciousRequests',
	'confirmedInternalApiPostRequests', 'confirmedInternalApiPostHttp500',
	'confirmedInternalApiPostCpuUsec', 'claimedInternalApiPostRequests',
	'legacyExcludedRequests', 'http500TotalRequests')
INCIDENT_SIGNALS = ('apache-busy', 'https', 'php-fpm-active', 'php-fpm-queue',
	'php-fpm-max-children-increase')
INCIDENT_SITES = ('Ferme Wikidebates (wikis non distinguables)', 'Militotheque', 'Hyperdebat', 'Autre')
INCIDENT_ENDPOINTS = ('/w/api.php', '/w/index.php', '/w/load.php', 'Autre PHP')
INCIDENT_ACCESS_STATES = ('recent', 'no_recent_entries', 'empty', 'partial_format', 'unavailable')
INCIDENT_SOURCES = ('ok', 'truncated', 'unavailable')
INCIDENT_DAYS = 10
INCIDENT_WINDOW_LIMIT = 300
INCIDENT_REPORT_LIMIT = 2 * 1024 * 1024
INCIDENT_FILE_LIMIT = 128 * 1024
INCIDENT_SCAN_BYTES = 32 * 1024 * 1024
INCIDENT_SCAN_ENTRIES = 20000
INCIDENT_REFRESH = 300


def incident_count(value):
	return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def incident_counts(row, fields):
	return {key: incident_count(row.get(key)) for key in fields} if isinstance(row, dict) else {}


def incident_traffic(row):
	legacy = incident_counts(row, INCIDENT_TRAFFIC)
	if not any(key in row for key in INCIDENT_AUTOMATION):
		return legacy
	automation = incident_counts(row, INCIDENT_AUTOMATION)
	d = automation
	raw, historical = legacy['rawTotalRequests'], legacy['totalRequests']
	if (any(value is None for value in d.values()) or raw is None or historical is None
			or not d['externalDynamicRequests'] <= d['dynamicTotalRequests'] <= raw
			or d['dynamicTotalRequests'] - d['externalDynamicRequests'] > d['confirmedInternalApiPostRequests']
			or d['apiPostTotalRequests'] + d['apiGetTotalRequests'] > raw
			or d['externalApiPostRequests'] + d['confirmedInternalApiPostRequests'] != d['apiPostTotalRequests']
			or d['externalSuspiciousRequests'] > raw - d['confirmedInternalApiPostRequests']
			or d['claimedInternalApiPostRequests'] > d['apiPostTotalRequests']
			or not d['confirmedInternalApiPostHttp500'] <= min(d['confirmedInternalApiPostRequests'], d['http500TotalRequests'])
			or d['http500TotalRequests'] > raw
			or d['legacyExcludedRequests'] + historical != raw
			or (d['confirmedInternalApiPostRequests'] == 0 and d['confirmedInternalApiPostCpuUsec'] != 0)):
		automation = dict.fromkeys(INCIDENT_AUTOMATION)
	return legacy | automation


def incident_ms(value):
	return int(value) if type(value) in (float, int) and 0 <= value <= 86400000 else None


def incident_time(value):
	if type(value) is not str or len(value) > 40:
		raise ValueError('invalid incident timestamp')
	stamp = datetime.datetime.fromisoformat(value)
	if stamp.tzinfo is None:
		raise ValueError('incident timestamp requires timezone')
	return int(stamp.timestamp())


def project_incident(raw, match, now):
	if (not isinstance(raw, dict) or type(raw.get('schema')) is not int or raw['schema'] != 1
			or raw.get('event') != match['event'] or raw.get('incident_id') != match['id']):
		raise ValueError('invalid incident identity')
	at = incident_time(raw.get('observed_utc'))
	minutes = raw.get('window_minutes')
	if at > now or type(minutes) is not int or not 1 <= minutes <= 1440 or type(raw.get('pressure_active')) is not bool:
		raise ValueError('invalid incident window')
	issues = raw.get('issues')
	if not isinstance(issues, list) or len(issues) > 10000:
		raise ValueError('invalid incident issues')
	signals = [name for name in INCIDENT_SIGNALS if any(isinstance(i, dict) and i.get('type') == name for i in issues)]
	recent = 'php-fpm-max-children-increase' in signals
	if not raw['pressure_active'] and not recent:
		return at, None
	wikis = raw.get('wikis')
	active = raw.get('apache_active_wikis')
	probe = raw.get('fpm_probe')
	wikis = wikis if isinstance(wikis, dict) else {}
	active = active if isinstance(active, dict) else {}
	fpm = None
	if isinstance(probe, dict) and probe:
		fpm = incident_counts(probe, ('completed', 'over_3000ms'))
		fpm['p95_ms'] = incident_ms(probe.get('p95_ms'))
		for key, valid, section in (('access_source', INCIDENT_SOURCES, ('sources', 'fpm_access')),
				('access_state', INCIDENT_ACCESS_STATES, ('access_diagnostic', 'state'))):
			parent = probe.get(section[0])
			value = parent.get(section[1]) if isinstance(parent, dict) else None
			fpm[key] = value if value in valid else None
		try:
			fpm['end_at'] = incident_time(probe.get('end_utc'))
		except (ValueError, OverflowError):
			fpm['end_at'] = None
		if 'max_children_events_at' in probe:
			events = probe['max_children_events_at']
			end = fpm['end_at']
			fpm['max_children_events_at'] = (
				events if type(end) is int and at - 900 <= end <= at + 60
				and isinstance(events, list) and len(events) <= 5
				and all(type(t) is int and end - 900 <= t <= end for t in events)
				and events == sorted(set(events)) else None)
		groups = probe.get('slow_groups')
		fpm['slow_groups'] = []
		for row in (groups[:3] if isinstance(groups, list) else []):
			if isinstance(row, dict) and row.get('site') in INCIDENT_SITES and row.get('endpoint') in INCIDENT_ENDPOINTS:
				fpm['slow_groups'].append({'site': row['site'], 'endpoint': row['endpoint'],
					'count': incident_count(row.get('count')), 'max_ms': incident_ms(row.get('max_ms'))})
	return at, {'at': at, 'minutes': minutes, 'pressure_active': raw['pressure_active'],
		'recent_saturation': recent, 'signals': signals, 'server': incident_counts(raw.get('server'), INCIDENT_SERVER),
		'wikis': {wiki: incident_traffic(wikis[wiki]) for wiki in INCIDENT_WIKIS
			if isinstance(wikis.get(wiki), dict) and any((incident_count(wikis[wiki].get(key)) or 0) > 0 for key in INCIDENT_TRAFFIC)},
		'apache_active_wikis': {wiki: incident_count(active[wiki]) for wiki in INCIDENT_WIKIS if wiki in active},
		'fpm': fpm}


# Historical text diagnostics are sampled, not an access-log census.
# Read only the fixed sibling of an already accepted incident JSON.
DETAIL_FILE_LIMIT = 2 * 1024 * 1024 + 512
DETAIL_SCAN_BYTES = 32 * 1024 * 1024
DETAIL_SCAN_LIMIT = 100
DETAIL_SCAN_SECONDS = 3
DETAIL_METHODS = ('GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE', 'PATCH')
DETAIL_ACTIONS = ("view", "edit", "history", "raw", "render", "purge", "submit", "info", "delete", "rollback", "protect", "watch", "unwatch", "query", "parse", "smwtask", "ask", "askargs", "opensearch", "visualeditor", "feedrecentchanges", "help", "logout", "login", "compare", "revisiondelete", "credits", "markpatrolled")
DETAIL_SPECIALS = (
	("form-edit", ("FormEdit", "AddData", "EditData", "AjouterDonnées", "Ajouter_données", "Mit_Formular_bearbeiten", "Daten_hinzufügen", "Daten_bearbeiten", "Modificar_datos", "ModificaDati",)),
	("run-query", ("RunQuery", "Abfrage_ausführen", "Executar_consulta", "EseguiRicerca",)),
	("form-start", ("FormStart", "AjouterPage", "Ajouter_page",)),
	("browse", ("Browse", "Parcourir",)),
	("ask", ("Ask", "Requête",)),
	("properties", ("Properties", "Propriétés", "Liste_des_attributs", "Attributs",)),
	("search", ("Search", "Recherche",)),
	("what-links-here", ("WhatLinksHere", "Pages_liées",)),
	("recent-changes", ("RecentChanges", "Modifications_récentes",)),
	("related-changes", ("RecentChangesLinked", "Suivi_des_liens",)),
	("random", ("Random", "RandomPage", "Page_au_hasard",)),
	("move-page", ("MovePage", "Renommer_une_page",)),
	("login", ("UserLogin", "Connexion",)),
	("all-pages", ("AllPages", "Toutes_les_pages",)),
	("categories", ("Categories", "Catégories",)),
	("special-pages", ("SpecialPages", "Pages_spéciales",)),
	("export", ("Export", "Exporter",)),
	("contributions", ("Contributions",)),
	("wanted-pages", ("WantedPages", "Pages_demandées",)),
	("list-users", ("ListUsers", "Liste_des_utilisateurs",)),
)
DETAIL_WIKI_HEADING = re.compile(r'### (FR|EN|DE|ES|IT|PT|DEV|FARM|MILITOTHÈQUE) ###')
DETAIL_TOP = re.compile(r'([1-9][0-9]{0,8}) requête\(s\) \| ([0-9]{1,9}) IP \| (\S+)')
DETAIL_SAMPLE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} (?:CET|CEST) \| IP=(\S+) \| ([A-Z]+) (\S+) \| HTTP=([1-5][0-9]{2}) \| bytes=(?:[0-9]+|-)( \|.*)?')
DETAIL_APACHE = re.compile(r'([1-9][0-9]{0,7}) worker\(s\) \| wiki=(FR|EN|DE|ES|IT|PT|DEV|FARM|MILITOTHÈQUE|\?) \| [^|\r\n]+ \| ([A-Z]+) (\S+) \| modes=([^|]+) \| clients=([0-9]{1,8})')


def detail_alias(value):
	return ''.join(ch for ch in value.casefold() if ch not in ' _-')


DETAIL_SPECIAL_LOOKUP = {detail_alias(alias): name for name, aliases in DETAIL_SPECIALS for alias in aliases}


def classify_incident_url(url):
	"""Only fixed route and parameter classes. Never return a caller's string."""
	if not isinstance(url, str) or not url.startswith('/') or len(url) > 8192:
		return None
	try:
		parts = urllib.parse.urlsplit(url)
		if parts.netloc:
			return None
		path = urllib.parse.unquote(parts.path).casefold()
		pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=128)
	except (ValueError, UnicodeError):
		return None
	args = {}
	for key, value in pairs:
		args.setdefault(key.casefold(), []).append(value)
	endpoint = {'/w/index.php': 'index', '/w/api.php': 'api', '/w/load.php': 'load'}.get(path)
	if endpoint is None:
		endpoint = 'rest' if path == '/w/rest.php' or path.startswith('/w/rest.php/') else 'wiki' if path.startswith('/wiki/') else 'other'
	title = path[6:] if endpoint == 'wiki' else args['title'][0] if endpoint == 'index' and len(args.get('title', [])) == 1 else ''
	namespace, special = ('article-or-other', 'none') if title else ('unspecified', 'none')
	if ':' in title:
		prefix, name = title.split(':', 1)
		prefix = detail_alias(prefix)
		if prefix in ('special', 'spécial', 'especial', 'speciale', 'spezial'):
			namespace, special = 'special', DETAIL_SPECIAL_LOOKUP.get(detail_alias(name.split('/', 1)[0]), 'other')
		elif prefix in ('attribut', 'property', 'attributo', 'propiedad', 'propriedade', 'eigenschaft'):
			namespace = 'property'
		elif prefix in ('catégorie', 'category', 'categoría', 'categoria', 'kategorie'):
			namespace = 'category'
	action = 'default' if 'action' not in args else 'other'
	if len(args.get('action', [])) == 1:
		value = args['action'][0].casefold()
		if value in DETAIL_ACTIONS:
			action = value
	return (endpoint, namespace, special, action,
		any(key in args for key in ('limit', 'offset', 'pagefrom', 'pageuntil')),
		any(key in args for key in ('oldid', 'diff')))


def detail_family(key):
	return dict(zip(('endpoint', 'namespace', 'special', 'action', 'pagination', 'revision'), key))


def detail_method(value):
	return value if value in DETAIL_METHODS else 'OTHER'


def detail_modes(value):
	result = {}
	for part in value.split(', '):
		match = re.fullmatch(r'([SRWKDCLGI_.])=([0-9]{1,8})', part.strip())
		if match and match[1] not in result:
			result[match[1]] = int(match[2])
	return result


def incident_api_post_claim(tail):
	"""A diagnostic UA claim, never authenticated identity or an exemption."""
	match = re.fullmatch(r'(?: \| ref=\S+)? \| UA=([^|\r\n]+)', tail or '')
	if not match:
		return 'other_or_unknown'
	ua = match[1]
	wikidebia = ua == 'Wikidebia lot publication and revision verification' or bool(re.match(r'^ChatGPT/wikidebia_update(?:[ /]|$)', ua))
	pywikibot = bool(re.search(r'(?:^|\s)Pywikibot/[^\s]+', ua, re.IGNORECASE))
	if wikidebia != pywikibot:
		return 'wikidebia_claimed' if wikidebia else 'pywikibot_claimed'
	return 'other_or_unknown'


def project_incident_details(body, window):
	"""Read a few known tables only; keep counts separate from sampled lines."""
	top, samples, apache, scoreboard = {}, {}, [], {}
	seen = set()
	wiki, section = None, None
	inside = False
	partial = False
	for raw in body.decode('utf-8', errors='replace').splitlines():
		if len(raw) > 32768:
			partial = True
			continue
		line = raw.strip()
		if line == 'Diagnostic détaillé':
			inside, wiki, section = True, None, None
			continue
		heading = DETAIL_WIKI_HEADING.fullmatch(line)
		if inside and heading:
			wiki, section = heading[1], None
			continue
		if not inside and line.startswith('Scoreboard mod_status : '):
			scoreboard = detail_modes(line[len('Scoreboard mod_status : '):])
		if not inside and line == 'Requêtes Apache en cours — regroupées par vhost et chemin :':
			section = 'apache'
			continue
		if inside and wiki and line in ('URL dynamiques les plus demandées', 'Requêtes pertinentes récentes'):
			section = 'top' if line.startswith('URL') else 'sample'
			seen.add((wiki, section))
			continue
		if not section or not line or set(line) == {'-'}:
			continue
		if section == 'apache':
			match = DETAIL_APACHE.fullmatch(line)
			if not match:
				section = None
				continue
			key = classify_incident_url(match[4])
			if key is None or len(apache) >= 15:
				partial = True
				continue
			workers, clients = int(match[1]), int(match[6])
			modes = detail_modes(match[5])
			if clients > workers or sum(modes.values()) > workers:
				partial = True
				continue
			apache.append({'wiki': match[2] if match[2] in INCIDENT_WIKIS else 'unknown',
				'method': detail_method(match[3]), 'endpoint': key[0], 'namespace': key[1],
				'special': key[2], 'workers': workers, 'clients_in_group': clients, 'modes': modes})
			continue
		if section == 'top':
			match = DETAIL_TOP.fullmatch(line)
			if not match:
				section = None
				continue
			rows = top.setdefault(wiki, [])
			key = classify_incident_url(match[3])
			if key is None or len(rows) >= 15 or int(match[2]) > int(match[1]) or any(row[0] == match[3] for row in rows):
				partial = True
				continue
			rows.append((match[3], key, int(match[1]), int(match[2])))
		elif section == 'sample':
			match = DETAIL_SAMPLE.fullmatch(line)
			if not match:
				section = None
				continue
			rows = samples.setdefault(wiki, [])
			key = classify_incident_url(match[3])
			try:
				ip = ipaddress.ip_address(match[1])
			except ValueError:
				partial = True
				continue
			if key is None or len(rows) >= 100:
				partial = True
				continue
			rows.append((key, detail_method(match[2]), int(match[4]), ip, incident_api_post_claim(match[5])))
	if '[Diagnostic tronqué;' in body.decode('utf-8', errors='replace'):
		partial = True
	result = {}
	for wiki in INCIDENT_WIKIS:
		if not any((wiki, section) in seen for section in ('top', 'sample')):
			continue
		totals = {}
		for _, key, requests, ips in top.get(wiki, []):
			group = totals.setdefault(key, dict(detail_family(key), requests=0, listed_urls=0, max_ips_one_url=0))
			group['requests'] += requests
			group['listed_urls'] += 1
			group['max_ips_one_url'] = max(group['max_ips_one_url'], ips)
		observed = {}
		post_sample = dict(wikidebia_claimed=0, pywikibot_claimed=0, other_or_unknown=0, http_500=0)
		for key, method, status, ip, claim in samples.get(wiki, []):
			if key[0] == 'api' and method == 'POST':
				post_sample[claim] += 1
				post_sample['http_500'] += int(status == 500)
			group = observed.setdefault((key, method, status), dict(detail_family(key), method=method, http_status=status, sample_lines=0, ips=set()))
			group['sample_lines'] += 1
			group['ips'].add(ip)
		sample_groups = []
		for group in observed.values():
			group['sample_distinct_ips'] = len(group.pop('ips'))
			sample_groups.append(group)
		sample_groups.sort(key=lambda row: -row['sample_lines'])
		if len(sample_groups) > 30:
			partial = True
		traffic = window['wikis'].get(wiki, {})
		dynamic = traffic.get('dynamicRequests')
		total = sum(group['requests'] for group in totals.values())
		if dynamic is not None and total > dynamic:
			partial = True
			totals, total = {}, None
		raw_total, analysed = traffic.get('rawTotalRequests'), traffic.get('totalRequests')
		# The legacy difference is not evidence of authentication. Keep the
		# old field for clients, but give its actual meaning a precise name.
		if raw_total is not None and analysed is not None and raw_total < analysed:
			partial = True
		internal = raw_total - analysed if raw_total is not None and analysed is not None and raw_total >= analysed else None
		result[wiki] = {'dynamic_requests': dynamic, 'top_url_requests': total,
			'top_urls_observed': len(top.get(wiki, [])), 'recognized_internal_excluded': internal,
			'legacy_excluded_requests': internal,
			'api_post_sample_claims': post_sample if (wiki, 'sample') in seen else None,
			'top_groups': sorted(totals.values(), key=lambda row: -row['requests']),
			'sample_lines': len(samples.get(wiki, [])), 'sample_groups': sample_groups[:30]}
	if not seen and not apache and not scoreboard:
		return {'status': 'unavailable'}
	return {'status': 'partial' if partial else 'observed', 'wikis': result,
		'apache_groups': apache, 'scoreboard_modes': scoreboard}


def attach_incident_details(fd, candidates):
	"""Prioritize active-pressure records, then newest saturation-only records."""
	remaining = DETAIL_SCAN_BYTES
	deadline = time.monotonic() + DETAIL_SCAN_SECONDS
	for index, (window, filename) in enumerate(sorted(candidates, key=lambda item: (not item[0]['pressure_active'], -item[0]['at']))):
		window['request_details'] = {'status': 'not_collected'}
		if index >= DETAIL_SCAN_LIMIT or remaining < DETAIL_FILE_LIMIT or time.monotonic() >= deadline:
			continue
		try:
			body = read_incident(fd, filename[:-5] + '.txt', remaining, file_limit=DETAIL_FILE_LIMIT)
			remaining -= len(body)
			window['request_details'] = project_incident_details(body, window)
		except (OSError, ValueError, TypeError, OverflowError, RecursionError):
			window['request_details'] = {'status': 'unavailable'}


def read_incident(fd, name, maximum, *, file_limit=INCIDENT_FILE_LIMIT):
	with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
		info = os.fstat(stream.fileno())
		if not private_file(info) or not 2 <= info.st_size <= min(file_limit, maximum):
			raise PermissionError('unsafe incident file')
		body = stream.read(info.st_size + 1)
		after = os.fstat(stream.fileno())
		if len(body) != info.st_size or after.st_mtime_ns != info.st_mtime_ns or after.st_size != info.st_size:
			raise ValueError('incident file changed')
	return body


def collect_incident_reports(archive, now):
	"""Ten UTC calendar days, with an explicit bounded-scan result."""
	today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date()
	days = [today - datetime.timedelta(days=i) for i in range(INCIDENT_DAYS)]
	reports = {day.isoformat(): {'schema': 1, 'day': day.isoformat(), 'collected_at': now,
		'status': 'observed', 'snapshots': 0, 'scan_invalid': 0, 'scan_limited': False, 'windows': []} for day in days}
	start_stamp = (days[-1] - datetime.timedelta(days=1)).strftime('%Y%m%d')
	end_stamp = (today + datetime.timedelta(days=1)).strftime('%Y%m%d')
	invalid, limited, available = 0, False, False
	candidates = []
	total_bytes = 0
	deadline = time.monotonic() + 3
	try:
		private_dir(archive)
		fd = os.open(archive, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
		try:
			named, opened = archive.lstat(), os.fstat(fd)
			if ((named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino)
					or opened.st_uid != os.geteuid() or stat.S_IMODE(opened.st_mode) != 0o700):
				raise PermissionError('incident directory changed')
			available = True
			with os.scandir(fd) as entries:
				for i, entry in enumerate(entries):
					if i >= INCIDENT_SCAN_ENTRIES or total_bytes >= INCIDENT_SCAN_BYTES - INCIDENT_FILE_LIMIT or time.monotonic() >= deadline:
						limited = True
						break
					match = INCIDENT_NAME.fullmatch(entry.name)
					if not match or not start_stamp <= match['stamp'][:8] <= end_stamp:
						continue
					try:
						body = read_incident(fd, entry.name, INCIDENT_SCAN_BYTES - total_bytes)
						total_bytes += len(body)
						at, window = project_incident(json.loads(body), match, now)
						day = datetime.datetime.fromtimestamp(at, datetime.timezone.utc).date().isoformat()
						if day not in reports:
							continue
						report = reports[day]
						report['snapshots'] += 1
						if window is not None:
							if len(report['windows']) >= INCIDENT_WINDOW_LIMIT:
								limited = True
							else:
								report['windows'].append(window)
								candidates.append((window, entry.name))
					except (OSError, ValueError, TypeError, OverflowError, RecursionError):
						invalid += 1
			attach_incident_details(fd, candidates)
		finally:
			os.close(fd)
	except OSError:
		if available:
			limited = True
	for report in reports.values():
		report['status'] = 'unavailable' if not available else 'partial' if invalid or limited else 'observed'
		report['scan_invalid'] = invalid
		report['scan_limited'] = limited
		report['windows'].sort(key=lambda row: row['at'])
	return [reports[day.isoformat()] for day in days]


def refresh_incident_reports(directory, archive, now):
	first = directory / 'incidents-1.json'
	try:
		info = first.lstat()
		if private_file(info) and 0 <= now - info.st_mtime < INCIDENT_REFRESH and datetime.datetime.fromtimestamp(info.st_mtime, datetime.timezone.utc).date() == datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date():
			return
	except FileNotFoundError:
		pass
	reports = collect_incident_reports(archive, now)
	# Publish the freshness sentinel last. Existing files are never followed.
	for slot in range(INCIDENT_DAYS, 0, -1):
		report = reports[slot - 1]
		body_size = len(json.dumps(report, separators=(',', ':'), allow_nan=False).encode('ascii')) + 1
		if body_size > INCIDENT_REPORT_LIMIT:
			# Preserve the original window observations before sacrificing detail.
			for window in report['windows']:
				if not window['pressure_active']:
					window['request_details'] = {'status': 'not_collected'}
			body_size = len(json.dumps(report, separators=(',', ':'), allow_nan=False).encode('ascii')) + 1
		if body_size > INCIDENT_REPORT_LIMIT:
			for window in report['windows']:
				window.pop('request_details', None)
			body_size = len(json.dumps(report, separators=(',', ':'), allow_nan=False).encode('ascii')) + 1
		if body_size > INCIDENT_REPORT_LIMIT:
			report.update(status='partial', scan_limited=True, windows=[])
		publish_private_report(directory, f'incidents-{slot}.json', report, INCIDENT_REPORT_LIMIT)



# Fixed source names only: this observation never runs or returns a script.
FPM_SOURCE_FILES = {
	'collector': ('collect_fpm_diagnostic.sh', 65536),
	'health_probe': ('health_probe.py', 262144),
	'incident_agent': ('incident_agent.py', 262144),
	'acl_helper': ('ensure_fpm_log_acls.sh', 65536),
	'workload_collector': ('collect_internal_workload.py', 65536),
	'workload_probe': ('internal_workload_probe.py', 131072),
}


def stable_source_stat(info):
	return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
		info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_monitor_source(fd, name, maximum, modes):
	"""Bounded regular owner-only file; compare descriptor and named entry."""
	before = os.stat(name, dir_fd=fd, follow_symlinks=False)
	if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
			or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) not in modes
			or not 0 <= before.st_size <= maximum):
		raise ValueError('unsafe monitor source')
	try:
		with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
			opened = os.fstat(stream.fileno())
			if stable_source_stat(opened) != stable_source_stat(before):
				raise ValueError('monitor source changed')
			data = stream.read(before.st_size + 1)
			after = os.fstat(stream.fileno())
			named = os.stat(name, dir_fd=fd, follow_symlinks=False)
			if (len(data) != before.st_size or stable_source_stat(after) != stable_source_stat(before)
					or stable_source_stat(named) != stable_source_stat(before)):
				raise ValueError('monitor source changed')
	except FileNotFoundError:
		raise ValueError('monitor source disappeared during observation') from None
	return data, stat.S_IMODE(before.st_mode)


def observe_fpm_sources(cache, now):
	"""Observe the fixed account-owned FPM deployment directory, not its execution."""
	def unavailable(status):
		return {'schema': 1, 'observed_at': now, 'directory_status': status,
			'sources': {role: {'status': 'unavailable'} for role in FPM_SOURCE_FILES},
			'opt_in': 'unavailable'}

	result = unavailable('unavailable')
	try:
		parent = cache.lstat()
		if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
				or stat.S_IMODE(parent.st_mode) & 0o022 or cache.resolve() != cache):
			return result
		target = cache / 'wikidebates-fpm-deploy'
		try:
			private_dir(target)
		except FileNotFoundError:
			return unavailable('absent')
		fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
		try:
			opened = os.fstat(fd)
			if (stable_source_stat(opened) != stable_source_stat(target.lstat())
					or not stat.S_ISDIR(opened.st_mode) or opened.st_uid != os.geteuid()
					or stat.S_IMODE(opened.st_mode) != 0o700):
				return result
			rows = {}
			for role, (name, maximum) in FPM_SOURCE_FILES.items():
				try:
					data, mode = read_monitor_source(fd, name, maximum, (0o600, 0o700))
					if not data:
						raise ValueError('empty monitor source')
					rows[role] = {'status': 'observed', 'bytes': len(data),
						'mode': format(mode, '03o'), 'sha256': hashlib.sha256(data).hexdigest(),
						'git_blob': hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()}
				except FileNotFoundError:
					rows[role] = {'status': 'absent'}
				except (OSError, ValueError):
					rows[role] = {'status': 'unavailable'}
			try:
				data, _ = read_monitor_source(fd, 'internal-workload.enabled', 11, (0o600,))
				opt_in = 'enabled' if data == b'observe-v1\n' else 'invalid'
			except FileNotFoundError:
				opt_in = 'absent'
			except (OSError, ValueError):
				opt_in = 'unavailable'
			# Reject a directory replacement or membership change during observation.
			if (stable_source_stat(os.fstat(fd)) != stable_source_stat(opened)
					or stable_source_stat(target.lstat()) != stable_source_stat(opened)):
				return result
			parent_after = cache.lstat()
			if (parent.st_dev, parent.st_ino, parent.st_uid, parent.st_mode) != (
					parent_after.st_dev, parent_after.st_ino, parent_after.st_uid, parent_after.st_mode):
				return result
			return {'schema': 1, 'observed_at': now, 'directory_status': 'observed',
				'sources': rows, 'opt_in': opt_in}
		finally:
			os.close(fd)
	except (OSError, ValueError):
		return result



# Fixed daily ring: retain observations, not process identities or commands.
WORKLOAD_GROUPS = ('ssh_descendant', 'cron_descendant', 'reviewed_service_candidate',
	'apache_shared', 'php_fpm_shared', 'web_descendant', 'database_shared',
	'launcher', 'observer', 'other_or_unknown')
WORKLOAD_SCAN = ('listed', 'readable', 'unreadable', 'cgroup_unreadable', 'limited', 'scan_failed')
WORKLOAD_CHANGES = ('disappeared_or_reused', 'new_or_reused', 'classification_changed', 'counter_regressed')
WORKLOAD_DAYS = 14
WORKLOAD_LIMIT = 300
WORKLOAD_BYTES = 524288
WORKLOAD_MAX_AGE = 420


def workload_count(value):
	return type(value) is int and 0 <= value <= 8192


def workload_seconds(value):
	return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 1000000


def workload_day(at):
	return at // 86400 * 86400


def workload_name(day):
	return f'workload-{day // 86400 % WORKLOAD_DAYS}.json'


def workload_row_valid(row, day, now):
	if not isinstance(row, list) or len(row) != 8:
		return False
	start, at, elapsed, host, groups, first, last, changes = row
	if (type(start) is not int or type(at) is not int or not day <= at < day + 86400
			or not 0 <= at - start <= 10 or at > now or not workload_seconds(elapsed) or not 0.1 <= elapsed <= 9):
		return False
	if host is not None and (not isinstance(host, list) or len(host) != 2 or not all(map(workload_seconds, host))
			or not 0 <= host[1] <= host[0] or host[0] <= 0):
		return False
	for scan in (first, last):
		if (not isinstance(scan, list) or len(scan) != 6 or not all(map(workload_count, scan[:4]))
				or any(type(flag) is not bool for flag in scan[4:])
				or scan[0] != scan[1] + scan[2] or scan[3] > scan[1]):
			return False
	if not isinstance(changes, list) or len(changes) != 4 or not all(map(workload_count, changes)):
		return False
	if not isinstance(groups, list) or len(groups) != len(WORKLOAD_GROUPS):
		return False
	for group in groups:
		if (not isinstance(group, list) or len(group) != 3 or not all(map(workload_count, group[:2]))
				or group[1] > group[0] or (group[2] is None) != (group[1] == 0)
				or (group[2] is not None and not workload_seconds(group[2]))):
			return False
	return sum(group[0] for group in groups) == last[1]


def project_workload(raw, now):
	if (type(raw) is not dict or type(raw.get('schema')) is not int or raw['schema'] != 1
			or raw.get('scope') != 'visible_processes_two_snapshots'
			or raw.get('attribution') != 'not_established' or raw.get('notification_policy') != 'unchanged'):
		raise ValueError('unsupported workload sample')
	def stamp(value):
		if not isinstance(value, str) or len(value) > 40:
			raise ValueError('invalid workload timestamp')
		parsed = datetime.datetime.fromisoformat(value)
		if parsed.utcoffset() != datetime.timedelta(0):
			raise ValueError('non-UTC workload timestamp')
		return int(parsed.timestamp())
	start, at = stamp(raw['started_utc']), stamp(raw['observed_utc'])
	coverage = raw['coverage']
	if coverage['between_samples'] != 'short_lived_processes_unobservable':
		raise ValueError('unsupported sampling model')
	host = raw['host']
	row = [start, at, raw['sample_elapsed_seconds'],
		None if host is None else [host['total_cpu_seconds'], host['busy_cpu_seconds']],
		[[raw['groups'][name][key] for key in ('processes', 'measured', 'cpu_seconds')] for name in WORKLOAD_GROUPS],
		[coverage['first'][key] for key in WORKLOAD_SCAN],
		[coverage['last'][key] for key in WORKLOAD_SCAN],
		[coverage[key] for key in WORKLOAD_CHANGES]]
	if not workload_row_valid(row, workload_day(at), now):
		raise ValueError('invalid workload sample')
	return row


def read_workload_sample(cache, now):
	path = cache / 'wikidebates-internal-workload'
	private_dir(path)
	fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		if stable_source_stat(path.lstat()) != stable_source_stat(os.fstat(fd)):
			raise ValueError('workload directory changed')
		data, _ = read_monitor_source(fd, 'latest.json', 16384, (0o600,))
		return project_workload(json.loads(data), now)
	finally:
		os.close(fd)


def refresh_workload_reports(directory, cache, now):
	"""Called under the existing collection lock; deduplicate sample times, not poll times."""
	private_dir(directory)
	oldest = workload_day(now) - (WORKLOAD_DAYS - 1) * 86400
	# Fixed slots only; expiry by publication time is conservative around midnight.
	for slot in range(WORKLOAD_DAYS):
		path = directory / f'workload-{slot}.json'
		try:
			info = path.lstat()
			if private_file(info) and info.st_mtime < oldest:
				path.unlink()
		except FileNotFoundError:
			pass
	row = read_workload_sample(cache, now)
	at = row[1]
	if now - at > WORKLOAD_MAX_AGE:
		return
	day = workload_day(at)
	name = workload_name(day)
	fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		try:
			raw, _ = read_monitor_source(fd, name, WORKLOAD_BYTES, (0o600,))
			record = json.loads(raw)
		except FileNotFoundError:
			record = None
	finally:
		os.close(fd)
	if record is not None:
		if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1
				or type(record.get('day')) is not int or record['day'] % 86400 != 0
				or workload_name(record['day']) != name or record['day'] > day
				or type(record.get('limited')) is not bool or not isinstance(record.get('samples'), list)
				or len(record['samples']) > WORKLOAD_LIMIT):
			raise ValueError('invalid workload history')
		if record['day'] != day:
			if record['day'] >= oldest:
				raise ValueError('workload slot collision')
			record = None
	if record is None:
		record = {'schema': 1, 'day': day, 'limited': False, 'samples': []}
	rows = record['samples']
	if (not all(workload_row_valid(item, day, now) for item in rows)
			or any(a[1] >= b[1] for a, b in zip(rows, rows[1:]))):
		raise ValueError('invalid stored workload rows')
	if rows and at <= rows[-1][1]:
		if at == rows[-1][1] and row != rows[-1]:
			raise ValueError('conflicting workload sample')
		return
	rows.append(row)
	if len(rows) > WORKLOAD_LIMIT:
		record['limited'] = True
		del rows[0]
	# Rebuild the envelope; never propagate extraneous stored fields.
	publish_private_report(directory, name, {'schema': 1, 'day': day,
		'limited': record['limited'], 'samples': rows}, WORKLOAD_BYTES)



# CPU accounting of fixed cgroup-v2 trees. Parent and child values overlap.
CGROUP_ROLES = ('root', 'init', 'system', 'users', 'apache', 'php_fpm',
	'mariadb', 'mysql', 'cron', 'ssh', 'root_user', 'monitor_user')
CGROUP_STATES = ('observed', 'unavailable', 'identity_changed', 'counter_regressed')
CGROUP_MAX_INTERVAL_US = 900000000
CGROUP_MAX_SCAN_US = 2000000
CGROUP_LIMIT = 900
CGROUP_BYTES = 524288
CGROUP_MAX_INT = 9007199254740991
CGROUP_BASELINE = 'cgroup-cpu-state.json'


def cgroup_paths(uid):
	return ('', 'init.scope', 'system.slice', 'user.slice',
		'system.slice/apache2.service', 'system.slice/php8.4-fpm.service',
		'system.slice/mariadb.service', 'system.slice/mysql.service',
		'system.slice/cron.service', 'system.slice/ssh.service',
		'user.slice/user-0.slice', f'user.slice/user-{uid}.slice')


def cgroup_int(value):
	return type(value) is int and 0 <= value <= CGROUP_MAX_INT


def read_kernel_file(fd, name, maximum):
	# Pseudo-files can have st_size == 0; bound the actual read.
	with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
		info = os.fstat(stream.fileno())
		if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(fd).st_dev:
			raise ValueError('not a regular file on the observed kernel mount')
		data = stream.read(maximum + 1)
	if len(data) > maximum:
		raise ValueError('oversized kernel observation')
	return data


def cgroup_mount_matches(raw, device):
	# Require the root of the visible cgroup2 mount, not a visible subtree or v1 mount.
	major_minor = f'{os.major(device)}:{os.minor(device)}'.encode('ascii')
	matches = []
	for line in raw.splitlines():
		left, sep, right = line.partition(b' - ')
		fields = left.split()
		if sep and len(fields) >= 6 and fields[4] == b'/sys/fs/cgroup':
			matches.append(fields[2] == major_minor and fields[3] == b'/' and right.split()[:1] == [b'cgroup2'])
	return matches == [True]


def cgroup_usage(raw):
	values = [line.split()[1:] for line in raw.splitlines() if line.split()[:1] == [b'usage_usec']]
	if len(values) != 1 or len(values[0]) != 1 or not re.fullmatch(rb'[0-9]{1,16}', values[0][0]):
		raise ValueError('invalid cgroup CPU counter')
	value = int(values[0][0])
	if not cgroup_int(value):
		raise ValueError('cgroup CPU counter out of range')
	return value


def read_cgroup_counter(root_fd, root, relative, device):
	flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
	fd = os.dup(root_fd)
	try:
		for part in relative.split('/') if relative else ():
			child = os.open(part, flags, dir_fd=fd)
			os.close(fd)
			fd = child
			if os.fstat(fd).st_dev != device:
				raise ValueError('cgroup mount changed')
		before = os.fstat(fd)
		usage = cgroup_usage(read_kernel_file(fd, 'cpu.stat', 4096))
		after = (root / relative).lstat()
		identity = (before.st_dev, before.st_ino)
		if (identity != (after.st_dev, after.st_ino) or not stat.S_ISDIR(after.st_mode)
				or not all(map(cgroup_int, identity))):
			raise ValueError('cgroup identity changed')
		return [*identity, usage]
	finally:
		os.close(fd)


def cgroup_snapshot():
	# Fixed host paths only. Boot and inode identifiers remain in private CLI state.
	root = Path('/sys/fs/cgroup')
	start = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000
	with open('/proc/self/mountinfo', 'rb') as handle:
		mounts = handle.read(262145)
	with open('/proc/sys/kernel/random/boot_id', 'rb') as handle:
		boot = handle.read(65).strip()
	if len(mounts) > 262144 or not re.fullmatch(rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot):
		raise ValueError('invalid cgroup host identity')
	fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		info = os.fstat(fd)
		if not cgroup_mount_matches(mounts, info.st_dev):
			raise ValueError('unsupported cgroup mount')
		rows = []
		for relative in cgroup_paths(os.geteuid()):
			try:
				rows.append(read_cgroup_counter(fd, root, relative, info.st_dev))
			except (OSError, ValueError):
				rows.append(None)
		if (root.lstat().st_dev, root.lstat().st_ino) != (info.st_dev, info.st_ino):
			raise ValueError('cgroup root changed')
	finally:
		os.close(fd)
	end = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000
	result = {'schema': 1, 'boot': boot.decode('ascii'), 'at': int(time.time()),
		'monotonic_us': end, 'scan_us': end - start, 'counters': rows}
	if not valid_cgroup_snapshot(result):
		raise ValueError('invalid cgroup snapshot')
	return result


def valid_cgroup_snapshot(row):
	return (isinstance(row, dict) and set(row) == {'schema', 'boot', 'at', 'monotonic_us', 'scan_us', 'counters'}
		and type(row['schema']) is int and row['schema'] == 1
		and isinstance(row['boot'], str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', row['boot'])
		and cgroup_int(row['at']) and cgroup_int(row['monotonic_us']) and cgroup_int(row['scan_us'])
		and row['scan_us'] <= CGROUP_MAX_SCAN_US
		and isinstance(row['counters'], list) and len(row['counters']) == len(CGROUP_ROLES)
		and all(value is None or (isinstance(value, list) and len(value) == 3 and all(map(cgroup_int, value)))
			for value in row['counters']))


def cgroup_interval(previous, current):
	"""Never bridge a reboot, clock jump, long gap or changed root identity."""
	if not valid_cgroup_snapshot(current):
		raise ValueError('invalid current cgroup state')
	if current['counters'][0] is None:
		return 'unavailable', None
	if previous is None:
		return 'baseline', None
	if not valid_cgroup_snapshot(previous):
		raise ValueError('invalid previous cgroup state')
	if previous['boot'] != current['boot']:
		return 'reboot', None
	elapsed = current['monotonic_us'] - previous['monotonic_us']
	wall = current['at'] - previous['at']
	if not 1000000 <= elapsed <= CGROUP_MAX_INTERVAL_US or wall < 1 or abs(wall * 1000000 - elapsed) > 3000000:
		return 'gap_or_clock_change', None
	a, b = previous['counters'], current['counters']
	if a[0] is None or b[0] is None:
		return 'unavailable', None
	if a[0][:2] != b[0][:2] or b[0][2] < a[0][2]:
		return 'root_changed', None
	values = []
	for old, new in zip(a, b):
		if old is None or new is None:
			values.append(['unavailable', None])
		elif old[:2] != new[:2]:
			values.append(['identity_changed', None])
		elif new[2] < old[2]:
			values.append(['counter_regressed', None])
		else:
			values.append(['observed', new[2] - old[2]])
	return 'observed', [previous['at'], current['at'], elapsed, max(previous['scan_us'], current['scan_us']), values]


def cgroup_row_valid(row, day, now):
	if not isinstance(row, list) or len(row) != 5:
		return False
	start, end, elapsed, scan, values = row
	return (all(map(cgroup_int, (start, end, elapsed, scan))) and day <= end < day + 86400
		and 1 <= end - start <= 903 and end <= now and 1000000 <= elapsed <= CGROUP_MAX_INTERVAL_US
		and abs((end - start) * 1000000 - elapsed) <= 3000000 and scan <= CGROUP_MAX_SCAN_US
		and isinstance(values, list) and len(values) == len(CGROUP_ROLES)
		and all(isinstance(value, list) and len(value) == 2 and value[0] in CGROUP_STATES
			and (cgroup_int(value[1]) if value[0] == 'observed' else value[1] is None) for value in values)
		and values[0][0] == 'observed')


def read_cgroup_report(directory, name, maximum):
	fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		try:
			raw, _ = read_monitor_source(fd, name, maximum, (0o600,))
		except FileNotFoundError:
			return None
		return json.loads(raw)
	finally:
		os.close(fd)


def refresh_cgroup_reports(directory, snapshot=None):
	"""Use the existing collection lock and tick; state advances before history."""
	private_dir(directory)
	current = cgroup_snapshot() if snapshot is None else snapshot
	if not valid_cgroup_snapshot(current):
		raise ValueError('invalid cgroup snapshot')
	now = current['at']
	day = workload_day(now)
	oldest = day - (WORKLOAD_DAYS - 1) * 86400
	name = f'cgroup-cpu-{day // 86400 % WORKLOAD_DAYS}.json'
	previous = read_cgroup_report(directory, CGROUP_BASELINE, 8192)
	outcome, row = cgroup_interval(previous, current)
	record = read_cgroup_report(directory, name, CGROUP_BYTES)
	if record is not None:
		if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1
				or type(record.get('day')) is not int or record['day'] % 86400 != 0
				or record['day'] // 86400 % WORKLOAD_DAYS != day // 86400 % WORKLOAD_DAYS
				or record['day'] > day or type(record.get('limited')) is not bool
				or not isinstance(record.get('intervals'), list) or len(record['intervals']) > CGROUP_LIMIT):
			raise ValueError('invalid cgroup history')
		if record['day'] != day:
			if record['day'] >= oldest:
				raise ValueError('cgroup history slot collision')
			record = None
	if record is None:
		record = {'schema': 1, 'day': day, 'limited': False, 'intervals': []}
	rows = record['intervals']
	if (not all(cgroup_row_valid(item, day, now) for item in rows)
			or any(a[1] > b[0] for a, b in zip(rows, rows[1:]))):
		raise ValueError('invalid stored cgroup intervals')
	if row is not None and (not cgroup_row_valid(row, day, now) or (rows and row[0] < rows[-1][1])):
		raise ValueError('overlapping cgroup interval')
	# Commit the baseline first. An interruption can lose one interval, never
	# replay an already published interval or silently double-count CPU.
	publish_private_report(directory, CGROUP_BASELINE, current, 8192)
	fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		os.fsync(fd)
	finally:
		os.close(fd)
	if row is not None:
		rows.append(row)
		if len(rows) > CGROUP_LIMIT:
			record['limited'] = True
			del rows[0]
	publish_private_report(directory, name, {'schema': 1, 'day': day, 'limited': record['limited'],
		'collected_at': now, 'collection_status': outcome, 'intervals': rows}, CGROUP_BYTES)
	for slot in range(WORKLOAD_DAYS):
		path = directory / f'cgroup-cpu-{slot}.json'
		if path.name == name:
			continue
		try:
			info = path.lstat()
			if private_file(info) and info.st_mtime < oldest:
				path.unlink()
		except FileNotFoundError:
			pass



# Fixed, local request accounting. Raw log data and identifiers never leave
# this CLI process. Windows are assigned by PHP completion, not CPU accrual.
REQUEST_CPU_LIMIT = 8 * 1024 * 1024
REQUEST_CPU_BYTES = 4 * 1024 * 1024
REQUEST_CPU_WINDOW = 300
REQUEST_CPU_LAG = 30
REQUEST_CPU_WIKIS = ('FR', 'EN', 'DE', 'ES', 'IT', 'PT', 'DEV', 'FARM', 'MILITOTHEQUE')
# Original Apache route labels are optional and observational. Keep all
# earlier family indices; FPM path/script classification is the fallback.
REQUEST_CPU_FAMILIES = ('api', 'rest', 'load', 'wiki_special', 'wiki_property',
	'wiki_category', 'wiki_other_title', 'index_uri', 'index_other_uri', 'other_php', 'unknown',
	'index_special_title', 'index_property_title', 'index_category_title',
	'wiki_property_pagination_seen', 'wiki_category_pagination_seen',
	'index_property_pagination_seen', 'index_category_pagination_seen')
REQUEST_CPU_ROUTE_SOURCES = ('apache_route_label', 'fpm_script_or_path')
# First pilot only: FR/EN, three positively recognized title families.
REQUEST_AUTH_KINDS = (b'login', b'signup', b'mobile', b'-')
REQUEST_AUTH_METHODS = (b'GET', b'POST')
REQUEST_AUTH_MAX_ROWS = 2 * len(REQUEST_AUTH_KINDS) * 3 * 2
REQUEST_APACHE_ROUTES = {
	b'wiki_special': 3, b'wiki_property': 4, b'wiki_category': 5,
	b'wiki_other_title': 6, b'index_uri': 7, b'index_special_title': 11,
	b'index_property_title': 12, b'index_category_title': 13,
}
REQUEST_APACHE_PAGED = {4: 14, 5: 15, 12: 16, 13: 17}
REQUEST_CPU_TRANSPORTS = ('both_loopback', 'loopback_peer_other_client', 'non_loopback_peer', 'unknown',
	'cloudflare_peer_snapshot', 'other_remote_peer_snapshot')
# Official https://www.cloudflare.com/ips-v4 and /ips-v6, reviewed 2026-12-26.
# A dated snapshot, not an authentication or firewall allowlist. No network
# fetch on the collector tick. Renew by reviewing the official lists.
REQUEST_CF_VALID_FROM = 1798300800  # 2026-12-26 16:00 UTC
REQUEST_CF_VALID_UNTIL = REQUEST_CF_VALID_FROM + 30 * 86400
REQUEST_CF_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
	'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
	'141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
	'197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
	'104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
	'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
	'2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
))
REQUEST_CPU_COUNTS = ('old_format', 'invalid_token', 'no_id', 'ambiguous',
	'unmatched', 'inconsistent', 'matched', 'other_script')
REQUEST_ID = rb'[A-Za-z0-9_@-]{16,128}'
REQUEST_DECIMAL = rb'[0-9]{1,12}(?:\.[0-9]{1,6})?'
# The escaped User-Agent is exactly one quoted field. A client cannot
# introduce an extra trusted-looking field by quoting text in its UA.
APACHE_REQUEST_RE = re.compile(rb'(' + REQUEST_ID + rb') (\d{15,17}) (\d{15,17}) (\S+) (\S+) (\S+) ([A-Z]+) (\d{3}) "(?:[^"\\]|\\.)*"'
	rb'(?: "wd-route-v1:(-|wiki_special|wiki_property|wiki_category|wiki_other_title|index_uri|index_special_title|index_property_title|index_category_title):(seen|-)"'
	rb'(?: "wd-auth-v1:(login|signup|mobile|-):(seen|-)")?)?')
FPM_REQUEST_RE = re.compile(rb'(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}) (\S+) "([A-Z]+) (.*?)" (\d{3}) (' + REQUEST_DECIMAL + rb')ms \d+KB (.+)')
FPM_CPU_RE = re.compile(rb'(-|' + REQUEST_ID + rb')\|(' + REQUEST_DECIMAL + rb')')
REQUEST_MONTHS = (b'Jan', b'Feb', b'Mar', b'Apr', b'May', b'Jun',
	b'Jul', b'Aug', b'Sep', b'Oct', b'Nov', b'Dec')


def request_log_tail(path):
	"""Read at most 8 MiB from one regular, nonlinked, still named log.
	Append is allowed; rename or observed truncation invalidates the read.
	Only complete lines are used. No old rotations or raw log persistence.
	"""
	path = Path(path)
	if path.resolve() != path:
		raise ValueError('linked request log')
	with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
		before = os.fstat(stream.fileno())
		if not stat.S_ISREG(before.st_mode):
			raise ValueError('not a regular request log')
		offset = max(0, before.st_size - REQUEST_CPU_LIMIT)
		stream.seek(offset)
		raw = stream.read(before.st_size - offset)
		after = os.fstat(stream.fileno())
		named = path.lstat()
		if (len(raw) != before.st_size - offset or after.st_size < before.st_size
				or named.st_size < before.st_size
				or (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino)
				or not stat.S_ISREG(named.st_mode)):
			raise ValueError('request log rotated or truncated during read')
	lines = raw.split(b'\n')[int(offset > 0):-1]
	if len(lines) > 200000:
		raise ValueError('request log line limit')
	return lines, len(raw), offset > 0


def request_fpm_stamp(stamp):
	# %b is locale dependent in strptime; PHP's English month names are fixed.
	month = REQUEST_MONTHS.index(stamp[3:6]) + 1
	offset = int(stamp[22:24]) * 60 + int(stamp[24:26])
	if stamp[21:22] == b'-':
		offset = -offset
	return int(datetime.datetime(int(stamp[7:11]), month, int(stamp[:2]),
		int(stamp[12:14]), int(stamp[15:17]), int(stamp[18:20]),
		tzinfo=datetime.timezone(datetime.timedelta(minutes=offset))).timestamp())


def request_source_meta(size, truncated, times, invalid, lines):
	return [size, truncated, min(times) if times else None,
		max(times) if times else None, invalid, lines]


def request_sources_bracket(start, end, apache, fpm):
	return (apache[2] is not None and fpm[2] is not None
		and apache[2] <= start - 4 and apache[3] >= end + 4
		and fpm[2] <= start and fpm[3] >= end and apache[4] == fpm[4] == 0)


def request_wiki(host, scope):
	if scope == 'militotheque':
		return 8 if host in (b'militotheque.org', b'www.militotheque.org') else None
	if scope == 'farm':
		for index, name in enumerate(REQUEST_CPU_WIKIS[:8]):
			if host == name.lower().encode('ascii') + b'.wikidebates.org':
				return index
	return None


def request_cpu_family(uri, script):
	"""Fixed path/script labels; never return a URL, title or query value."""
	if script.endswith(b'/api.php'):
		return 0
	if script.endswith(b'/rest.php'):
		return 1
	if script.endswith(b'/load.php'):
		return 2
	if not script.endswith(b'/index.php'):
		return 9
	if len(uri) > 8192 or not uri.startswith(b'/') or uri.startswith(b'//') or any(c < 32 or c == 127 for c in uri):
		return 10
	try:
		# Deliberately discard any query rather than treat absent %q as evidence.
		path = urllib.parse.unquote(urllib.parse.urlsplit(uri.decode('utf-8')).path, errors='strict')
	except (ValueError, UnicodeError):
		return 10
	if path in ('/w/index.php', '/index.php'):
		return 7
	if not path.startswith('/wiki/'):
		return 8
	title = path[6:]
	if not title:
		return 10
	prefix = detail_alias(title.split(':', 1)[0]) if ':' in title else ''
	if prefix in ('special', 'spécial', 'especial', 'speciale', 'spezial'):
		return 3
	if prefix in ('attribut', 'property', 'attributo', 'propiedad', 'propriedade', 'eigenschaft'):
		return 4
	if prefix in ('catégorie', 'category', 'categoría', 'categoria', 'kategorie'):
		return 5
	# Not a proof of an ordinary article: unknown namespaces and query actions
	# can be present in this group.
	return 6


def request_cpu_original_route(family, is_index, route, pagination):
	"""Use only fixed original-request labels, never infer missing pagination."""
	if is_index and route in REQUEST_APACHE_ROUTES:
		label = REQUEST_APACHE_ROUTES[route]
		return REQUEST_APACHE_PAGED.get(label, label) if pagination == b'seen' else label, 0
	return family, 1


def request_cpu_transport(client, peer, observed_at=None):
	"""Connection evidence only; never authenticate from IP membership."""
	def parse_address(raw):
		if not 1 <= len(raw) <= 64 or b'%' in raw:
			raise ValueError('invalid address')
		address = ipaddress.ip_address(raw.decode('ascii'))
		if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
			address = address.ipv4_mapped
		return address
	try:
		peer_address, client_address = parse_address(peer), parse_address(client)
	except (ValueError, UnicodeError):
		return 3
	if peer_address.is_loopback:
		return 0 if client_address.is_loopback else 1
	if observed_at is None or not REQUEST_CF_VALID_FROM <= observed_at < REQUEST_CF_VALID_UNTIL:
		return 2
	return 4 if any(peer_address in network for network in REQUEST_CF_NETWORKS) else 5


# Positive-only records from the reviewed MediaWiki pre-execution hook.
# The same FPM UID can write this journal; this is not tamper-proof
# evidence against a compromised local process or a stolen session.
TECHNICAL_MARKER_PATH = Path('/home/users/webmaster/files/wikidebates-technical-api-log/technical-api.log')
TECHNICAL_MARKER_LIMIT = 16 * 1024 * 1024
TECHNICAL_MARKER_RE = re.compile(rb'v1 ([0-9]{10}) (' + REQUEST_ID + rb') (FR|EN|DE|ES|IT|PT|DEV|FARM) account-session')


def technical_marker_parent(info):
	return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
		and stat.S_IMODE(info.st_mode) == 0o700)


def technical_marker_snapshot(path):
	"""Read the bounded active journal without locking out FPM appenders.
	Require an owner-private directory and the same private inode throughout.
	No caller-provided path is accepted by the collector or the web task.
	"""
	path = Path(path)
	if path.parent.resolve() != path.parent:
		raise PermissionError('linked marker directory')
	fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	try:
		parent = os.fstat(fd)
		if not technical_marker_parent(parent):
			raise PermissionError('unsafe marker directory')
		try:
			before = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
		except FileNotFoundError:
			return None
		if not private_file(before) or before.st_size > TECHNICAL_MARKER_LIMIT:
			raise PermissionError('unsafe or oversized marker file')
		with os.fdopen(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
			opened = os.fstat(stream.fileno())
			identity = (before.st_dev, before.st_ino)
			if not private_file(opened) or (opened.st_dev, opened.st_ino) != identity or opened.st_size < before.st_size:
				raise ValueError('marker changed before read')
			raw = stream.read(before.st_size)
			after = os.fstat(stream.fileno())
			named = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
		current_parent = path.parent.lstat()
		if (not technical_marker_parent(current_parent)
				or (current_parent.st_dev, current_parent.st_ino) != (parent.st_dev, parent.st_ino)
				or len(raw) != before.st_size
				or any(not private_file(info) or (info.st_dev, info.st_ino) != identity
					or info.st_size < before.st_size or info.st_size > TECHNICAL_MARKER_LIMIT for info in (after, named))):
			raise ValueError('marker changed during read')
		return raw
	finally:
		os.close(fd)


def parse_technical_markers(raw, now):
	if not raw:
		return 'empty', [0, 0, 0, 0], {}
	if len(raw) > TECHNICAL_MARKER_LIMIT or raw.count(b'\n') > 200000:
		return 'unavailable', None, {}
	lines = raw.split(b'\n')
	complete = lines[-1] == b''
	if complete:
		lines.pop()
	if len(lines) > 200000:
		return 'unavailable', None, {}
	markers, malformed, duplicates = {}, 0, 0
	for i, line in enumerate(lines):
		match = TECHNICAL_MARKER_RE.fullmatch(line) if complete or i < len(lines) - 1 else None
		if match is None or int(match[1]) > now + 5:
			malformed += 1
			continue
		at, rid, wiki = match.groups()
		if rid in markers:
			duplicates += 1
		else:
			markers[rid] = (int(at), REQUEST_CPU_WIKIS.index(wiki.decode('ascii')))
	meta = [len(raw), len(lines), malformed, duplicates]
	if malformed or duplicates:
		return 'invalid', meta, {}
	return 'observed', meta, markers


def read_technical_markers(now, path=TECHNICAL_MARKER_PATH):
	try:
		raw = technical_marker_snapshot(path)
		if raw is None:
			return 'absent', None, {}
		return parse_technical_markers(raw, now)
	except FileNotFoundError:
		# A disappearing file, directory or rotation is not a clean empty log.
		return 'unavailable', None, {}
	except (OSError, ValueError, OverflowError):
		return 'unavailable', None, {}


def project_request_cpu(apache_log, fpm_log, start, end, now, marker_observation=None):
	"""Join unique IDs only within the bounded inputs; never infer origin."""
	ap_lines, ap_bytes, ap_truncated = apache_log
	fpm_lines, fpm_bytes, fpm_truncated = fpm_log
	apache, duplicates, ap_times = {}, set(), []
	ap_invalid = 0
	for line in ap_lines:
		match = APACHE_REQUEST_RE.fullmatch(line) if len(line) <= 65536 else None
		if not match:
			ap_invalid += 1
			continue
		rid, began, finished, host, client, peer, method, status, route, pagination, auth, return_key = match.groups()
		began, finished = int(began), int(finished)
		if began > finished or finished > (now + 5) * 1000000:
			ap_invalid += 1
			continue
		ap_times.append(finished // 1000000)
		if rid in apache:
			duplicates.add(rid)
		else:
			apache[rid] = (began, finished, host.lower(), method, status, request_cpu_transport(client, peer, finished // 1000000), route, pagination, auth, return_key)

	fpm_times, rows, fpm_ids = [], [], set()
	fpm_invalid = 0
	fpm_duplicates = set()
	for line in fpm_lines:
		match = FPM_REQUEST_RE.fullmatch(line) if len(line) <= 65536 else None
		if not match:
			fpm_invalid += 1
			continue
		stamp, token, method, uri, status, duration, script = match.groups()
		try:
			at = request_fpm_stamp(stamp)
			if not 0 <= at <= now + 5:
				raise ValueError('invalid completion time')
		except (ValueError, OverflowError):
			fpm_invalid += 1
			continue
		fpm_times.append(at)
		cpu_match = FPM_CPU_RE.fullmatch(token)
		rid, cpu = None, None
		if cpu_match:
			rid, pct = cpu_match.groups()
			# milliseconds * percent / 100 -> CPU milliseconds; convert to us.
			usec = float(duration) * float(pct) * 10
			if math.isfinite(usec) and 0 <= usec <= 1000000000000:
				cpu = round(usec)
			if rid != b'-':
				if rid in fpm_ids:
					fpm_duplicates.add(rid)
				else:
					fpm_ids.add(rid)
		if start <= at < end:
			scope = ('farm' if b'/farm.wikidebates.org/' in script else
				'militotheque' if b'/militotheque.org/' in script else 'other')
			rows.append((at, scope, token == b'-', rid, cpu, method, status, request_cpu_family(uri, script), script.endswith(b'/index.php')))

	counts = [0] * len(REQUEST_CPU_COUNTS)
	groups = {}
	families, transports, route_sources, auth_groups = {}, {}, {}, {}
	marker_status, marker_meta, markers = marker_observation or ('unavailable', None, {})
	positive, rejected = {}, 0
	total_cpu, matched_cpu, other_cpu = None, None, None
	other_measured = 0
	for at, scope, legacy, rid, cpu, method, status, family, is_index in rows:
		if scope == 'other':
			counts[7] += 1
			if cpu is not None:
				other_measured += 1
				other_cpu = (other_cpu or 0) + cpu
			continue
		if legacy:
			counts[0] += 1
			continue
		if cpu is None:
			counts[1] += 1
			continue
		total_cpu = (total_cpu or 0) + cpu
		if rid == b'-':
			counts[2] += 1
		elif rid in duplicates or rid in fpm_duplicates:
			counts[3] += 1
		elif rid not in apache:
			counts[4] += 1
		else:
			began, finished, host, ap_method, ap_status, transport, original_route, pagination, auth, return_key = apache[rid]
			wiki = request_wiki(host, scope)
			if wiki is None or method != ap_method or status != ap_status or abs(finished - at * 1000000) > 3000000:
				counts[5] += 1
				continue
			counts[6] += 1
			matched_cpu = (matched_cpu or 0) + cpu
			group = groups.setdefault(wiki, [wiki, 0, 0, 0, 0, 0, 0])
			group[1] += 1
			group[2] += cpu
			if family == 0 and method in (b'GET', b'POST'):
				index = 3 if method == b'GET' else 5
				group[index] += 1
				group[index + 1] += cpu
			family, source = request_cpu_original_route(family, is_index, original_route, pagination)
			route = families.setdefault((wiki, family), [wiki, family, 0, 0, 0, 0])
			route[2] += 1
			route[3] += cpu
			if status in (b'403', b'418', b'429'):
				route[4] += 1
				route[5] += cpu
			connection = transports.setdefault((wiki, transport), [wiki, transport, 0, 0])
			connection[2] += 1
			connection[3] += cpu
			provenance = route_sources.setdefault((wiki, source), [wiki, source, 0, 0])
			provenance[2] += 1
			provenance[3] += cpu
			# Optional subset of matched FR/EN special routes with an explicit
			# original Apache label. A dash is not proof of absence or of
			# an unrelated page. Never classify from an escaped User-Agent.
			if wiki < 2 and source == 0 and family in (3, 11) and auth is not None:
				kind = REQUEST_AUTH_KINDS.index(auth)
				verb = REQUEST_AUTH_METHODS.index(method) if method in REQUEST_AUTH_METHODS else 2
				key_seen = int(return_key == b'seen')
				key = (wiki, kind, verb, key_seen)
				entry = auth_groups.setdefault(key, [*key, 0, 0, 0, 0])
				entry[4] += 1
				entry[5] += cpu
				if status in (b'403', b'418', b'429'):
					entry[6] += 1
					entry[7] += cpu
			# Only an already unambiguous Apache/FPM join can be marked.
			# The marker time is a whole second at the pre-execution hook.
			if marker_status == 'observed' and rid in markers:
				marked_at, marked_wiki = markers[rid]
				if family == 0 and wiki < 8 and marked_wiki == wiki and began // 1000000 <= marked_at <= min(at, finished // 1000000):
					entry = positive.setdefault(wiki, [wiki, 0, 0])
					entry[1] += 1
					entry[2] += cpu
				else:
					rejected += 1
	ap_meta = request_source_meta(ap_bytes, ap_truncated, ap_times, ap_invalid, len(ap_lines))
	fpm_meta = request_source_meta(fpm_bytes, fpm_truncated, fpm_times, fpm_invalid, len(fpm_lines))
	result = [start, end, now, 'bracketed' if request_sources_bracket(start, end, ap_meta, fpm_meta) else 'partial',
		ap_meta, fpm_meta, counts, [total_cpu, matched_cpu, other_cpu, other_measured],
		[groups[k] for k in sorted(groups)],
		[[families[k] for k in sorted(families)], [transports[k] for k in sorted(transports)],
			[route_sources[k] for k in sorted(route_sources)]]]
	if marker_observation is not None or auth_groups:
		result.append([marker_status, marker_meta, rejected, [positive[k] for k in sorted(positive)]])
	if auth_groups:
		result.append([auth_groups[k] for k in sorted(auth_groups)])
	return result


def request_count(value):
	return type(value) is int and 0 <= value <= 200000


def request_source_valid(source, now):
	if not isinstance(source, list) or len(source) != 6:
		return False
	size, truncated, first, last, invalid, lines = source
	return (cgroup_int(size) and size <= REQUEST_CPU_LIMIT and type(truncated) is bool
		and request_count(invalid) and request_count(lines) and invalid <= lines
		and ((first is None and last is None and invalid == lines)
			or (cgroup_int(first) and cgroup_int(last) and first <= last <= now + 5 and invalid < lines)))


def request_cpu_details_valid(details, groups):
	if not isinstance(details, list) or len(details) not in (2, 3):
		return False
	# All axes independently partition the SAME matched treatments.
	totals = {group[0]: (group[1], group[2]) for group in groups}
	api_minimum = {group[0]: (group[3] + group[5], group[4] + group[6]) for group in groups}
	family_order = REQUEST_CPU_FAMILIES if len(details) == 3 else REQUEST_CPU_FAMILIES[:11]
	axes = [(details[0], family_order, 6), (details[1], REQUEST_CPU_TRANSPORTS, 4)]
	if len(details) == 3:
		axes.append((details[2], REQUEST_CPU_ROUTE_SOURCES, 4))
	for axis, categories, width in axes:
		if not isinstance(axis, list) or len(axis) > len(REQUEST_CPU_WIKIS) * len(categories):
			return False
		sums = {wiki: [0, 0] for wiki in totals}
		api = {}
		last = (-1, -1)
		for entry in axis:
			if not isinstance(entry, list) or len(entry) != width:
				return False
			wiki, category, count, used = entry[:4]
			if (not request_count(wiki) or wiki not in totals or not request_count(category)
					or category >= len(categories) or (wiki, category) <= last
					or not request_count(count) or count == 0 or not cgroup_int(used)):
				return False
			if width == 6:
				refused, refused_cpu = entry[4:]
				if (not request_count(refused) or refused > count or not cgroup_int(refused_cpu)
						or refused_cpu > used or (refused == 0 and refused_cpu != 0)):
					return False
				if category == 0:
					api[wiki] = (count, used)
			last = (wiki, category)
			sums[wiki][0] += count
			sums[wiki][1] += used
			if sums[wiki][0] > totals[wiki][0] or sums[wiki][1] > totals[wiki][1]:
				return False
		if any(tuple(sums[wiki]) != total for wiki, total in totals.items()):
			return False
		if width == 6 and any(api.get(wiki, (0, 0))[0] < minimum[0] or api.get(wiki, (0, 0))[1] < minimum[1]
				for wiki, minimum in api_minimum.items()):
			return False
	return True


def request_account_evidence_valid(evidence, details, matched):
	if not isinstance(evidence, list) or len(evidence) != 4 or len(details) != 3:
		return False
	status, meta, rejected, positive = evidence
	if not request_count(rejected) or not isinstance(positive, list) or len(positive) > 8:
		return False
	if status in ('absent', 'unavailable'):
		return meta is None and rejected == 0 and positive == []
	if not isinstance(meta, list) or len(meta) != 4 or not all(map(cgroup_int, meta)):
		return False
	size, lines, malformed, duplicates = meta
	if size > TECHNICAL_MARKER_LIMIT or not request_count(lines) or malformed + duplicates > lines:
		return False
	if status == 'empty':
		return meta == [0, 0, 0, 0] and rejected == 0 and positive == []
	if size == 0 or lines == 0 or size < lines:
		return False
	if status == 'invalid':
		return malformed + duplicates > 0 and rejected == 0 and positive == []
	if status != 'observed' or malformed or duplicates:
		return False
	limits = {g[0]: (g[2], g[3]) for g in details[0] if g[1] == 0}
	last, total = -1, rejected
	for row in positive:
		if not isinstance(row, list) or len(row) != 3:
			return False
		wiki, count, used = row
		if (not request_count(wiki) or not last < wiki < 8 or wiki not in limits
				or not request_count(count) or count == 0 or not cgroup_int(used)
				or count > limits[wiki][0] or used > limits[wiki][1]):
			return False
		last, total = wiki, total + count
	return total <= min(matched, lines)


def request_auth_evidence_valid(evidence, details):
	"""Nonempty bounded subset, not an exhaustive partition or auth verdict."""
	if not isinstance(evidence, list) or not 1 <= len(evidence) <= REQUEST_AUTH_MAX_ROWS or len(details) != 3:
		return False
	limits = {}
	for g in details[0]:
		if g[0] < 2 and g[1] in (3, 11):
			limit = limits.setdefault(g[0], [0, 0, 0, 0])
			for i, v in enumerate(g[2:]):
				limit[i] += v
	provenance = {g[0]: g[2:] for g in details[2] if g[1] == 0}
	sums = {}
	last = (-1, -1, -1, -1)
	for row in evidence:
		if not isinstance(row, list) or len(row) != 8:
			return False
		wiki, kind, verb, seen, n, used, refused, refused_cpu = row
		if (not all(map(request_count, (wiki, kind, verb, seen, n, refused)))
				or wiki not in limits or wiki not in provenance or kind >= 4 or verb >= 3 or seen >= 2
				or tuple(row[:4]) <= last or n == 0 or refused > n
				or not cgroup_int(used) or not cgroup_int(refused_cpu)
				or refused_cpu > used or (refused == 0 and refused_cpu != 0)):
			return False
		last = tuple(row[:4])
		total = sums.setdefault(wiki, [0, 0, 0, 0])
		for i, v in enumerate(row[4:]):
			total[i] += v
		if (any(v > limit for v, limit in zip(total, limits[wiki]))
				or total[0] > provenance[wiki][0] or total[1] > provenance[wiki][1]):
			return False
	return True


def request_cpu_row_valid(row, day, now):
	# Keep legacy nine-column rows intact. Absence of detail is not zero.
	if not isinstance(row, list) or len(row) not in (9, 10, 11, 12):
		return False
	start, end, captured, coverage, apache, fpm, counts, cpu, groups = row[:9]
	if (not all(map(cgroup_int, (start, end, captured))) or not day <= start < day + 86400
			or start % REQUEST_CPU_WINDOW or end != start + REQUEST_CPU_WINDOW
			or not end + REQUEST_CPU_LAG <= captured < end + REQUEST_CPU_LAG + REQUEST_CPU_WINDOW
			or captured > now or not request_source_valid(apache, captured) or not request_source_valid(fpm, captured)
			or coverage != ('bracketed' if request_sources_bracket(start, end, apache, fpm) else 'partial')
			or not isinstance(counts, list) or len(counts) != 8 or not all(map(request_count, counts))
			or sum(counts) > fpm[5] - fpm[4] or not isinstance(cpu, list) or len(cpu) != 4
			or not request_count(cpu[3]) or cpu[3] > counts[7] or not isinstance(groups, list)
			or len(groups) > len(REQUEST_CPU_WIKIS)):
		return False
	for value, count in zip(cpu[:3], (sum(counts[2:7]), counts[6], cpu[3])):
		if (value is None) != (count == 0) or (value is not None and not cgroup_int(value)):
			return False
	if (cpu[1] or 0) > (cpu[0] or 0):
		return False
	last, n, used = -1, 0, 0
	for group in groups:
		if not isinstance(group, list) or len(group) != 7:
			return False
		wiki, count, value, get, get_cpu, post, post_cpu = group
		if (not request_count(wiki) or not last < wiki < len(REQUEST_CPU_WIKIS)
				or not all(map(request_count, (count, get, post))) or count == 0
				or not all(map(cgroup_int, (value, get_cpu, post_cpu)))
				or get + post > count or get_cpu + post_cpu > value
				or (get == 0 and get_cpu != 0) or (post == 0 and post_cpu != 0)):
			return False
		last, n, used = wiki, n + count, used + value
	return (n == counts[6] and used == (cpu[1] or 0)
		and (len(row) == 9 or request_cpu_details_valid(row[9], groups))
		and (len(row) < 11 or request_account_evidence_valid(row[10], row[9], counts[6]))
		and (len(row) < 12 or request_auth_evidence_valid(row[11], row[9])))


def refresh_request_cpu_reports(directory, now):
	"""At most one bounded log scan per completed five-minute UTC slot."""
	private_dir(directory)
	end = (now - REQUEST_CPU_LAG) // REQUEST_CPU_WINDOW * REQUEST_CPU_WINDOW
	start = end - REQUEST_CPU_WINDOW
	day = workload_day(start)
	oldest = workload_day(now) - (WORKLOAD_DAYS - 1) * 86400
	name = f'request-cpu-{day // 86400 % WORKLOAD_DAYS}.json'
	record = read_cgroup_report(directory, name, REQUEST_CPU_BYTES)
	if record is not None:
		if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1
				or type(record.get('day')) is not int or record['day'] % 86400
				or record['day'] // 86400 % WORKLOAD_DAYS != day // 86400 % WORKLOAD_DAYS
				or record['day'] > day or not isinstance(record.get('windows'), list)
				or len(record['windows']) > 288):
			raise ValueError('invalid request CPU history')
		if record['day'] != day:
			if record['day'] >= oldest:
				raise ValueError('request CPU slot collision')
			record = None
	rows = record['windows'] if record is not None else []
	if (not all(request_cpu_row_valid(row, day, now) for row in rows)
			or any(a[1] > b[0] for a, b in zip(rows, rows[1:]))):
		raise ValueError('invalid stored request CPU windows')
	if rows and start < rows[-1][1]:
		return
	row = project_request_cpu(
		request_log_tail('/var/log/wikidebates-correlation/access.log'),
		request_log_tail('/var/log/php8.4-fpm-webmaster-access.log'), start, end, now,
		read_technical_markers(now))
	if not request_cpu_row_valid(row, day, now):
		raise ValueError('invalid request CPU projection')
	publish_private_report(directory, name, {'schema': 1, 'day': day, 'windows': [*rows, row]}, REQUEST_CPU_BYTES)
	for slot in range(WORKLOAD_DAYS):
		path = directory / f'request-cpu-{slot}.json'
		if path.name == name:
			continue
		try:
			info = path.lstat()
			if private_file(info) and info.st_mtime < oldest:
				path.unlink()
		except FileNotFoundError:
			pass


def publish(directory, lang, report):
	if lang not in ('fr', 'en'):
		raise ValueError('invalid wiki')
	publish_private_report(directory, lang + '.json', report, 8192)


def publish_private_report(directory, filename, report, maximum):
	if not re.fullmatch(r'(?:fr|en|incidents-(?:[1-9]|10)|fpm-sources|workload-(?:[0-9]|1[0-3])|cgroup-cpu-(?:state|[0-9]|1[0-3])|request-cpu-(?:[0-9]|1[0-3]))\.json', filename):
		raise ValueError('invalid private report name')
	private_dir(directory)
	target = directory / filename
	if target.exists() or target.is_symlink():
		if not private_file(target.lstat()):
			raise PermissionError('unsafe existing report')
	body = json.dumps(report, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
	if len(body) > maximum:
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
	state_root = Path(profile['state_root']) if 'state_root' in profile else private
	directory = state_root / 'reports'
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
			# The optional index can be absent while the existing collector remains healthy.
			if any(value['status'] != 'observed' for name, value in report['sections'].items()
					if name != 'dependency_index_status'):
				success = False
		try:
			refresh_incident_reports(directory, Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.cache/wikidebates-server-incidents', int(time.time()))
		except (OSError, ValueError, RuntimeError):
			# Incident observation must never interrupt the established collector.
			print('MCP_INCIDENT_REPORT_UNAVAILABLE', flush=True)
		try:
			cache = Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.cache'
			publish_private_report(directory, 'fpm-sources.json',
				observe_fpm_sources(cache, int(time.time())), 4096)
		except (OSError, ValueError, RuntimeError):
			# Optional source observation cannot stop established collection or queued jobs.
			print('MCP_FPM_SOURCE_REPORT_UNAVAILABLE', flush=True)
		try:
			cache = Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.cache'
			refresh_workload_reports(directory, cache, int(time.time()))
		except (OSError, ValueError, RuntimeError, TypeError, KeyError, OverflowError, RecursionError):
			print('MCP_WORKLOAD_REPORT_UNAVAILABLE', flush=True)
		try:
			refresh_cgroup_reports(directory)
		except (OSError, ValueError, RuntimeError, TypeError, KeyError, OverflowError, RecursionError):
			print('MCP_CGROUP_CPU_UNAVAILABLE', flush=True)
		try:
			refresh_request_cpu_reports(directory, int(time.time()))
		except (OSError, ValueError, RuntimeError, TypeError, KeyError, OverflowError, RecursionError):
			print('MCP_REQUEST_CPU_UNAVAILABLE', flush=True)
		try:
			state = maintenance_jobs.run_one( state_root / 'jobs-v1', farm, heads, run, current_heads, fd,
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
