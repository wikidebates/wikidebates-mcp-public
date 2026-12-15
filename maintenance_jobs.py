#!/usr/bin/env python3
"""Single-job, bounded, read-only CLI dispatcher. Never execute submitted code."""
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

MAX_BYTES = 131072
MAX_RECORDS = 32
TTL = 900
RETENTION = 86400
ACTIVE = ('queued', 'running')
STATES = ACTIVE + ('succeeded', 'failed', 'cancelled', 'expired', 'interrupted', 'deployment_changed')
CATALOG = json.loads(Path(__file__).with_name('maintenance-catalog.json').read_bytes())['tasks']


def hex_value(value, length):
	return type(value) is str and re.fullmatch('[a-f0-9]{'+str(length)+'}', value) is not None


def valid_parameters(task, wiki, title, after=None, limit=None):
	if type(task) is not str or task not in CATALOG or wiki not in ('fr', 'en') or type(title) is not str:
		return False
	if CATALOG[task].get('cursor') is True:
		return (title == '' and type(after) is int and 0 <= after <= 4294967295
			and type(limit) is int and 1 <= limit <= 1000)
	if after is not None or limit is not None:
		return False
	if not CATALOG[task]['title']:
		return title == ''
	return (0 < len(title.encode('utf-8')) <= 255 and title.strip(' ') == title and not title.startswith('-')
		and not any(ord(c) < 32 or ord(c) == 127 for c in title))


def valid_record(row):
	return (type(row) is dict and hex_value(row.get('id'), 32) and hex_value(row.get('owner'), 64)
		and hex_value(row.get('farm_head'), 40) and hex_value(row.get('core_head'), 40)
		and valid_parameters(row.get('task'), row.get('wiki'), row.get('title'), row.get('after'), row.get('limit'))
		and type(row.get('created')) is int and type(row.get('updated')) is int
		and 0 < row['created'] <= row['updated'] and row.get('state') in STATES)


def private_file(info):
	return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
		and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size <= MAX_BYTES)


def check_directory(path):
	info = path.lstat()
	if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or path.resolve() != path:
		raise PermissionError('unsafe queue directory')


def init_store(directory):
	# Only the CLI collector may initialize the private store.
	directory.mkdir(mode=0o700, exist_ok=True)
	check_directory(directory)
	for name, body in [('queue.lock', b''), ('queue.json', b'[]')]:
		path = directory / name
		try:
			fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
		except FileExistsError:
			if not private_file(path.lstat()):
				raise PermissionError('unsafe existing queue file')
			continue
		with os.fdopen(fd, 'wb') as stream:
			stream.write(body)
			stream.flush()
			os.fsync(stream.fileno())


def open_private(path):
	fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
	if not private_file(os.fstat(fd)):
		os.close(fd)
		raise PermissionError('unsafe queue file')
	return fd


@contextlib.contextmanager
def locked_store(directory):
	check_directory(directory)
	fd = open_private(directory / 'queue.lock')
	try:
		fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		with os.fdopen(open_private(directory / 'queue.json'), 'rb') as stream:
			data = stream.read(MAX_BYTES + 1)
		if len(data) > MAX_BYTES:
			raise ValueError('oversized queue')
		rows = json.loads(data)
		if type(rows) is not list or len(rows) > MAX_RECORDS or not all(valid_record(r) for r in rows):
			raise ValueError('invalid queue')
		if len({r['id'] for r in rows}) != len(rows):
			raise ValueError('duplicate queue identity')
		yield rows
	finally:
		os.close(fd)


def save(directory, rows):
	if len(rows) > MAX_RECORDS or not all(valid_record(r) for r in rows):
		raise ValueError('invalid queue update')
	body = json.dumps(rows, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
	if len(body) > MAX_BYTES:
		raise ValueError('oversized queue update')
	fd, name = tempfile.mkstemp(prefix='.queue-', dir=directory)
	try:
		with os.fdopen(fd, 'wb') as stream:
			stream.write(body)
			stream.flush()
			os.fsync(stream.fileno())
		os.replace(name, directory / 'queue.json')
	finally:
		if os.path.exists(name):
			os.unlink(name)


def claim(directory, heads, now):
	with locked_store(directory) as rows:
		changed = False
		kept = []
		for row in rows:
			if row['state'] not in ACTIVE and row['updated'] < now - RETENTION:
				changed = True
				continue
			# The collector lock serializes workers; a previously running job
			# is interrupted, not replayed. A stale queued job is never run.
			if row['state'] == 'running':
				row['state'] = 'interrupted'
			elif row['state'] == 'queued' and not now - TTL <= row['created'] <= now:
				row['state'] = 'expired'
			elif row['state'] == 'queued' and (row['farm_head'], row['core_head']) != heads:
				row['state'] = 'deployment_changed'
			else:
				kept.append(row)
				continue
			row['updated'] = max(row['updated'], now)
			row['result'] = None
			changed = True
			kept.append(row)
		queued = [r for r in kept if r['state'] == 'queued']
		selected = min(queued, key=lambda r: (r['created'], r['id'])) if queued else None
		if selected:
			selected['state'] = 'running'
			selected['updated'] = max(now, selected['updated'])
			changed = True
		if changed:
			save(directory, kept)
		return dict(selected) if selected else None


def finish(directory, job, state, result, now):
	if state not in ('succeeded', 'failed', 'deployment_changed'):
		raise ValueError('invalid terminal state')
	with locked_store(directory) as rows:
		for row in rows:
			if row['id'] == job['id'] and row['state'] == 'running' and row['updated'] == job['updated']:
				row['state'] = state
				row['updated'] = max(now, row['updated'])
				# Store coverage sparsely: inactive variants and old-collector
				# fields are null in the public schema, not missing evidence
				# to be converted to zero. The PHP reader restores those nulls.
				if state == 'succeeded' and job['task'] == 'cache_coverage' and type(result) is dict:
					result = {key: value for key, value in result.items() if value is not None}
				row['result'] = result if state == 'succeeded' else None
				save(directory, rows)
				return
		raise RuntimeError('claim changed')


def runtime_report(wiki):
	"""Fixed system-interpreter probe. No wiki bootstrap or submitted code."""
	if wiki not in ('fr', 'en') or not sys.flags.isolated or not sys.dont_write_bytecode:
		raise ValueError('invalid Python runtime invocation')
	return {'type': 'wikidebates-python-runtime-v1', 'wiki': wiki,
		'major': sys.version_info.major, 'minor': sys.version_info.minor,
		'micro': sys.version_info.micro, 'implementation': sys.implementation.name,
		'isolated': bool(sys.flags.isolated), 'bytecode_disabled': sys.dont_write_bytecode,
		'non_root': os.geteuid() != 0,
		'cryptography_discoverable': importlib.util.find_spec('cryptography') is not None,
		'jwt_discoverable': importlib.util.find_spec('jwt') is not None}


def command_for(farm, job):
	if not valid_parameters(job['task'], job['wiki'], job['title'], job.get('after'), job.get('limit')):
		raise ValueError('invalid job arguments')
	entry = CATALOG[job['task']]
	# Python diagnostics are release-local code, not a path or interpreter
	# selected by the request. The reviewed catalog pins the exact program.
	if job['task'] == 'python_runtime':
		if entry['script'] != 'maintenance_jobs.py':
			raise ValueError('invalid runtime program')
		script = Path(__file__).absolute()
	else:
		script = farm / entry['script']
	# Only the separately reviewed exact coverage script needs a larger bound.
	size_limit = 81920 if job['task'] == 'cache_coverage' else 65536
	if script.resolve(strict=True) != script or not script.is_file() or script.stat().st_size > size_limit:
		raise PermissionError('script path not canonical')
	body = script.read_bytes()
	blob = hashlib.sha1(b'blob '+str(len(body)).encode('ascii')+b'\0'+body, usedforsecurity=False).hexdigest()
	approved = {entry['blob']}
	if job['task'] == 'cache_coverage' and 'successor_blob' in entry:
		# Exact reviewed #472 scheduler-only successor; retain the
		# previously reviewed installation during rollout.
		approved.add(entry['successor_blob'])
	if blob not in approved:
		raise PermissionError('reviewed script differs')
	if job['task'] == 'python_runtime':
		return ['/usr/bin/python3', '-I', '-B', str(script), '--python-runtime', job['wiki']]
	# The census calls autoloaded rewrite and target-verification code.
	# Refuse a changed implementation even if its CLI entry point is unchanged.
	for relative, expected in entry.get('dependencies', {}).items():
		dependency = farm / relative
		if (dependency.resolve(strict=True) != dependency or not dependency.is_file()
				or dependency.stat().st_size > 65536):
			raise PermissionError('reviewed dependency path differs')
		payload = dependency.read_bytes()
		digest = hashlib.sha1(b'blob '+str(len(payload)).encode('ascii')+b'\0'+payload,
			usedforsecurity=False).hexdigest()
		approved_dependency = {expected}
		if job['task'] == 'redundant_title_census':
			# Exact #483 successor: audit mode and CLI stay read-only.
			# Only this separately reviewed existing dependency may differ.
			successor = entry.get('dependency_successors', {}).get(relative)
			if successor is not None:
				approved_dependency.add(successor)
		if digest not in approved_dependency:
			raise PermissionError('reviewed dependency differs')
	argv = ['/usr/bin/php', str(script), '--wiki', job['wiki']]
	match job['task']:
		case 'cache_queue_summary':
			argv += ['--summary', '--json']
		case 'cache_coverage':
			argv += ['--reviewed-graph', '--regime-observation']
		case 'parent_navigation' | 'recent_debate_changes':
			argv += ['--page', job['title']]
		case 'retired_smw_inventory':
			argv += ['--language', job['wiki']]
		case 'redundant_title_census':
			argv += ['--expected-wiki', job['wiki']+'wikidebates', '--summary-only',
				'--after', str(job['after']), '--limit', str(job['limit'])]
		case _:
			raise ValueError('unimplemented task')
	return argv


def coverage_fields(raw, wiki):
	"""Flatten the existing bounded coverage aggregates, never subject data."""
	if (raw.get('type') != 'wikidebates-cache-regime-observation-v1'
		or raw.get('wiki') != wiki+'wikidebates' or raw.get('preview_only') is not True
		or raw.get('execution_authorized') is not False):
		raise ValueError('wrong coverage report')
	reason = raw.get('reason')
	if reason not in CATALOG['cache_coverage']['fields']['reason']:
		raise ValueError('unknown coverage outcome')
	observation = raw.get('observation')
	if reason != 'observed':
		if observation is not None:
			raise ValueError('unexpected incomplete observation')
		return {'reason': reason, 'complete': False}
	if (type(observation) is not dict or observation.get('mode') != 'html'
		or observation.get('complete') is not True or observation.get('profile_aware') is not True):
		raise ValueError('incomplete coverage')
	context = observation.get('context')
	if type(context) is not dict or context.get('wiki') != wiki+'wikidebates':
		raise ValueError('wrong coverage context')

	def count(value, maximum):
		if type(value) is not int or not 0 <= value <= maximum:
			raise ValueError('invalid coverage count')
		return value

	profile = observation.get('mobile_profile', 'separate')
	if profile not in ('standard', 'separate'):
		raise ValueError('unknown mobile profile')
	out = {'reason': reason, 'complete': True, 'mobile_profile': profile,
		'graph_epoch': count(context.get('graph_epoch'), 2**63-1)}
	groups = observation.get('groups')
	if type(groups) is not dict or set(groups) != {'arguments', 'other'}:
		raise ValueError('invalid coverage groups')
	population = 0
	durability_present = []
	for name, group in groups.items():
		if type(group) is not dict:
			raise ValueError('invalid coverage group')
		n = count(group.get('population'), 100000)
		population += n
		selected = count(group.get('selected'), min(n, 200))
		checked = count(group.get('checked'), selected)
		excluded = count(group.get('excluded_or_changed'), selected)
		if selected != min(n, 200) or checked + excluded != selected:
			raise ValueError('inconsistent coverage sample')
		for key, value in [('population', n), ('selected', selected), ('checked', checked),
			('excluded_or_changed', excluded)]:
			out[name+'_'+key] = value
		joint = group.get('joint')
		joint_states = ('all-admitted', 'some-admitted', 'none-admitted', 'uncertain')
		if type(joint) is not dict or set(joint) != set(joint_states):
			raise ValueError('invalid joint coverage')
		joint_counts = [count(joint[key], checked) for key in joint_states]
		if sum(joint_counts) != checked:
			raise ValueError('inconsistent joint coverage')
		for key, value in zip(joint_states, joint_counts):
			out[name+'_'+key.replace('-', '_')] = value

		variants = group.get('variants')
		if variants == [] and checked == 0:
			variants = {}
		required = ['vector'] + (['minerva'] if profile == 'standard' else ['minerva_android', 'minerva_iphone'])
		if name == 'arguments':
			required += ['reading']
		if type(variants) is not dict or set(variants) != (set(required) if checked else set()):
			raise ValueError('invalid coverage variants')
		states = ('admitted', 'missing', 'invalid', 'proof-refused', 'busy', 'unavailable')
		for variant in required:
			row = variants.get(variant, {})
			if type(row) is not dict or set(row)-set(states):
				raise ValueError('unknown variant state')
			counts = [count(row.get(key, 0), checked) for key in states]
			if sum(counts) != checked:
				raise ValueError('inconsistent variant coverage')
			for key, value in zip(states, counts):
				out[name+'_'+variant+'_'+key.replace('-', '_')] = value

		# Old reviewed collectors have neither field. Never project missing
		# evidence as zero. A partial new schema is an invalid observation.
		present = 'admitted_durability' in group or 'durable_joint' in group
		durability_present.append(present)
		if not present:
			continue
		proofs = group.get('admitted_durability')
		if proofs == []:
			proofs = {}
		paired = group.get('durable_joint')
		if type(proofs) is not dict or set(proofs)-set(required):
			raise ValueError('invalid durability variants')
		if type(paired) is not dict or set(paired) != {'all-durable', 'all-durable-source-elapsed'}:
			raise ValueError('invalid joint durability')
		all_durable = count(paired['all-durable'], joint['all-admitted'])
		all_elapsed = count(paired['all-durable-source-elapsed'], all_durable)
		out[name+'_all_durable'] = all_durable
		out[name+'_all_durable_source_elapsed'] = all_elapsed
		states = ('strict-only', 'legacy-seal', 'v3-no-separation', 'unclassified',
			'independent-pending', 'independent-elapsed', 'derived-pending', 'derived-elapsed', 'derived-after-source')
		for variant in required:
			admitted = out[name+'_'+variant+'_admitted']
			row = proofs.get(variant, {})
			if type(row) is not dict or set(row)-set(states):
				raise ValueError('unknown durability state')
			values = {key: count(row.get(key, 0), admitted) for key in states}
			if sum(values.values()) != admitted:
				raise ValueError('durability does not reconcile with admission')
			if variant != 'reading' and any(values[key] for key in
				('derived-pending', 'derived-elapsed', 'derived-after-source')):
				raise ValueError('invalid derived HTML durability')
			elapsed = sum(values[key] for key in ('independent-elapsed', 'derived-elapsed', 'derived-after-source'))
			durable = elapsed + values['independent-pending'] + values['derived-pending']
			if all_durable > durable or all_elapsed > elapsed:
				raise ValueError('joint durability exceeds variant counts')
			prefix = name+'_'+variant+'_'
			out[prefix+'durable'] = durable
			out[prefix+'durable_source_elapsed'] = elapsed
			# Unclassified = admitted - durable - strict-only - legacy-seal
			# - v3-no-separation. Keep the queue bounded, while validating
			# every original classification (including unclassified).
			for key in ('strict-only', 'legacy-seal', 'v3-no-separation'):
				out[prefix+key.replace('-', '_')] = values[key]
			if variant == 'reading':
				out[prefix+'derived_after_source'] = values['derived-after-source']
	if any(durability_present) != all(durability_present):
		raise ValueError('mixed durability observation schema')
	out['durability_observed'] = all(durability_present)
	if population > 100000:
		raise ValueError('population exceeds reviewed bound')
	return out


def census_fields(raw, wiki, job):
	"""Verify the bounded cursor receipt, then expose only scalar counts."""
	if (job is None or not valid_parameters('redundant_title_census', wiki, job.get('title'),
			job.get('after'), job.get('limit')) or raw.get('type') != 'summary'
			or raw.get('wiki') != wiki+'wikidebates' or raw.get('read_only') is not True
			or raw.get('authorization') is not False):
		raise ValueError('wrong census report')
	def count(values, key, upper=2**63-1):
		v = values.get(key)
		if type(v) is not int or not 0 <= v <= upper:
			raise ValueError('invalid census count')
		return v
	start = count(raw, 'start_after', 4294967295)
	after = count(raw, 'after', 4294967295)
	limit = count(raw, 'limit', 1000)
	scanned = count(raw, 'scanned', limit)
	eligible = count(raw, 'eligible', scanned)
	removals = count(raw, 'candidate_removals')
	saved = count(raw, 'saved')
	skipped = count(raw, 'skipped')
	if (start != job['after'] or limit != job['limit'] or after < start
			or after-start < scanned or (scanned == 0 and after != start)
			or raw.get('end_reached') is not (scanned < limit)
			or saved or skipped or removals < eligible or (eligible == 0 and removals)):
		raise ValueError('inconsistent census boundary')
	audit = raw.get('audit')
	if type(audit) is not dict:
		raise ValueError('missing census audit')
	roots = audit.get('roots')
	if roots == []:
		roots = {}
	names = ('inspected', 'outside', 'unparsed', 'ambiguous')
	if type(roots) is not dict or set(roots)-set(names):
		raise ValueError('invalid census root classification')
	root_counts = {name: count(roots, name, scanned) if name in roots else 0 for name in names}
	unavailable = count(audit, 'unavailable', scanned)
	if sum(root_counts.values()) + unavailable != scanned or eligible > root_counts['inspected']:
		raise ValueError('incomplete census classification')
	values = {key: raw[key] for key in ('start_after','after','limit','scanned','eligible',
		'candidate_removals','saved','skipped','end_reached','read_only','authorization')}
	values.update({'roots_'+name: value for name,value in root_counts.items()})
	values['unavailable'] = unavailable
	for source, dest in [('ambiguousFields','ambiguous_fields'),('ambiguousRelations','ambiguous_relations'),
			('unverifiedEqual','unverified_equal'),('distinctOrAbsent','distinct_or_absent')]:
		values[dest] = count(audit, source)
	return values


def result_fields(task, raw, wiki, job=None):
	if type(raw) is not dict:
		raise ValueError('invalid result')
	values = dict(raw)
	if task == 'python_runtime':
		if (raw.get('type') != 'wikidebates-python-runtime-v1' or raw.get('wiki') != wiki
			or raw.get('major') != 3 or type(raw.get('major')) is not int
			or any(type(raw.get(k)) is not int or not 0 <= raw[k] <= 999 for k in ('minor', 'micro'))
			or raw.get('implementation') not in ('cpython', 'pypy')
			or raw.get('isolated') is not True or raw.get('bytecode_disabled') is not True
			or any(type(raw.get(k)) is not bool for k in ('non_root', 'cryptography_discoverable', 'jwt_discoverable'))):
			raise ValueError('invalid Python runtime report')
	elif task == 'cache_queue_summary':
		if raw.get('wiki') != wiki+'wikidebates' or raw.get('mode') != 'summary':
			raise ValueError('wrong cache report')
	elif task == 'redundant_title_census':
		values = census_fields(raw, wiki, job)
	elif task == 'cache_coverage':
		values = coverage_fields(raw, wiki)
	elif task == 'parent_navigation':
		if raw.get('language') != wiki or raw.get('status') not in ('available', 'unavailable'):
			raise ValueError('wrong navigation report')
		for container, mapping in [
			('control', {'epoch':'epoch','checkpoint':'checkpoint','seconds_remaining':'seconds_remaining','contract_matches':'contract_matches'}),
			('projection', {'title_matches':'projection_title_matches','revision_matches':'projection_revision_matches','touched_matches':'projection_touched_matches','seconds_remaining':'projection_seconds_remaining'}),
			('navigation', {'status':'navigation_status','public_nodes':'public_nodes','milliseconds':'navigation_ms'}),
		]:
			nested = raw.get(container)
			if isinstance(nested, dict):
				values.update({out:nested.get(key) for key,out in mapping.items()})
	elif task == 'recent_debate_changes':
		if raw.get('language') != wiki or raw.get('status') not in ('available', 'unavailable'):
			raise ValueError('wrong recent-contribution report')
		for container, mapping in [
			('control', {'epoch':'epoch','checkpoint':'checkpoint','seconds_remaining':'seconds_remaining','contract_matches':'contract_matches'}),
			('native_query', {'status':'native_query_status','count':'native_query_count','milliseconds':'native_query_ms'}),
		]:
			nested = raw.get(container)
			if isinstance(nested, dict):
				values.update({out:nested.get(key) for key,out in mapping.items()})
	elif task == 'retired_smw_inventory':
		if raw.get('event') != 'retired-smw-residues' or raw.get('language') != wiki or raw.get('inventory_only') is not True:
			raise ValueError('wrong SMW report')
		for key, out in [('loaded','loaded_count'),('extension_tables','extension_table_count'),('legacy_wikidebates_cache_tables','legacy_cache_table_count')]:
			part = raw.get(key)
			if not isinstance(part, (list, dict)):
				raise ValueError('invalid inventory')
			values[out] = len(part)
		jobs = raw.get('sql_jobs')
		if jobs == []: jobs = {}
		if type(jobs) is not dict or any(type(n) is not int or n < 0 for n in jobs.values()):
			raise ValueError('invalid job counts')
		values['related_job_count'] = sum(jobs.values())
	else:
		raise ValueError('unknown result type')
	out = {}
	for name, kind in CATALOG[task]['fields'].items():
		v = values.get(name)
		if kind == 'count':
			v = v if type(v) is int and 0 <= v <= 2**63-1 else None
		elif kind == 'int':
			v = v if type(v) is int and -2**63 <= v <= 2**63-1 else None
		elif kind == 'bool':
			v = v if type(v) is bool else None
		elif kind == 'number':
			v = v if type(v) in (int,float) and 0 <= v <= 2**63-1 and math.isfinite(v) else None
		else:
			v = v if type(v) is str and v in kind else None
		out[name] = v
	return out


def run_one(directory, farm, heads, bounded, current_heads, fd, still_current):
	"""Called only while holding the existing shared deployment and collector locks."""
	init_store(directory)
	job = claim(directory, heads, int(time.time()))
	if job is None:
		return 'idle'
	state, result = 'failed', None
	try:
		if current_heads(fd) != heads or not still_current():
			state = 'deployment_changed'
		else:
			argv = command_for(farm, job)
			raw = json.loads(bounded(argv, 25, fd))
			result = result_fields(job['task'], raw, job['wiki'], job)
			state = 'succeeded' if current_heads(fd) == heads and still_current() else 'deployment_changed'
	except (OSError, ValueError, RuntimeError, OverflowError, subprocess.SubprocessError):
		# Never return stderr, exception text or arbitrary command output.
		state = 'failed'
	finish(directory, job, state, result, int(time.time()))
	return state


if __name__ == '__main__':
	# The worker module is also the single fixed, reviewed probe program.
	# There is deliberately no command, script path, source or argv API.
	if len(sys.argv) != 3 or sys.argv[1] != '--python-runtime' or sys.argv[2] not in ('fr', 'en'):
		raise SystemExit(2)
	try:
		print(json.dumps(runtime_report(sys.argv[2]), separators=(',', ':'), allow_nan=False))
	except (ValueError, ImportError, OSError):
		raise SystemExit(2)
