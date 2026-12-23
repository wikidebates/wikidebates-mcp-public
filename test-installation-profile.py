#!/usr/bin/env python3
"""Exercise the local profile guard without an actual installation or network."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parent


class ProfileTests(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.directory = Path(self.tmp.name).resolve()
		self.profile = self.directory / 'installation.local.php'
		shutil.copyfile(SOURCE / 'installation.php', self.directory / 'installation.php')
		self.example = (SOURCE / 'installation.example.php').read_text()

	def write(self, text=None, mode=0o600):
		self.profile.write_text(self.example if text is None else text)
		self.profile.chmod(mode)

	def run_loader(self):
		return subprocess.run([
			'php', '-d', 'open_basedir=' + str(self.directory),
			'-d', 'disable_functions=proc_open,exec,shell_exec,system,passthru',
			str(self.directory / 'installation.php')
		], capture_output=True, text=True)

	def state_profile(self, value):
		return self.example.replace('public const GITHUB_APP_ID', 'public const STATE_UID = ' + value +
			';\n\tpublic const GITHUB_APP_ID')

	def run_php(self, code, *args):
		return subprocess.run([
			'php', '-d', 'open_basedir=' + str(self.directory),
			'-d', 'disable_functions=proc_open,exec,shell_exec,system,passthru',
			'-r', code, *args
		], capture_output=True, text=True)

	def test_explicit_state_owner_is_independent_of_source_owner(self):
		uid = 5001 if os.getuid() != 5001 else 5002
		self.write(self.state_profile(str(uid)))
		result = self.run_php('require $argv[1]; echo \\Wikidebates\\Mcp\\installationStateUid($argv[1]);',
			str(self.directory / 'installation.php'))
		self.assertEqual(result.returncode, 0)
		self.assertEqual(result.stdout, str(uid))

	def test_legacy_state_owner_uses_source_file_owner(self):
		self.write()
		result = self.run_php('require $argv[1]; echo \\Wikidebates\\Mcp\\installationStateUid($argv[1]);',
			str(self.directory / 'installation.php'))
		self.assertEqual(result.returncode, 0)
		self.assertEqual(result.stdout, str(os.getuid()))

	def test_collector_binding_accepts_split_and_legacy_but_not_mismatches(self):
		self.write()
		shutil.copyfile(SOURCE / 'collector-installation.php',
			self.directory / 'collector-installation.php')
		code = r"""
			require $argv[1];
			require $argv[2];
			$profile = json_decode($argv[4], true, 16, JSON_THROW_ON_ERROR);
			\Wikidebates\Mcp\verifyCollectorBinding($argv[3], $profile);
			"""
		state = '/srv/example/mcp-private'
		farm = '/srv/example/wiki'
		for release, profile, valid in (
			(state + '/release-test', {'farm': farm}, True),
			('/srv/example/releases/release-test', {'farm': farm, 'state_root': state}, True),
			('/srv/example/releases/release-test', {'farm': farm}, False),
			('/srv/example/releases/release-test', {'farm': farm, 'state_root': '/srv/other'}, False),
			('/srv/example/releases/release-test', {'farm': '/srv/other', 'state_root': state}, False),
			(state + '/release-test', {'farm': '/srv/other'}, False),
		):
			with self.subTest(release=release, profile=profile):
				result = self.run_php(code, str(self.directory / 'installation.php'),
					str(self.directory / 'collector-installation.php'), release, json.dumps(profile))
				self.assertEqual(result.returncode == 0, valid, result.stderr)

	def test_invalid_state_owner(self):
		for value in ('0', '-1', '4294967295', "'5001'", 'true', 'null'):
			with self.subTest(value=value):
				self.write(self.state_profile(value))
				self.assertNotEqual(self.run_loader().returncode, 0)

	def test_explicit_wrong_state_uid_refuses_existing_runtime_directory(self):
		uid = 5001 if os.getuid() != 5001 else 5002
		self.write(self.state_profile(str(uid)))
		shutil.copyfile(SOURCE / 'jobs.php', self.directory / 'jobs.php')
		shutil.copyfile(SOURCE / 'wikidebia.php', self.directory / 'wikidebia.php')
		queue = self.directory / 'queue'
		queue.mkdir(mode=0o700)
		code = '''require $argv[1]; require $argv[2];
			try { \\Wikidebates\\Mcp\\withJobStore($argv[3], static fn ($rows) => [$rows, []]); exit(1); }
			catch (\\RuntimeException $e) { if ($e->getMessage() !== "Queue not provisioned") exit(2); }
			try { \\Wikidebates\\Mcp\\wdiaPrivateDir($argv[3]); exit(3); }
			catch (\\RuntimeException $e) { if ($e->getMessage() !== "Unsafe worker directory") exit(4); }
			'''
		result = self.run_php(code, str(self.directory / 'jobs.php'), str(self.directory / 'wikidebia.php'),
			str(queue))
		self.assertEqual(result.returncode, 0, result.stderr)


	def test_deployment_receipt_uses_explicit_state_owner(self):
		# The receipt is owned by this process, as is the copied source,
		# but the independently configured state identity is different.
		uid = 5001 if os.getuid() != 5001 else 5002
		self.write(self.state_profile(str(uid)))
		for path in SOURCE.glob('*.php'):
			if path.name != 'installation.php' and not path.name.endswith('.local.php'):
				shutil.copyfile(path, self.directory / path.name)
		(self.directory / 'vendor').symlink_to(SOURCE / 'vendor', target_is_directory=True)
		receipt = self.directory / 'deployment-requests'
		receipt.mkdir(mode=0o700)
		status = receipt / 'status.json'
		status.write_text(json.dumps({'schema': 1, 'request_sha': 'a' * 40,
			'state': 'succeeded', 'updated_at': int(time.time()), 'reason': 'complete'}))
		status.chmod(0o600)
		code = '''require $argv[1];
			if (\\Wikidebates\\Mcp\\deploymentReceipt($argv[2]) !== null) exit(1);'''
		result = subprocess.run(['php', '-d', 'open_basedir=' + str(self.directory) + ':' + str(SOURCE),
			'-d', 'disable_functions=proc_open,exec,shell_exec,system,passthru',
			'-r', code, str(self.directory / 'service.php'), str(receipt)],
			capture_output=True, text=True)
		self.assertEqual(result.returncode, 0, result.stderr)

	def group_profile(self, uid, gid):
		return self.state_profile(str(uid)).replace('public const GITHUB_APP_ID',
			'public const RELEASE_READ_GID = ' + str(gid) + ';\n\tpublic const GITHUB_APP_ID')

	def test_group_read_profile_requires_distinct_explicit_identity(self):
		if os.getuid() == 0 or os.getgid() == 0:
			self.skipTest('non-root release owner and group fixture required')
		uid = 5001 if os.getuid() != 5001 else 5002
		gid = os.getgid()
		loader = self.directory / 'installation.php'
		loader.chmod(0o640)
		self.write(self.group_profile(uid, gid), mode=0o640)
		result = self.run_php('require $argv[1]; echo \\Wikidebates\\Mcp\\installationStateUid($argv[1]);',
			str(loader))
		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(result.stdout, str(uid))
		for profile in (self.example, self.state_profile(str(uid)),
				self.group_profile(os.getuid(), gid), self.group_profile(uid, gid + 1),
				self.group_profile(uid, 0)):
			with self.subTest(profile=profile):
				self.write(profile, mode=0o640)
				self.assertNotEqual(self.run_loader().returncode, 0)
		self.write(self.group_profile(uid, gid), mode=0o660)
		self.assertNotEqual(self.run_loader().returncode, 0)
		self.write(self.group_profile(uid, gid), mode=0o640)
		loader.chmod(0o660)
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_explicit_release_read_group_requires_state_uid(self):
		self.write(self.example.replace('public const GITHUB_APP_ID',
			'public const RELEASE_READ_GID = 1001;\n\tpublic const GITHUB_APP_ID'))
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_missing(self):
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_private_valid(self):
		self.write()
		self.assertEqual(self.run_loader().returncode, 0)

	def test_nonprivate(self):
		self.write(mode=0o644)
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_symlink(self):
		target = self.directory / 'other.php'
		target.write_text(self.example)
		target.chmod(0o600)
		self.profile.symlink_to(target)
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_hardlink(self):
		self.write()
		os.link(self.profile, self.directory / 'alias')
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_invalid_path(self):
		self.write(self.example.replace('/srv/example/wiki', '/srv/example/../wiki'))
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_invalid_identity(self):
		self.write(self.example.replace('GITHUB_APP_ID = 1001', 'GITHUB_APP_ID = 0'))
		self.assertNotEqual(self.run_loader().returncode, 0)

	def test_invalid_resource(self):
		self.write(self.example.replace("'https://' . self::HOST . '/mcp'", "'https://other.invalid/mcp'"))
		self.assertNotEqual(self.run_loader().returncode, 0)


if __name__ == '__main__':
	unittest.main()
