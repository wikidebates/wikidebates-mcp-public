#!/usr/bin/env python3
"""Exercise the local profile guard without an actual installation or network."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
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
