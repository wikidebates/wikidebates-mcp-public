<?php
declare( strict_types = 1 );

// Private example only. Never copy to a web document root.
return [
	'enabled' => false,
	'github_repository_creation_enabled' => false,
	'wikidebia_enabled' => false,
	// Social tools are draft/read/cancel only; independent approval is local.
	'social_enabled' => false,
	// Read-only interaction diagnostic; never grants permission.
	'confirmation_probe_enabled' => false,
	// Fixed one-use root test only; independent installation and explicit scope required.
	'root_test_socket' => '',
	// Empty disables the independent administration-read capability; no socket is provisioned by this file.
	'administration_read_socket' => '',
	// Separate opt-in for paired cache-policy diagnostics; no broker is installed by this file.
	'administration_pair_socket' => '',
	// Separate general read-only host observer; empty means disabled.
	'host_read_socket' => '',
	// Empty disables all Python tools. Requires a separate independently provisioned SEQPACKET socket.
	'python_client_socket' => '',
	// Empty disables the general non-root terminal; independent local grant required.
	'terminal_client_socket' => '',
	// Separate privileged service scope and independent root grant.
	'service_management_enabled' => false,
	// Empty disables settings writes; keyed by explicitly approved immutable repository ID.
	'github_repository_settings_targets' => [],
	// Requires the exact Minerva ID/name in the settings allowlist and settings OAuth scope.
	'github_minerva_protection_enabled' => false,
	// Owner-reviewed diagnostic/test workflow targets only; empty disables dispatch.
	'github_workflow_dispatch_targets' => [],
	'issuer' => '',
	'allowed_subject_sha256' => '',
	'allowed_client_id' => '',
	// Optional fixed release diagnostic only. Both fields empty disables it.
	'machine_diagnostic_client_id' => '',
	'machine_diagnostic_subject_sha256' => '',
];
