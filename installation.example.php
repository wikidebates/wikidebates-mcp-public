<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

/** Fictional example. Never install this example as a live profile. */
final class InstallationProfile {
	public const HOST = 'mcp.example.invalid';
	public const RESOURCE = 'https://' . self::HOST . '/mcp';
	public const PRIVATE_ROOT = '/srv/example/mcp-private';
	public const FARM_ROOT = '/srv/example/wiki';
	public const DEPLOY_REQUEST_DIRECTORY = '/srv/example/deployment-requests';
	public const UPDATE_DIRECTORY = '/srv/example/updates';
	// Optional STATE_UID: specify the independently reviewed owner of runtime state
	// only when it differs from the release source owner. Do not copy a live UID blindly.
	// Optional RELEASE_READ_GID: required with STATE_UID when the non-secret profile
	// is installed mode 0640 under a distinct release owner and reviewed read-only group.
	// Never use this for credentials or writable runtime state.
	public const GITHUB_APP_ID = 1001;
	public const GITHUB_INSTALLATION_ID = 1002;
	public const MINERVA_REPOSITORY_ID = 1003;
}
