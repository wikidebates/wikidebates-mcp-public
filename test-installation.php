<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

/** Test-only synthetic profile; no live service, credentials or filesystem. */
final class InstallationProfile {
	public const HOST = 'mcp.example.invalid';
	public const RESOURCE = 'https://' . self::HOST . '/mcp';
	public const PRIVATE_ROOT = __DIR__ . '/.unprovisioned-fixture/private';
	public const FARM_ROOT = __DIR__ . '/.unprovisioned-fixture/wiki';
	public const DEPLOY_REQUEST_DIRECTORY = __DIR__ . '/.unprovisioned-fixture/deployment-requests';
	public const UPDATE_DIRECTORY = __DIR__ . '/.unprovisioned-fixture/updates';
	public const GITHUB_APP_ID = 1001;
	public const GITHUB_INSTALLATION_ID = 1002;
	public const MINERVA_REPOSITORY_ID = 1003;
}
