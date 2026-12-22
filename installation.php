<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use RuntimeException;

/**
 * An operator provisions this file outside version control inside the private
 * release directory. Tests explicitly define a synthetic profile first.
 * No MCP argument, HTTP header, environment variable or request can select it.
 */
if ( !class_exists( InstallationProfile::class, false ) ) {
	$profile = __DIR__ . '/installation.local.php';
	clearstatcache( true, $profile );
	$st = @lstat( $profile );
	if ( !$st || ( $st['mode'] & 0170777 ) !== 0100600 ||
		$st['uid'] !== fileowner( __FILE__ ) || $st['nlink'] !== 1 ||
		@realpath( $profile ) !== $profile
	) {
		throw new RuntimeException( 'Private installation profile unavailable' );
	}
	require $profile;
}
if ( !class_exists( InstallationProfile::class, false ) ) {
	throw new RuntimeException( 'Private installation profile unavailable' );
}
foreach ( [ InstallationProfile::PRIVATE_ROOT, InstallationProfile::FARM_ROOT,
	InstallationProfile::DEPLOY_REQUEST_DIRECTORY, InstallationProfile::UPDATE_DIRECTORY ] as $directory ) {
	if ( !is_string( $directory ) || !preg_match( '~\A/[A-Za-z0-9._/-]+\z~D', $directory ) ||
		str_contains( $directory, '//' ) || str_ends_with( $directory, '/' ) ||
		array_intersect( explode( '/', $directory ), [ '.', '..' ] )
	) {
		throw new RuntimeException( 'Invalid installation directory' );
	}
}
if ( !is_string( InstallationProfile::HOST ) ||
	!preg_match( '/\A[a-z0-9]+(?:[.-][a-z0-9]+)+\z/D', InstallationProfile::HOST ) ||
	InstallationProfile::RESOURCE !== 'https://' . InstallationProfile::HOST . '/mcp'
) {
	throw new RuntimeException( 'Invalid installation resource' );
}
foreach ( [ InstallationProfile::GITHUB_APP_ID, InstallationProfile::GITHUB_INSTALLATION_ID,
	InstallationProfile::MINERVA_REPOSITORY_ID ] as $id ) {
	if ( !is_int( $id ) || $id <= 0 ) {
		throw new RuntimeException( 'Invalid installation identity' );
	}
}
// Only the independently installed profile can select a different state owner.
// Legacy installations retain the exact per-source ownership check.
if ( defined( InstallationProfile::class . '::STATE_UID' ) &&
	( !is_int( InstallationProfile::STATE_UID ) || InstallationProfile::STATE_UID <= 0 ||
		InstallationProfile::STATE_UID >= 4294967295 )
) {
	throw new RuntimeException( 'Invalid installation state identity' );
}

function installationStateUid( string $sourceFile ): int|false {
	return defined( InstallationProfile::class . '::STATE_UID' ) ?
		InstallationProfile::STATE_UID : fileowner( $sourceFile );
}

unset( $profile, $st, $directory, $id );
