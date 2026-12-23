<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use RuntimeException;

/** Operator-owned CLI collector profile; never sourced from a request. */
function loadCollectorProfile( string $release ): array {
	$owner = fileowner( __FILE__ );
	$path = $release . '/collector.local.json';
	clearstatcache( true, $path );
	$st = @lstat( $path );
	$isolated = $st && ( $st['mode'] & 0170777 ) === 0100640;
	$group = null;
	if ( $isolated ) {
		clearstatcache( true, __FILE__ );
		$source = @lstat( __FILE__ );
		if ( !$source || ( $source['mode'] & 0170000 ) !== 0100000 ||
			( $source['mode'] & 0022 ) !== 0 || $source['nlink'] !== 1 ||
			$owner <= 0 || $source['uid'] !== $owner || $source['gid'] <= 0 ||
			!function_exists( 'posix_geteuid' ) || posix_geteuid() === $owner || posix_geteuid() === 0
		) {
			throw new RuntimeException( 'Unsafe release identity' );
		}
		$group = $source['gid'];
	}
	foreach ( [ $release, dirname( $release ) ] as $directory ) {
		clearstatcache( true, $directory );
		$info = @lstat( $directory );
		if ( !$info || ( $info['mode'] & 0170777 ) !== ( $isolated ? 0040750 : 0040700 ) ||
			$info['uid'] !== $owner || ( $isolated && $info['gid'] !== $group ) ||
			@realpath( $directory ) !== $directory
		) {
			throw new RuntimeException( 'Unsafe collector directory' );
		}
	}
	if ( !$st || ( $st['mode'] & 0170777 ) !== ( $isolated ? 0100640 : 0100600 ) ||
		$st['uid'] !== $owner || ( $isolated && $st['gid'] !== $group ) ||
		$st['nlink'] !== 1 || $st['size'] > 8192 || @realpath( $path ) !== $path
	) {
		throw new RuntimeException( 'Unsafe collector profile' );
	}
	$raw = @file_get_contents( $path, false, null, 0, 8193 );
	if ( !is_string( $raw ) || strlen( $raw ) > 8192 ) {
		throw new RuntimeException( 'Unavailable collector profile' );
	}
	$row = json_decode( $raw, true, 16, JSON_THROW_ON_ERROR );
	$keys = static function ( $value, array $expected ): bool {
		return is_array( $value ) && count( $value ) === count( $expected ) &&
			!array_diff( $expected, array_keys( $value ) );
	};
	if ( !$keys( $row, $isolated ? [ 'account', 'farm', 'lock', 'wikis', 'state_root' ] :
		[ 'account', 'farm', 'lock', 'wikis' ] ) ||
		!is_string( $row['account'] ) ||
		!preg_match( '/\A[A-Za-z_][A-Za-z0-9_.-]{0,63}\z/D', $row['account'] )
	) {
		throw new RuntimeException( 'Invalid collector profile' );
	}
	foreach ( [ 'farm', 'lock' ] as $key ) {
		$value = $row[$key];
		if ( !is_string( $value ) || $value === '/' ||
			!preg_match( '~\A/[A-Za-z0-9._/-]+\z~D', $value ) ||
			@realpath( $value ) !== $value
		) {
			throw new RuntimeException( 'Invalid collector path' );
		}
	}
	if ( $isolated ) {
		$root = $row['state_root'];
		if ( !is_string( $root ) || $root === '/' || !preg_match( '~\A/[A-Za-z0-9._/-]+\z~D', $root ) ||
			@realpath( $root ) !== $root || $root === dirname( $release ) ||
			str_starts_with( $release, $root . '/' ) || str_starts_with( $root, dirname( $release ) . '/' )
		) {
			throw new RuntimeException( 'Invalid state root' );
		}
		clearstatcache( true, $root );
		$state = @lstat( $root );
		$owner = posix_geteuid();
		if ( !$state || ( $state['mode'] & 0170777 ) !== 0040700 || $state['uid'] !== $owner ) {
			throw new RuntimeException( 'Unsafe state root' );
		}
	}
	clearstatcache( true, $row['lock'] );
	$lock = @lstat( $row['lock'] );
	if ( !is_dir( $row['farm'] ) || !$lock ||
		( $lock['mode'] & 0170777 ) !== 0100600 ||
		$lock['uid'] !== $owner || $lock['nlink'] !== 1
	) {
		throw new RuntimeException( 'Invalid collector installation' );
	}
	$wikis = $row['wikis'];
	if ( !$keys( $wikis, [ 'fr', 'en' ] ) ) {
		throw new RuntimeException( 'Invalid collector wikis' );
	}
	foreach ( $wikis as $wiki ) {
		if ( !$keys( $wiki, [ 'database', 'wiki_id' ] ) ) {
			throw new RuntimeException( 'Invalid collector wiki identity' );
		}
		foreach ( $wiki as $value ) {
			if ( !is_string( $value ) || !preg_match( '/\A[A-Za-z0-9_][A-Za-z0-9_-]{0,127}\z/D', $value ) ) {
				throw new RuntimeException( 'Invalid collector wiki identity' );
			}
		}
	}
	foreach ( [ 'database', 'wiki_id' ] as $key ) {
		if ( $wikis['fr'][$key] === $wikis['en'][$key] ) {
			throw new RuntimeException( 'Ambiguous collector wiki identity' );
		}
	}
	return $row;
}

/** Bind a validated CLI collector profile to the independent HTTP state root. */
function verifyCollectorBinding( string $release, array $profile ): void {
	// Legacy releases and their mutable state shared one parent. In the split
	// installation the protected release parent is deliberately different.
	$stateRoot = $profile['state_root'] ?? dirname( $release );
	if ( $profile['farm'] !== InstallationProfile::FARM_ROOT ||
		$stateRoot !== InstallationProfile::PRIVATE_ROOT
	) {
		throw new RuntimeException( 'Collector profile mismatch' );
	}
}
