<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use RuntimeException;

/** Operator-owned CLI collector profile; never sourced from a request. */
function loadCollectorProfile( string $release ): array {
	$owner = fileowner( __FILE__ );
	foreach ( [ $release, dirname( $release ) ] as $directory ) {
		clearstatcache( true, $directory );
		$st = @lstat( $directory );
		if ( !$st || ( $st['mode'] & 0170777 ) !== 0040700 ||
			$st['uid'] !== $owner || @realpath( $directory ) !== $directory
		) {
			throw new RuntimeException( 'Unsafe collector directory' );
		}
	}
	$path = $release . '/collector.local.json';
	clearstatcache( true, $path );
	$st = @lstat( $path );
	if ( !$st || ( $st['mode'] & 0170777 ) !== 0100600 ||
		$st['uid'] !== $owner || $st['nlink'] !== 1 ||
		$st['size'] > 8192 || @realpath( $path ) !== $path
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
	if ( !$keys( $row, [ 'account', 'farm', 'lock', 'wikis' ] ) ||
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
