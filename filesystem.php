<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use DirectoryIterator;
use Throwable;

const SOURCE_HASH_LIMIT = 1048576;
const SOURCE_SCAN_LIMIT = 2000;
const SOURCE_PAGE_SIZE = 50;

/** Logical code roots only; never expose LocalSettings, Git internals or private data. */
function sourceRoots(): array {
	return [
		'farm' => [ 'relative' => '', 'areas' => [ 'docs', 'maintenance' ], 'files' => [ 'README.md' ] ],
		'core' => [ 'relative' => 'extensions/Wikidebates',
			'areas' => [ 'src', 'maintenance', 'docs', 'i18n', 'modules', 'resources', 'sql', 'tests' ],
			'files' => [ 'README.md', 'extension.json' ] ],
		'vector' => [ 'relative' => 'skins/Vector',
			'areas' => [ 'includes', 'resources', 'templates', 'i18n', 'tests', 'docs' ],
			'files' => [ 'README.md', 'skin.json' ] ],
		'minerva' => [ 'relative' => 'skins/MinervaNeue',
			'areas' => [ 'includes', 'resources', 'templates', 'i18n', 'tests', 'docs' ],
			'files' => [ 'README.md', 'skin.json' ] ],
	];
}

function discoverSourceRoots(): array {
	$out = [];
	foreach ( sourceRoots() as $id => $entry ) {
		$out[] = [ 'scope' => $id, 'areas' => $entry['areas'], 'root_files' => $entry['files'] ];
	}
	return [ 'operations' => [ 'list', 'stat' ], 'roots' => $out, 'page_size' => SOURCE_PAGE_SIZE,
		'max_page' => 40, 'hash_max_bytes' => SOURCE_HASH_LIMIT, 'content_returned' => false ];
}

function sourceNameAllowed( string $name ): bool {
	return preg_match( '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/D', $name ) === 1 &&
		!str_contains( $name, '..' ) &&
		!preg_match( '/(?:secret|credential|password|localsettings|private|token|keypair|apikey|api[_-]key)/i', $name ) &&
		!in_array( strtolower( $name ), [ 'vendor', 'node_modules', 'cache', 'logs', 'tmp', 'temp', 'uploads', 'images', 'keys' ], true );
}

function sourcePathAllowed( array $entry, string $path ): bool {
	if ( $path === '' ) { return true; }
	if ( strlen( $path ) > 512 ) { return false; }
	$parts = explode( '/', $path );
	if ( count( $parts ) > 10 ) { return false; }
	foreach ( $parts as $part ) {
		if ( !sourceNameAllowed( $part ) ) { return false; }
	}
	return in_array( $parts[0], $entry['areas'], true ) ||
		( count( $parts ) === 1 && in_array( $parts[0], $entry['files'], true ) );
}

/** Reject links, special files, hardlinked files and unrecognized file extensions. */
function sourceEntry( string $absolute, string $name ): ?array {
	if ( !sourceNameAllowed( $name ) ) { return null; }
	clearstatcache( true, $absolute );
	$st = @lstat( $absolute );
	if ( !$st || @realpath( $absolute ) !== $absolute ) { return null; }
	$type = $st['mode'] & 0170000;
	if ( $type === 0040000 ) { return [ 'name' => $name, 'kind' => 'directory' ]; }
	if ( $type !== 0100000 || $st['nlink'] !== 1 ||
		!preg_match( '/\.(?:php|inc|js|mjs|cjs|ts|css|less|scss|json|md|rst|txt|xml|sql|py|sh|mustache|lua|svg|html|yaml|yml)$/iD', $name ) ) {
		return null;
	}
	return [ 'name' => $name, 'kind' => 'file', 'bytes' => $st['size'], 'modified_at' => $st['mtime'] ];
}

/** Hash only bounded regular code files; no contents ever cross the tool boundary. */
function sourceBlob( string $path ): ?string {
	clearstatcache( true, $path );
	$before = @lstat( $path );
	if ( !$before || ( $before['mode'] & 0170000 ) !== 0100000 || $before['nlink'] !== 1 ||
		$before['size'] < 0 || $before['size'] > SOURCE_HASH_LIMIT || @realpath( $path ) !== $path ) {
		return null;
	}
	$handle = @fopen( $path, 'rb' );
	if ( !$handle ) { return null; }
	try {
		$same = static function ( array $a, array $b ): bool {
			foreach ( [ 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ] as $key ) {
				if ( $a[$key] !== $b[$key] ) { return false; }
			}
			return true;
		};
		$opened = fstat( $handle );
		if ( !$opened || !$same( $before, $opened ) ) { return null; }
		$ctx = hash_init( 'sha1' );
		hash_update( $ctx, 'blob ' . $before['size'] . "\0" );
		$remaining = $before['size'];
		while ( $remaining > 0 ) {
			$chunk = fread( $handle, min( 65536, $remaining ) );
			if ( $chunk === false || $chunk === '' ) { return null; }
			hash_update( $ctx, $chunk );
			$remaining -= strlen( $chunk );
		}
		if ( fread( $handle, 1 ) !== '' ) { return null; }
		$after = fstat( $handle );
		clearstatcache( true, $path );
		$named = @lstat( $path );
		if ( !$after || !$named || !$same( $before, $after ) || !$same( $before, $named ) ||
			@realpath( $path ) !== $path ) {
			return null;
		}
		return hash_final( $ctx );
	} finally {
		fclose( $handle );
	}
}

function exploreSource( string $action, string $scope, string $path = '', int $page = 1, string $farm = FARM ): array {
	$entry = sourceRoots()[$scope] ?? null;
	if ( $entry === null || !in_array( $action, [ 'list', 'stat' ], true ) ||
		$page < 1 || $page > 40 || ( $action === 'stat' && $page !== 1 ) || !sourcePathAllowed( $entry, $path ) ) {
		return [ 'status' => 'invalid_request', 'read_only' => true ];
	}
	try {
		$farm = @realpath( $farm );
		if ( $farm === false || !@is_dir( $farm ) ) { return [ 'status' => 'unavailable' ]; }
		$root = $farm . ( $entry['relative'] === '' ? '' : '/' . $entry['relative'] );
		if ( @realpath( $root ) !== $root || !@is_dir( $root ) ) { return [ 'status' => 'unavailable' ]; }
		$absolute = $root;
		if ( $path !== '' ) {
			foreach ( explode( '/', $path ) as $part ) {
				$absolute .= '/' . $part;
				if ( @realpath( $absolute ) !== $absolute ) { return [ 'status' => 'unavailable' ]; }
			}
		}
		$head = revision( $root, $farm );
		$base = [ 'status' => 'observed', 'scope' => $scope, 'path' => $path,
			'installed_head' => $head, 'observed_at' => time(), 'read_only' => true,
			'note' => 'Worktree metadata only, not a proof of Git tracking or worktree integrity. No source content returned.' ];
		if ( $action === 'stat' ) {
			if ( $path === '' ) { return $base + [ 'entry' => [ 'kind' => 'directory' ] ]; }
			$item = sourceEntry( $absolute, basename( $path ) );
			if ( $item === null ) { return [ 'status' => 'unavailable' ]; }
			if ( $item['kind'] === 'file' ) {
				$item['git_blob_sha1'] = sourceBlob( $absolute );
			}
			return $base + [ 'entry' => $item ];
		}
		if ( !@is_dir( $absolute ) ) { return [ 'status' => 'unavailable' ]; }
		$items = [];
		$scanned = 0;
		foreach ( new DirectoryIterator( $absolute ) as $file ) {
			if ( ++$scanned > SOURCE_SCAN_LIMIT ) { return [ 'status' => 'scan_limit' ]; }
			$name = $file->getFilename();
			$relative = $path === '' ? $name : $path . '/' . $name;
			if ( !sourcePathAllowed( $entry, $relative ) ) { continue; }
			$item = sourceEntry( $absolute . '/' . $name, $name );
			if ( $item !== null ) { $items[] = $item; }
		}
		usort( $items, static fn ( array $a, array $b ): int => strcmp( $a['name'], $b['name'] ) );
		return $base + [ 'total' => count( $items ), 'page' => $page, 'page_size' => SOURCE_PAGE_SIZE,
			'more' => $page * SOURCE_PAGE_SIZE < count( $items ),
			'entries' => array_slice( $items, ( $page - 1 ) * SOURCE_PAGE_SIZE, SOURCE_PAGE_SIZE ) ];
	} catch ( Throwable ) {
		return [ 'status' => 'unavailable' ];
	}
}
