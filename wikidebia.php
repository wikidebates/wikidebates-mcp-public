<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use RuntimeException;
use Throwable;
use Mcp\Schema\ToolAnnotations;
use Mcp\Server\RequestContext;

require_once __DIR__ . '/installation.php';

const WDIA_SCOPE = 'wikidebates:wikidebia:operate';
const WDIA_DIRECTORY = InstallationProfile::PRIVATE_ROOT . '/wikidebia-v1';
const WDIA_DISCOVER = 'wikidebia_discover';
const WDIA_EXECUTE = 'wikidebia_execute';
const WDIA_PROCESS = 'wikidebia_process';
const WDIA_FILES = 'wikidebia_files';
const WDIA_TOOLS = [ WDIA_DISCOVER, WDIA_EXECUTE, WDIA_PROCESS, WDIA_FILES ];
const WDIA_MAX_RECORD = 2097152;
const WDIA_MAX_STATE = 8192;
const WDIA_MAX_PENDING = 64;
const WDIA_MAX_JOBS = 8192;
const WDIA_MAX_LOG = 16777216;

function wdiaPrivateDir( string $path ): void {
	clearstatcache( true, $path );
	$s = @lstat( $path );
	if ( !$s || ( $s['mode'] & 0170777 ) !== 0040700 ||
		$s['uid'] !== installationStateUid( __FILE__ ) || @realpath( $path ) !== $path ) {
		throw new RuntimeException( 'Unsafe worker directory' );
	}
}

function wdiaOpen( string $path, int $limit ) {
	clearstatcache( true, $path );
	$s = @lstat( $path );
	if ( !$s || ( $s['mode'] & 0170777 ) !== 0100600 ||
		$s['uid'] !== installationStateUid( __FILE__ ) || $s['nlink'] !== 1 || $s['size'] > $limit ) {
		throw new RuntimeException( 'Unsafe worker record' );
	}
	$f = @fopen( $path, 'rb' );
	$o = $f ? fstat( $f ) : false;
	if ( !$o || $o['dev'] !== $s['dev'] || $o['ino'] !== $s['ino'] ||
		$o['uid'] !== $s['uid'] || $o['mode'] !== $s['mode'] ||
		$o['nlink'] !== 1 || $o['size'] > $limit ) {
		if ( $f ) { fclose( $f ); }
		throw new RuntimeException( 'Worker record changed' );
	}
	return $f;
}

function wdiaRead( string $path, int $limit = WDIA_MAX_RECORD ): array {
	$f = wdiaOpen( $path, $limit );
	try {
		$raw = stream_get_contents( $f, $limit + 1 );
	} finally {
		fclose( $f );
	}
	if ( !is_string( $raw ) || strlen( $raw ) > $limit ) {
		throw new RuntimeException( 'Oversized worker record' );
	}
	$row = json_decode( $raw, true, 32, JSON_THROW_ON_ERROR );
	if ( !is_array( $row ) ) { throw new RuntimeException( 'Invalid worker record' ); }
	return $row;
}

function wdiaEncode( array $value ): string {
	return json_encode( $value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n";
}

function wdiaWrite( string $path, array $value, int $limit = WDIA_MAX_STATE ): void {
	$data = wdiaEncode( $value );
	if ( strlen( $data ) > $limit ) { throw new RuntimeException( 'Oversized request' ); }
	$temp = tempnam( dirname( $path ), '.record-' );
	if ( $temp === false || dirname( $temp ) !== dirname( $path ) ) {
		throw new RuntimeException( 'Cannot stage worker record' );
	}
	try {
		if ( !chmod( $temp, 0600 ) ) { throw new RuntimeException( 'Unsafe temporary file' ); }
		$f = fopen( $temp, 'wb' );
		if ( !$f ) { throw new RuntimeException( 'Cannot write worker record' ); }
		try {
			if ( fwrite( $f, $data ) !== strlen( $data ) || !fflush( $f ) || !fsync( $f ) ) {
				throw new RuntimeException( 'Cannot persist worker record' );
			}
		} finally { fclose( $f ); }
		if ( !rename( $temp, $path ) ) { throw new RuntimeException( 'Cannot publish record' ); }
	} finally {
		if ( is_file( $temp ) ) { unlink( $temp ); }
	}
}

function wdiaOperation( mixed $value ): bool {
	return is_string( $value ) && ( in_array( $value, [ 'command.run', 'command.help' ], true ) ||
		preg_match( '/\Afile\.[a-z][a-z0-9_.-]{0,63}\z/D', $value ) === 1 );
}

function wdiaState( string $directory, string $id ): array {
	if ( !jobHex( $id, 32 ) ) { throw new RuntimeException( 'Invalid job id' ); }
	$path = $directory . '/jobs/' . $id;
	wdiaPrivateDir( $path );
	$row = wdiaRead( $path . '/status.json', WDIA_MAX_STATE );
	if ( ( $row['version'] ?? null ) !== 1 || ( $row['id'] ?? null ) !== $id ||
		!jobHex( $row['owner'] ?? null, 64 ) || !wdiaOperation( $row['operation'] ?? null ) ||
		!is_int( $row['created'] ?? null ) || $row['created'] < 1 ||
		!is_int( $row['updated'] ?? null ) || $row['updated'] < $row['created'] ||
		!in_array( $row['state'] ?? null, [ 'queued', 'running', 'succeeded', 'failed', 'interrupted', 'cancelled' ], true ) ) {
		throw new RuntimeException( 'Invalid job state' );
	}
	return $row;
}

function wdiaRetired( array $row ): bool {
	return in_array( $row['state'], [ 'succeeded', 'failed', 'cancelled' ], true ) &&
		jobHex( $row['request_sha256'] ?? null, 64 ) &&
		is_int( $row['finished'] ?? null ) && $row['finished'] >= $row['created'] &&
		is_int( $row['retired_at'] ?? null ) && $row['retired_at'] >= $row['finished'];
}

function wdiaPublicState( array $row ): array {
	// Never include owner, request payload, paths, or arbitrary error text.
	$out = array_intersect_key( $row, array_flip( [ 'id', 'operation', 'state', 'created', 'updated',
		'started', 'finished', 'kit_commit', 'output_bytes', 'events', 'log_truncated', 'returncode', 'reason' ] ) );
	unset( $out['reason'] );
	if ( wdiaRetired( $row ) ) { $out['retired_at'] = $row['retired_at']; }
	if ( in_array( $row['reason'] ?? null, [ 'worker_restarted', 'invalid_request_record', 'result_unknown',
		'complete', 'command_failed', 'adapter_rejected', 'execution_unknown', 'cancelled' ], true ) ) {
		$out['reason'] = $row['reason'];
	}
	return $out;
}

function wdiaWithQueue( string $directory, Closure $callback ): array {
	wdiaPrivateDir( $directory );
	wdiaPrivateDir( $directory . '/jobs' );
	$f = wdiaOpen( $directory . '/queue.lock', 0 );
	try {
		if ( !flock( $f, LOCK_EX | LOCK_NB ) ) { return [ 'status' => 'busy' ]; }
		return $callback();
	} finally { fclose( $f ); }
}

function wdiaRows( string $directory ): array {
	$rows = [];
	foreach ( new \FilesystemIterator( $directory . '/jobs', \FilesystemIterator::SKIP_DOTS ) as $entry ) {
		$id = $entry->getFilename();
		if ( !jobHex( $id, 32 ) ) { continue; }
		$row = wdiaState( $directory, $id );
		if ( wdiaRetired( $row ) ) { continue; }
		if ( count( $rows ) >= WDIA_MAX_JOBS ) { throw new RuntimeException( 'Job store capacity' ); }
		$rows[] = $row;
	}
	usort( $rows, static fn ( array $a, array $b ): int =>
		[ $b['created'], $b['id'] ] <=> [ $a['created'], $a['id'] ] );
	return $rows;
}

function wdiaMaintenanceStatus( $value ): array {
	if ( !is_array( $value ) ) { return []; }
	$schemas = [
		'retention' => [ 'archived', 'removed_files', 'reclaimed_bytes' ],
		'transfers' => [ 'expired', 'reclaimed_bytes', 'staging_removed', 'skipped' ],
	];
	$out = [];
	foreach ( $schemas as $kind => $keys ) {
		$row = $value[$kind] ?? null;
		if ( !is_array( $row ) || !is_int( $row['updated'] ?? null ) || $row['updated'] <= 0 ) { continue; }
		$status = $row['status'] ?? null;
		if ( $status === 'failed' ) {
			$out[$kind] = [ 'updated' => $row['updated'], 'status' => 'failed' ];
			continue;
		}
		$counts = [];
		foreach ( $keys as $key ) {
			if ( !is_int( $row[$key] ?? null ) || $row[$key] < 0 ) { continue 2; }
			$counts[$key] = $row[$key];
		}
		$expected = $kind === 'transfers' && $counts['skipped'] > 0 ? 'partial' : 'succeeded';
		if ( $status === $expected ) {
			$out[$kind] = [ 'updated' => $row['updated'], 'status' => $status ] + $counts;
		}
	}
	return $out;
}

/** Read the fixed release marker, not a mutable runtime-state record. */
function wdiaReleaseMarker() {
	$path = __DIR__ . '/SOURCE_COMMIT';
	if ( !defined( InstallationProfile::class . '::RELEASE_READ_GID' ) ) {
		return wdiaOpen( $path, 128 );
	}
	clearstatcache( true, __FILE__ );
	clearstatcache( true, $path );
	$source = @lstat( __FILE__ );
	$s = @lstat( $path );
	if ( !$source || !$s || ( $source['mode'] & 0170000 ) !== 0100000 ||
		( $source['mode'] & 0022 ) !== 0 || $source['nlink'] !== 1 ||
		$source['uid'] <= 0 || $source['uid'] === installationStateUid( __FILE__ ) ||
		$source['gid'] !== InstallationProfile::RELEASE_READ_GID ||
		( $s['mode'] & 0170777 ) !== 0100640 || $s['uid'] !== $source['uid'] ||
		$s['gid'] !== $source['gid'] || $s['nlink'] !== 1 || $s['size'] !== 41 ||
		@realpath( $path ) !== $path ) {
		throw new RuntimeException( 'Unsafe release marker' );
	}
	$f = @fopen( $path, 'rb' );
	$o = $f ? fstat( $f ) : false;
	if ( !$o || $o['dev'] !== $s['dev'] || $o['ino'] !== $s['ino'] ||
		$o['uid'] !== $s['uid'] || $o['gid'] !== $s['gid'] ||
		$o['mode'] !== $s['mode'] || $o['nlink'] !== 1 || $o['size'] !== 41 ) {
		if ( $f ) { fclose( $f ); }
		throw new RuntimeException( 'Release marker changed' );
	}
	$raw = stream_get_contents( $f, 42 );
	if ( !is_string( $raw ) || preg_match( '/\\A[a-f0-9]{40}\\n\\z/D', $raw ) !== 1 || !rewind( $f ) ) {
		fclose( $f );
		throw new RuntimeException( 'Invalid release marker' );
	}
	return $f;
}

function wdiaRuntimeStatus( string $directory ): array {
	$out = [];
	try {
		$f = wdiaReleaseMarker();
		try { $commit = trim( stream_get_contents( $f, 129 ) ); }
		finally { fclose( $f ); }
		if ( jobHex( $commit, 40 ) ) { $out['mcp_commit'] = $commit; }
	} catch ( Throwable ) {}
	try {
		$row = wdiaRead( $directory . '/worker-status.json', WDIA_MAX_STATE );
		if ( ( $row['version'] ?? null ) === 1 &&
			in_array( $row['status'] ?? null, [ 'ready', 'project_busy', 'unavailable' ], true ) &&
			is_int( $row['updated'] ?? null ) && $row['updated'] > 0 ) {
			$worker = [ 'status' => $row['status'], 'updated' => $row['updated'] ];
			foreach ( [ 'mcp_commit', 'kit_commit' ] as $key ) {
				if ( jobHex( $row[$key] ?? null, 40 ) ) { $worker[$key] = $row[$key]; }
			}
			$maintenance = wdiaMaintenanceStatus( $row['maintenance'] ?? null );
			if ( $maintenance !== [] ) { $worker['maintenance'] = $maintenance; }
			$out['worker'] = $worker;
		}
	} catch ( Throwable ) {}
	return $out;
}

/** Minimal release observation for the diagnostics-only OAuth capability. */
function wdiaReleaseDiagnostic( string $directory ): array {
	$runtime = wdiaRuntimeStatus( $directory );
	$out = array_intersect_key( $runtime, [ 'mcp_commit' => true ] );
	if ( isset( $runtime['worker'] ) ) {
		$out['worker'] = array_intersect_key( $runtime['worker'], [
			'status' => true, 'updated' => true, 'mcp_commit' => true,
		] );
	}
	return $out;
}

function wdiaCatalog( string $directory ): array {
	wdiaPrivateDir( $directory );
	$snapshot = wdiaRead( $directory . '/catalog.json' );
	$catalog = $snapshot['catalog'] ?? null;
	if ( ( $snapshot['version'] ?? null ) !== 1 || !jobHex( $snapshot['kit_commit'] ?? null, 40 ) ||
		!is_int( $snapshot['updated'] ?? null ) || !is_array( $catalog ) ||
		( $catalog['scope'] ?? null ) !== WDIA_SCOPE || !is_array( $catalog['commands'] ?? null ) ||
		!is_array( $catalog['operations'] ?? null ) ) {
		throw new RuntimeException( 'Invalid kit catalog' );
	}
	return $snapshot;
}

function wdiaSubmit( string $directory, string $owner, array $payload, string $requestId ): array {
	if ( !jobHex( $owner, 64 ) || !wdiaOperation( $payload['operation'] ?? null ) ||
		( $requestId !== '' && !jobHex( $requestId, 32 ) ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	$raw = wdiaEncode( $payload );
	$digest = hash( 'sha256', $raw );
	if ( strlen( $raw ) > WDIA_MAX_RECORD - 1024 ) { return [ 'status' => 'request_too_large' ]; }
	// The same client request id is permanent for this principal, including after
	// completion. Reusing it for different arguments is a conflict, not a replay.
	$id = $requestId === '' ? bin2hex( random_bytes( 16 ) ) :
		substr( hash( 'sha256', $owner . "\0" . $requestId ), 0, 32 );
	return wdiaWithQueue( $directory, static function () use ( $directory, $owner, $payload, $id, $digest ): array {
		$path = $directory . '/jobs/' . $id;
		if ( file_exists( $path ) || is_link( $path ) ) {
			$row = wdiaState( $directory, $id );
			$same = isset( $row['request_sha256'] ) ?
				jobHex( $row['request_sha256'], 64 ) && hash_equals( $row['request_sha256'], $digest ) :
				( wdiaRead( $path . '/request.json' )['payload'] ?? null ) === $payload;
			if ( $row['owner'] !== $owner || !$same ) {
				return [ 'status' => 'request_conflict' ];
			}
			return [ 'status' => 'accepted', 'deduplicated' => true, 'job' => wdiaPublicState( $row ) ];
		}
		$rows = wdiaRows( $directory );
		$pending = count( array_filter( $rows, static fn ( array $row ): bool =>
			in_array( $row['state'], [ 'queued', 'running' ], true ) ) );
		if ( $pending >= WDIA_MAX_PENDING || count( $rows ) >= WDIA_MAX_JOBS ) {
			return [ 'status' => 'queue_full' ];
		}
		$now = time();
		$identity = [ 'version' => 1, 'id' => $id, 'owner' => $owner, 'created' => $now ];
		$row = $identity + [ 'updated' => $now, 'state' => 'queued', 'operation' => $payload['operation'],
			'request_sha256' => $digest ];
		$stage = $directory . '/jobs/.request-' . bin2hex( random_bytes( 16 ) );
		if ( !mkdir( $stage, 0700 ) ) { throw new RuntimeException( 'Cannot stage job' ); }
		try {
			wdiaWrite( $stage . '/request.json', $identity + [ 'payload' => $payload ], WDIA_MAX_RECORD );
			wdiaWrite( $stage . '/status.json', $row );
			if ( !rename( $stage, $path ) ) { throw new RuntimeException( 'Cannot publish job' ); }
		} finally {
			if ( is_dir( $stage ) ) {
				foreach ( [ 'request.json', 'status.json' ] as $name ) {
					if ( is_file( $stage . '/' . $name ) ) { unlink( $stage . '/' . $name ); }
				}
				rmdir( $stage );
			}
		}
		return [ 'status' => 'accepted', 'deduplicated' => false, 'job' => wdiaPublicState( $row ) ];
	} );
}

function wdiaProcess( string $directory, string $owner, string $action, string $id, int $offset, int $limit ): array {
	if ( $offset < 0 || $limit < 1 || $limit > 65536 ||
		!in_array( $action, [ 'list', 'status', 'result', 'output', 'cancel' ], true ) ||
		( $action === 'list' ? $id !== '' : !jobHex( $id, 32 ) ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	wdiaPrivateDir( $directory );
	wdiaPrivateDir( $directory . '/jobs' );
	if ( $action === 'list' ) {
		$rows = array_values( array_filter( wdiaRows( $directory ), static fn ( array $r ): bool => $r['owner'] === $owner ) );
		$size = min( $limit, 50 );
		return [ 'status' => 'ok', 'jobs' => array_map( __NAMESPACE__ . '\\wdiaPublicState', array_slice( $rows, $offset, $size ) ),
			'next_offset' => $offset + $size < count( $rows ) ? $offset + $size : null ];
	}
	$path = $directory . '/jobs/' . $id;
	if ( !is_dir( $path ) || is_link( $path ) ) { return [ 'status' => 'not_found' ]; }
	$row = wdiaState( $directory, $id );
	if ( $row['owner'] !== $owner ) { return [ 'status' => 'not_found' ]; }
	if ( $action === 'cancel' ) {
		return wdiaWithQueue( $directory, static function () use ( $directory, $owner, $id, $path ): array {
			$row = wdiaState( $directory, $id );
			if ( $row['owner'] !== $owner ) { return [ 'status' => 'not_found' ]; }
			if ( $row['state'] === 'queued' ) {
				$row['state'] = 'cancelled';
				$row['updated'] = max( time(), $row['updated'] );
				$row['finished'] = $row['updated'];
				$row['reason'] = 'cancelled';
				wdiaWrite( $path . '/status.json', $row );
			}
			return [ 'status' => $row['state'] === 'cancelled' ? 'ok' : 'not_cancellable', 'job' => wdiaPublicState( $row ) ];
		} );
	}
	$out = [ 'status' => 'ok', 'job' => wdiaPublicState( $row ) ];
	if ( $action === 'status' ) { return $out; }
	if ( wdiaRetired( $row ) ) {
		return $out + ( $action === 'result' ? [ 'result' => null ] : [ 'events' => [], 'next_offset' => $offset ] );
	}
	if ( $action === 'result' ) {
		// A persisted result is not authoritative until the terminal state is published.
		if ( !in_array( $row['state'], [ 'succeeded', 'failed' ], true ) || !is_file( $path . '/result.json' ) ) {
			return $out + [ 'result' => null ];
		}
		$result = wdiaRead( $path . '/result.json' );
		return $out + [ 'result' => $result ];
	}
	if ( !is_file( $path . '/output.ndjson' ) ) {
		return $out + [ 'events' => [], 'next_offset' => $offset ];
	}
	$f = wdiaOpen( $path . '/output.ndjson', WDIA_MAX_LOG );
	try {
		$size = fstat( $f )['size'];
		if ( $offset > $size ) { return [ 'status' => 'invalid_offset' ]; }
		if ( $offset > 0 ) {
			fseek( $f, $offset - 1 );
			if ( fgetc( $f ) !== "\n" ) { return [ 'status' => 'invalid_offset' ]; }
		}
		fseek( $f, $offset );
		$events = [];
		$next = $offset;
		// Consume only complete NDJSON records, including while the worker is appending.
		while ( count( $events ) < 100 && ( $line = fgets( $f, 65537 ) ) !== false ) {
			if ( !str_ends_with( $line, "\n" ) ) { break; }
			$event = json_decode( $line, true, 8, JSON_THROW_ON_ERROR );
			if ( !is_array( $event ) || ( $event['event'] ?? null ) !== 'output' ||
				!in_array( $event['stream'] ?? null, [ 'stdout', 'stderr' ], true ) ||
				!is_string( $event['text'] ?? null ) || strlen( $event['text'] ) > 8192 ) {
				throw new RuntimeException( 'Invalid output event' );
			}
			if ( $events !== [] && ftell( $f ) - $offset > $limit ) { break; }
			$events[] = [ 'stream' => $event['stream'], 'text' => $event['text'] ];
			$next = ftell( $f );
			if ( $next - $offset >= $limit ) { break; }
		}
		return $out + [ 'events' => $events, 'next_offset' => $next ];
	} finally { fclose( $f ); }
}

function wdiaAuthorized( RequestContext $context, Config $config, Closure $callback ): array {
	$token = $context->getAccessToken();
	if ( !$config->wikidebiaEnabled || $token?->hasScope( SCOPE ) !== true ||
		$token?->hasScope( WDIA_SCOPE ) !== true ) {
		return [ 'status' => 'not_authorized' ];
	}
	try { return $callback( jobOwner( $config ) ); }
	catch ( Throwable ) { return [ 'status' => 'unavailable' ]; }
}

function wdiaRegister( $server, Config $config, string $directory ): void {
	$meta = [ 'securitySchemes' => [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, WDIA_SCOPE ] ] ] ];
	$nonce = [ 'type' => 'string', 'pattern' => '^[a-f0-9]{32}$' ];
	$server->addTool(
		handler: static fn ( RequestContext $context, string $command = '' ): array =>
			wdiaAuthorized( $context, $config, static function ( string $owner ) use ( $directory, $command ): array {
				$snapshot = wdiaCatalog( $directory );
				if ( $command === '' ) { return [ 'status' => 'ok' ] + $snapshot + wdiaRuntimeStatus( $directory ); }
				if ( !in_array( $command, $snapshot['catalog']['commands'], true ) ) { return [ 'status' => 'unknown_command' ]; }
				return wdiaSubmit( $directory, $owner, [ 'operation' => 'command.help', 'command' => $command ], '' );
			} ),
		name: WDIA_DISCOVER,
		description: 'Discover the installed Wikidebia command/file catalog, or queue help for a named command. Use process to obtain queued help.',
		annotations: new ToolAnnotations( readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'command' => [ 'type' => 'string', 'maxLength' => 128, 'default' => '' ],
		], 'additionalProperties' => false ], meta: $meta
	)->addTool(
		handler: static fn ( RequestContext $context, array $argv, string $request_id ): array =>
			wdiaAuthorized( $context, $config, static function ( string $owner ) use ( $directory, $argv, $request_id ): array {
				if ( !jobHex( $request_id, 32 ) || !array_is_list( $argv ) || count( $argv ) < 1 || count( $argv ) > 256 ) {
					return [ 'status' => 'invalid_request' ];
				}
				foreach ( $argv as $arg ) {
					if ( !is_string( $arg ) || strlen( $arg ) > 65536 || str_contains( $arg, "\0" ) ) { return [ 'status' => 'invalid_request' ]; }
				}
				if ( !in_array( $argv[0], wdiaCatalog( $directory )['catalog']['commands'], true ) ) {
					return [ 'status' => 'unknown_command' ];
				}
				return wdiaSubmit( $directory, $owner, [ 'operation' => 'command.run', 'argv' => $argv ], $request_id );
			} ),
		name: WDIA_EXECUTE,
		description: 'Submit a reviewed installed Wikidebia command. argv is a literal argument array beginning with a catalog command. Generate one 32-character lowercase hex request_id per intended operation and reuse it for uncertain delivery; never create a new id to retry an ambiguous publication. The kit validates arguments and publication. Poll process.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'argv' => [ 'type' => 'array', 'minItems' => 1, 'maxItems' => 256, 'items' => [ 'type' => 'string', 'maxLength' => 65536 ] ],
			'request_id' => $nonce,
		], 'required' => [ 'argv', 'request_id' ], 'additionalProperties' => false ], meta: $meta
	)->addTool(
		handler: static fn ( RequestContext $context, string $action, string $id = '', int $offset = 0, int $limit = 16384 ): array =>
			wdiaAuthorized( $context, $config, static fn ( string $owner ): array =>
				wdiaProcess( $directory, $owner, $action, $id, $offset, $limit ) ),
		name: WDIA_PROCESS,
		description: 'List your Wikidebia jobs, read status, final result or incremental output using next_offset, or cancel a still queued job. No automatic replay or interruption of an active publication.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'action' => [ 'type' => 'string', 'enum' => [ 'list', 'status', 'result', 'output', 'cancel' ] ],
			'id' => [ 'type' => 'string', 'maxLength' => 32, 'default' => '' ],
			'offset' => [ 'type' => 'integer', 'minimum' => 0, 'default' => 0 ],
			'limit' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 65536, 'default' => 16384 ],
		], 'required' => [ 'action' ], 'additionalProperties' => false ], meta: $meta
	)->addTool(
		handler: static fn ( RequestContext $context, string $operation, array $parameters, string $request_id ): array =>
			wdiaAuthorized( $context, $config, static function ( string $owner ) use ( $directory, $operation, $parameters, $request_id ): array {
				if ( !jobHex( $request_id, 32 ) || !str_starts_with( $operation, 'file.' ) || !wdiaOperation( $operation ) ||
					array_key_exists( 'operation', $parameters ) || ( $parameters !== [] && array_is_list( $parameters ) ) ||
					!in_array( $operation, wdiaCatalog( $directory )['catalog']['operations'], true ) ) {
					return [ 'status' => 'invalid_request' ];
				}
				return wdiaSubmit( $directory, $owner, [ 'operation' => $operation ] + $parameters, $request_id );
			} ),
		name: WDIA_FILES,
		description: 'Submit a file operation from the installed kit catalog (for example file.list, file.read, file.put). Only the kit decides permitted paths, formats and arguments. Reuse request_id for retry of the same request; poll process for results.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'operation' => [ 'type' => 'string', 'maxLength' => 69 ],
			'parameters' => [ 'type' => 'object' ], 'request_id' => $nonce,
		], 'required' => [ 'operation', 'parameters', 'request_id' ], 'additionalProperties' => false ], meta: $meta
	);
}
