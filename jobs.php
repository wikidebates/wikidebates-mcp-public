<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use RuntimeException;
use Throwable;

require_once __DIR__ . '/installation.php';

const JOB_DIRECTORY = InstallationProfile::PRIVATE_ROOT . '/jobs-v1';
const JOB_MAX_BYTES = 131072;
const JOB_MAX_RECORDS = 32;
const JOB_MAX_PENDING = 4;
const JOB_TTL = 900;
const JOB_RETENTION = 86400;

function jobCatalog(): array {
	$raw = file_get_contents( __DIR__ . '/maintenance-catalog.json', false, null, 0, 16385 );
	$data = is_string( $raw ) && strlen( $raw ) <= 16384 ? json_decode( $raw, true, 12, JSON_THROW_ON_ERROR ) : null;
	if ( !is_array( $data ) || ( $data['version'] ?? null ) !== 1 || !is_array( $data['tasks'] ?? null ) ) {
		throw new RuntimeException( 'Invalid maintenance catalog' );
	}
	return $data['tasks'];
}

function discoverJobs(): array {
	$tasks = [];
	foreach ( jobCatalog() as $id => $entry ) {
		$tasks[] = [ 'task' => $id, 'description' => $entry['description'], 'wikis' => [ 'fr', 'en' ],
			'title_required' => $entry['title'], 'wiki_mutation' => false,
			'execution' => $id === 'python_runtime' ? 'queued_python' : 'queued_cli' ];
		if ( ( $entry['cursor'] ?? false ) === true ) {
			$tasks[array_key_last( $tasks )]['parameters'] = [
				'after' => [ 'type' => 'integer', 'minimum' => 0, 'maximum' => 4294967295, 'required' => true ],
				'limit' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 1000, 'required' => true ],
			];
		}
	}
	return $tasks;
}

function jobParametersValid( string $task, string $wiki, string $title, mixed $after = null, mixed $limit = null ): bool {
	$entry = jobCatalog()[$task] ?? null;
	if ( $entry === null || !in_array( $wiki, [ 'fr', 'en' ], true ) ) {
		return false;
	}
	if ( ( $entry['cursor'] ?? false ) === true ) {
		return $title === '' && is_int( $after ) && $after >= 0 && $after <= 4294967295 &&
			is_int( $limit ) && $limit >= 1 && $limit <= 1000;
	}
	return $after === null && $limit === null &&
		( $entry['title'] ?
			$title !== '' && strlen( $title ) <= 255 && trim( $title ) === $title &&
			!str_starts_with( $title, '-' ) && preg_match( '//u', $title ) === 1 &&
			!preg_match( '/[\x00-\x1f\x7f]/', $title ) : $title === '' );
}

function jobOwner( Config $config ): string {
	return hash( 'sha256', $config->issuer . "\0" . $config->subjectSha256 . "\0" . $config->client );
}

function jobHex( mixed $value, int $length ): bool {
	return is_string( $value ) && strlen( $value ) === $length && ctype_xdigit( $value ) && strtolower( $value ) === $value;
}

function jobFile( string $path, int $uid ) {
	clearstatcache( true, $path );
	$named = @lstat( $path );
	if ( !$named || ( $named['mode'] & 0170777 ) !== 0100600 || $named['uid'] !== $uid ||
		$named['nlink'] !== 1 || $named['size'] > JOB_MAX_BYTES ) {
		throw new RuntimeException( 'Unsafe queue file' );
	}
	$handle = @fopen( $path, 'r+b' );
	$opened = $handle ? fstat( $handle ) : false;
	if ( !$opened || $opened['dev'] !== $named['dev'] || $opened['ino'] !== $named['ino'] ||
		$opened['uid'] !== $uid || $opened['mode'] !== $named['mode'] || $opened['nlink'] !== 1 ) {
		if ( $handle ) { fclose( $handle ); }
		throw new RuntimeException( 'Queue file changed' );
	}
	return $handle;
}

function jobRecordValid( mixed $row ): bool {
	return is_array( $row ) && jobHex( $row['id'] ?? null, 32 ) && jobHex( $row['owner'] ?? null, 64 ) &&
		jobHex( $row['farm_head'] ?? null, 40 ) && jobHex( $row['core_head'] ?? null, 40 ) &&
		is_string( $row['task'] ?? null ) && is_string( $row['wiki'] ?? null ) && is_string( $row['title'] ?? null ) &&
		jobParametersValid( $row['task'], $row['wiki'], $row['title'], $row['after'] ?? null, $row['limit'] ?? null ) &&
		is_int( $row['created'] ?? null ) && is_int( $row['updated'] ?? null ) &&
		$row['created'] > 0 && $row['updated'] >= $row['created'] &&
		in_array( $row['state'] ?? null, [ 'queued', 'running', 'succeeded', 'failed', 'cancelled', 'expired', 'interrupted', 'deployment_changed' ], true );
}

/** All writers share this stable lock inode; state is atomically replaced, never edited in place. */
function withJobStore( string $directory, Closure $operation ): array {
	$dir = @lstat( $directory );
	if ( !$dir || ( $dir['mode'] & 0170777 ) !== 0040700 || @realpath( $directory ) !== $directory ||
		$dir['uid'] !== installationStateUid( __FILE__ ) ) {
		throw new RuntimeException( 'Queue not provisioned' );
	}
	$lock = jobFile( $directory . '/queue.lock', $dir['uid'] );
	try {
		if ( !flock( $lock, LOCK_EX | LOCK_NB ) ) {
			return [ 'status' => 'busy' ];
		}
		$path = $directory . '/queue.json';
		$handle = jobFile( $path, $dir['uid'] );
		try {
			$raw = stream_get_contents( $handle, JOB_MAX_BYTES + 1 );
		} finally {
			fclose( $handle );
		}
		$rows = is_string( $raw ) && strlen( $raw ) <= JOB_MAX_BYTES ? json_decode( $raw, true, 16, JSON_THROW_ON_ERROR ) : null;
		if ( !is_array( $rows ) || !array_is_list( $rows ) || count( $rows ) > JOB_MAX_RECORDS ) {
			throw new RuntimeException( 'Invalid queue state' );
		}
		$ids = [];
		foreach ( $rows as $row ) {
			if ( !jobRecordValid( $row ) || isset( $ids[$row['id']] ) ) {
				throw new RuntimeException( 'Invalid queue record' );
			}
			$ids[$row['id']] = true;
		}
		[ $next, $response ] = $operation( $rows );
		if ( $next !== $rows ) {
			$data = json_encode( array_values( $next ), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
			if ( strlen( $data ) > JOB_MAX_BYTES || count( $next ) > JOB_MAX_RECORDS ) {
				throw new RuntimeException( 'Queue capacity exceeded' );
			}
			$temp = tempnam( $directory, '.queue-' );
			if ( $temp === false || dirname( $temp ) !== $directory ) {
				throw new RuntimeException( 'Cannot stage queue' );
			}
			try {
				if ( !chmod( $temp, 0600 ) || file_put_contents( $temp, $data ) !== strlen( $data ) ||
					!rename( $temp, $path ) ) {
					throw new RuntimeException( 'Cannot publish queue' );
				}
			} finally {
				if ( is_file( $temp ) ) { unlink( $temp ); }
			}
		}
		return $response;
	} finally {
		fclose( $lock );
	}
}

function jobResult( string $task, mixed $raw ): ?array {
	if ( !is_array( $raw ) ) { return null; }
	$fields = jobCatalog()[$task]['fields'] ?? [];
	$result = [];
	foreach ( $fields as $key => $type ) {
		$v = $raw[$key] ?? null;
		$result[$key] = match ( $type ) {
			'count' => is_int( $v ) && $v >= 0 ? $v : null,
			'int' => is_int( $v ) ? $v : null,
			'bool' => is_bool( $v ) ? $v : null,
			'number' => ( is_int( $v ) || is_float( $v ) ) && is_finite( (float)$v ) && $v >= 0 ? $v : null,
			default => is_array( $type ) && is_string( $v ) && in_array( $v, $type, true ) ? $v : null,
		};
	}
	return $result;
}

function publicJob( array $row ): array {
	return [
		'id' => $row['id'], 'task' => $row['task'], 'wiki' => $row['wiki'], 'state' => $row['state'],
		'created_at' => $row['created'], 'updated_at' => $row['updated'],
		'farm_head' => $row['farm_head'], 'core_head' => $row['core_head'], 'wiki_mutation' => false,
		'result' => $row['state'] === 'succeeded' ? jobResult( $row['task'], $row['result'] ?? null ) : null,
		'note' => 'A completed diagnostic is an observation at execution time, not a current authorization or coverage proof.',
	] + ( $row['task'] === 'redundant_title_census' ? [ 'after' => $row['after'], 'limit' => $row['limit'] ] : [] );
}

function submitJob( Config $config, string $task, string $wiki, string $title, Closure $diagnostics,
	string $directory = JOB_DIRECTORY, ?int $clock = null, mixed $after = null, mixed $limit = null
): array {
	try {
		if ( !jobParametersValid( $task, $wiki, $title, $after, $limit ) ) { return [ 'status' => 'invalid_request' ]; }
		$heads = $diagnostics();
		if ( !jobHex( $heads['farm_head'] ?? null, 40 ) || !jobHex( $heads['core_head'] ?? null, 40 ) ) {
			return [ 'status' => 'unavailable' ];
		}
		$now = $clock ?? time();
		$owner = jobOwner( $config );
		return withJobStore( $directory, static function ( array $rows ) use ( $task, $wiki, $title, $after, $limit, $now, $owner, $heads ): array {
			$rows = array_values( array_filter( $rows, static fn ( array $row ): bool =>
				in_array( $row['state'], [ 'queued', 'running' ], true ) || $row['updated'] >= $now - JOB_RETENTION ) );
			$pending = 0;
			foreach ( $rows as $row ) {
				if ( in_array( $row['state'], [ 'queued', 'running' ], true ) ) {
					$pending++;
					if ( $row['owner'] === $owner && $row['task'] === $task && $row['wiki'] === $wiki &&
						$row['title'] === $title && ( $row['after'] ?? null ) === $after &&
						( $row['limit'] ?? null ) === $limit && $row['farm_head'] === $heads['farm_head'] &&
						$row['core_head'] === $heads['core_head'] ) {
						return [ $rows, [ 'status' => 'accepted', 'deduplicated' => true, 'job' => publicJob( $row ) ] ];
					}
				}
			}
			if ( $pending >= JOB_MAX_PENDING || count( $rows ) >= JOB_MAX_RECORDS ) {
				return [ $rows, [ 'status' => 'queue_full' ] ];
			}
			$row = [ 'id' => bin2hex( random_bytes( 16 ) ), 'owner' => $owner, 'task' => $task,
				'wiki' => $wiki, 'title' => $title, 'created' => $now, 'updated' => $now,
				'farm_head' => $heads['farm_head'], 'core_head' => $heads['core_head'],
				'state' => 'queued', 'result' => null ] +
				( $task === 'redundant_title_census' ? [ 'after' => $after, 'limit' => $limit ] : [] );
			$rows[] = $row;
			return [ $rows, [ 'status' => 'accepted', 'deduplicated' => false, 'job' => publicJob( $row ) ] ];
		} );
	} catch ( Throwable ) {
		return [ 'status' => 'unavailable' ];
	}
}

function processJob( Config $config, string $action, string $id = '', string $directory = JOB_DIRECTORY,
	?int $clock = null ): array {
	if ( !in_array( $action, [ 'status', 'list', 'cancel' ], true ) ||
		( $action === 'list' ? $id !== '' : !jobHex( $id, 32 ) ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	try {
		$owner = jobOwner( $config );
		$now = $clock ?? time();
		return withJobStore( $directory, static function ( array $rows ) use ( $action, $id, $owner, $now ): array {
			if ( $action === 'list' ) {
				$list = [];
				foreach ( array_reverse( $rows ) as $row ) {
					if ( $row['owner'] === $owner ) { $list[] = publicJob( $row ); }
					if ( count( $list ) >= 10 ) { break; }
				}
				return [ $rows, [ 'status' => 'ok', 'jobs' => $list ] ];
			}
			foreach ( $rows as $i => $row ) {
				if ( $row['id'] !== $id || $row['owner'] !== $owner ) { continue; }
				if ( $action === 'cancel' && $row['state'] === 'queued' ) {
					$row['state'] = 'cancelled';
					$row['updated'] = max( $now, $row['updated'] );
					$rows[$i] = $row;
				}
				return [ $rows, [ 'status' => $action === 'cancel' && $row['state'] !== 'cancelled' ? 'not_cancellable' : 'ok',
					'job' => publicJob( $row ) ] ];
			}
			return [ $rows, [ 'status' => 'not_found' ] ];
		} );
	} catch ( Throwable ) {
		return [ 'status' => 'unavailable' ];
	}
}
