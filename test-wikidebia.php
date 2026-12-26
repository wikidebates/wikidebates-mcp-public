<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

require_once __DIR__ . '/test-installation.php';
require __DIR__ . '/service.php';

function wcheck( bool $value, string $label ): void {
	if ( !$value ) { throw new \RuntimeException( $label ); }
	echo 'PASS ', $label, PHP_EOL;
}
function wremove( string $path ): void {
	if ( is_dir( $path ) && !is_link( $path ) ) {
		foreach ( new \FilesystemIterator( $path, \FilesystemIterator::SKIP_DOTS ) as $entry ) { wremove( $entry->getPathname() ); }
		rmdir( $path );
	} else { unlink( $path ); }
}
$root = __DIR__ . '/.wdia-test-' . bin2hex( random_bytes( 8 ) );
mkdir( $root, 0700 );
try {
	// Use a disposable marker only in the source checkout, never replace one.
	$marker = __DIR__ . '/SOURCE_COMMIT';
	if ( !file_exists( $marker ) && !is_link( $marker ) ) {
		try {
			file_put_contents( $marker, str_repeat( 'c', 40 ) . "\n" );
			chmod( $marker, 0600 );
			wcheck( wdiaRuntimeStatus( $root )['mcp_commit'] === str_repeat( 'c', 40 ), 'legacy release marker' );
			chmod( $marker, 0640 );
			wcheck( !isset( wdiaRuntimeStatus( $root )['mcp_commit'] ), 'legacy marker rejects group-readable file' );
		} finally { unlink( $marker ); }
	}
	// A separate synthetic profile exercises the split reader without chown,
	// root, live profiles or any relaxation of the private-state reader.
	$source = stat( __DIR__ . '/wikidebia.php' );
	if ( function_exists( 'proc_open' ) && $source['uid'] > 0 && $source['gid'] > 0 ) {
		$fixture = $root . '/split-marker';
		mkdir( $fixture, 0700 );
		copy( __DIR__ . '/wikidebia.php', $fixture . '/wikidebia.php' );
		copy( __DIR__ . '/installation.php', $fixture . '/installation.php' );
		chmod( $fixture . '/wikidebia.php', 0640 );
		$identity = stat( $fixture . '/wikidebia.php' );
		$script = <<<'PHP'
namespace Wikidebates\Mcp;
final class InstallationProfile {
	const HOST = 'mcp.example.invalid';
	const RESOURCE = 'https://mcp.example.invalid/mcp';
	const PRIVATE_ROOT = '/fixture/private';
	const FARM_ROOT = '/fixture/farm';
	const DEPLOY_REQUEST_DIRECTORY = '/fixture/deploy';
	const UPDATE_DIRECTORY = '/fixture/update';
	const GITHUB_APP_ID = 1;
	const GITHUB_INSTALLATION_ID = 2;
	const MINERVA_REPOSITORY_ID = 3;
	const STATE_UID = STATE_UID_PLACEHOLDER;
	const RELEASE_READ_GID = GID_PLACEHOLDER;
}
require 'wikidebia.php';
function rejected(): void {
	try { $f = wdiaReleaseMarker(); } catch ( \RuntimeException ) { return; }
	fclose( $f );
	throw new \LogicException( 'Unsafe split marker accepted' );
}
$p = __DIR__ . '/SOURCE_COMMIT';
$raw = str_repeat( 'd', 40 ) . "\n";
file_put_contents( $p, $raw );
chmod( $p, 0640 );
$f = wdiaReleaseMarker();
if ( stream_get_contents( $f ) !== $raw ) { exit( 1 ); }
fclose( $f );
foreach ( [ 0600, 0660 ] as $mode ) {
	chmod( $p, $mode );
	rejected();
}
chmod( $p, 0640 );
file_put_contents( $p, str_repeat( 'g', 40 ) . "\n" );
rejected();
unlink( $p );
file_put_contents( 'target', $raw );
chmod( 'target', 0640 );
symlink( 'target', $p );
rejected();
echo 'SPLIT_MARKER=PASS';
PHP;
		$script = str_replace( [ 'STATE_UID_PLACEHOLDER', 'GID_PLACEHOLDER' ],
			[ (string)( $identity['uid'] === 1 ? 2 : 1 ), (string)$identity['gid'] ], $script );
		$proc = proc_open( [ PHP_BINARY, '-r', $script ], [ 0 => [ 'pipe', 'r' ],
			1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes, $fixture );
		wcheck( is_resource( $proc ), 'split marker test process started' );
		fclose( $pipes[0] );
		$out = stream_get_contents( $pipes[1] );
		$error = stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );
		wcheck( proc_close( $proc ) === 0 && $out === 'SPLIT_MARKER=PASS',
			'split marker accepts only canonical protected marker: ' . $error );
	}
	mkdir( $root . '/jobs', 0700 );
	touch( $root . '/queue.lock' );
	chmod( $root . '/queue.lock', 0600 );
	wdiaWrite( $root . '/catalog.json', [ 'version' => 1, 'kit_commit' => str_repeat( 'a', 40 ), 'updated' => time(),
		'catalog' => [ 'scope' => WDIA_SCOPE, 'commands' => [ 'doctor' ], 'operations' => [ 'file.list' ] ] ] );
	wcheck( wdiaCatalog( $root )['catalog']['commands'] === [ 'doctor' ], 'catalog from kit snapshot' );
	wdiaWrite( $root . '/worker-status.json', [ 'version' => 1, 'status' => 'project_busy', 'updated' => time(),
		'kit_commit' => str_repeat( 'a', 40 ), 'mcp_commit' => str_repeat( 'b', 40 ),
		'private_field' => 'never expose this' ] );
	$worker = wdiaRuntimeStatus( $root )['worker'];
	wcheck( !isset( $worker['maintenance'] ), 'old worker has no invented maintenance result' );
	wcheck( $worker['status'] === 'project_busy' && $worker['kit_commit'] === str_repeat( 'a', 40 )
		&& $worker['mcp_commit'] === str_repeat( 'b', 40 ) && !isset( $worker['private_field'] ), 'worker status is projected' );
	$now = time();
	wdiaWrite( $root . '/worker-status.json', [ 'version' => 1, 'status' => 'ready', 'updated' => $now,
		'maintenance' => [
			'retention' => [ 'updated' => $now, 'status' => 'succeeded', 'archived' => 2,
				'removed_files' => 5, 'reclaimed_bytes' => 100, 'private_path' => '/secret' ],
			'transfers' => [ 'updated' => $now, 'status' => 'partial', 'expired' => 1,
				'reclaimed_bytes' => 20, 'staging_removed' => 0, 'skipped' => 1 ],
			'arbitrary' => [ 'private_field' => 'not public' ],
		] ] );
	$maintenance = wdiaRuntimeStatus( $root )['worker']['maintenance'];
	wcheck( $maintenance['retention']['archived'] === 2 && $maintenance['retention']['reclaimed_bytes'] === 100
		&& !isset( $maintenance['retention']['private_path'] ) && !isset( $maintenance['arbitrary'] )
		&& $maintenance['transfers']['status'] === 'partial', 'maintenance counters projected' );
	wcheck( wdiaMaintenanceStatus( [ 'retention' => [ 'updated' => $now, 'status' => 'failed',
		'archived' => 5, 'error' => '/private' ] ] ) === [ 'retention' => [ 'updated' => $now, 'status' => 'failed' ] ],
		'failed maintenance has no invented counters or private error' );
	foreach ( [ -1, true, '1', 1.5 ] as $invalid ) {
		wcheck( wdiaMaintenanceStatus( [ 'retention' => [ 'updated' => $now, 'status' => 'succeeded',
			'archived' => $invalid, 'removed_files' => 0, 'reclaimed_bytes' => 0 ] ] ) === [], 'invalid counter rejected' );
	}
	wcheck( wdiaMaintenanceStatus( [ 'transfers' => [ 'updated' => $now, 'status' => 'succeeded',
		'expired' => 0, 'reclaimed_bytes' => 0, 'staging_removed' => 0, 'skipped' => 1 ] ] ) === [], 'inconsistent status rejected' );
	wdiaWrite( $root . '/worker-status.json', [ 'version' => 1, 'status' => 'unrecognized', 'updated' => time() ] );
	wcheck( !isset( wdiaRuntimeStatus( $root )['worker'] ), 'invalid worker status withheld' );
	$owner = str_repeat( 'a', 64 );
	$other = str_repeat( 'b', 64 );
	$nonce = str_repeat( 'c', 32 );
	$payload = [ 'operation' => 'command.run', 'argv' => [ 'doctor' ] ];
	$submit = wdiaSubmit( $root, $owner, $payload, $nonce );
	$id = $submit['job']['id'];
	wcheck( $submit['status'] === 'accepted' && !$submit['deduplicated'], 'durable submission' );
	wcheck( !isset( $submit['job']['owner'] ) && !isset( $submit['job']['argv'] ), 'private request metadata omitted' );
	wcheck( wdiaSubmit( $root, $owner, $payload, $nonce )['deduplicated'], 'same request id deduplicated' );
	wcheck( wdiaSubmit( $root, $owner, [ 'operation' => 'command.run', 'argv' => [ 'resume' ] ], $nonce )['status'] === 'request_conflict', 'nonce conflict denied' );
	wcheck( wdiaProcess( $root, $other, 'status', $id, 0, 20 )['status'] === 'not_found', 'foreign job hidden' );
	wcheck( wdiaProcess( $root, $other, 'list', '', 0, 20 )['jobs'] === [], 'foreign job list hidden' );
	wcheck( wdiaProcess( $root, $owner, 'list', '', 0, 20 )['jobs'][0]['id'] === $id, 'own jobs listed' );
	$path = $root . '/jobs/' . $id;
	$row = wdiaState( $root, $id );
	$row['state'] = 'running';
	wdiaWrite( $path . '/status.json', $row );
	wcheck( wdiaProcess( $root, $owner, 'cancel', $id, 0, 20 )['status'] === 'not_cancellable', 'active operation not cancelled' );
	$line = wdiaEncode( [ 'event' => 'output', 'stream' => 'stdout', 'text' => 'first' ] );
	file_put_contents( $path . '/output.ndjson', $line . '{"event":' );
	chmod( $path . '/output.ndjson', 0600 );
	$output = wdiaProcess( $root, $owner, 'output', $id, 0, 20 );
	wcheck( count( $output['events'] ) === 1 && $output['next_offset'] === strlen( $line ), 'only complete output records returned' );
	wcheck( wdiaProcess( $root, $owner, 'output', $id, 1, 20 )['status'] === 'invalid_offset', 'invalid cursor denied' );
	wdiaWrite( $path . '/result.json', [ 'ok' => true, 'result' => [ 'returncode' => 0 ] ] );
	wcheck( wdiaProcess( $root, $owner, 'result', $id, 0, 20 )['result'] === null, 'uncommitted result hidden' );
	$row['state'] = 'succeeded';
	wdiaWrite( $path . '/status.json', $row );
	wcheck( wdiaProcess( $root, $owner, 'result', $id, 0, 20 )['result']['ok'], 'completed result returned' );
	wcheck( wdiaSubmit( $root, $owner, $payload, $nonce )['job']['state'] === 'succeeded', 'completed request never replayed with same nonce' );
	$upload = [ 'operation' => 'file.put', 'path' => 'incoming/test.txt', 'content_base64' => 'YQ==' ];
	$uploadNonce = str_repeat( 'e', 32 );
	$uploadId = wdiaSubmit( $root, $owner, $upload, $uploadNonce )['job']['id'];
	$uploadPath = $root . '/jobs/' . $uploadId;
	$uploadRow = wdiaState( $root, $uploadId );
	$uploadRow['state'] = 'succeeded';
	wdiaWrite( $uploadPath . '/status.json', $uploadRow );
	unlink( $uploadPath . '/request.json' );
	wcheck( wdiaSubmit( $root, $owner, $upload, $uploadNonce )['deduplicated'], 'compacted upload still deduplicated' );
	wcheck( wdiaSubmit( $root, $owner, array_replace( $upload, [ 'content_base64' => 'Yg==' ] ), $uploadNonce )['status'] === 'request_conflict',
		'compacted upload nonce conflict denied' );
	$next = wdiaSubmit( $root, $owner, $payload, str_repeat( 'd', 32 ) )['job']['id'];
	wcheck( wdiaProcess( $root, $owner, 'cancel', $next, 0, 20 )['job']['state'] === 'cancelled', 'queued cancellation' );
	unlink( $path . '/result.json' );
	symlink( $root . '/catalog.json', $path . '/result.json' );
	try {
		wdiaProcess( $root, $owner, 'result', $id, 0, 20 );
		throw new \LogicException( 'Symlink result accepted' );
	} catch ( \RuntimeException ) { wcheck( true, 'symlink result denied' ); }
	unlink( $path . '/result.json' );
	$row['finished'] = time();
	$row['retired_at'] = $row['finished'];
	wdiaWrite( $path . '/status.json', $row );
	unlink( $path . '/request.json' );
	unlink( $path . '/output.ndjson' );
	wcheck( wdiaSubmit( $root, $owner, $payload, $nonce )['deduplicated'], 'retired command never replayed' );
	wcheck( wdiaSubmit( $root, $owner, [ 'operation' => 'command.run', 'argv' => [ 'resume' ] ], $nonce )['status'] === 'request_conflict', 'retired nonce conflict denied' );
	wcheck( wdiaProcess( $root, $owner, 'status', $id, 0, 20 )['job']['retired_at'] === $row['retired_at'], 'retired status still addressable' );
	wcheck( wdiaProcess( $root, $owner, 'result', $id, 0, 20 )['result'] === null, 'retired result explicitly absent' );
	wcheck( wdiaProcess( $root, $owner, 'output', $id, 20, 20 )['events'] === [], 'retired log absent' );
	wcheck( wdiaProcess( $root, $other, 'status', $id, 0, 20 )['status'] === 'not_found', 'retired foreign job hidden' );
	wcheck( !in_array( $id, array_column( wdiaRows( $root ), 'id' ), true ), 'retired job not counted in active registry' );
} finally { wremove( $root ); }
echo "WIKIDEBIA_GATEWAY_TEST=PASS\n";
