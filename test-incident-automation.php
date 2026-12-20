<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use RuntimeException;

require_once __DIR__ . '/test-installation.php';
require_once __DIR__ . '/tasks.php';

function verify( bool $condition, string $label ): void {
	if ( !$condition ) {
		throw new RuntimeException( $label );
	}
	echo "PASS $label\n";
}

$directory = sys_get_temp_dir() . '/wd-incident-automation-' . bin2hex( random_bytes( 8 ) );
mkdir( $directory, 0700 );
$path = $directory . '/incidents-1.json';
try {
	$now = 1797759000;
	$old = [ 'totalRequests' => 115, 'rawTotalRequests' => 120, 'dynamicRequests' => 105, 'identity' => 'PRIVATE-FIXTURE' ];
	$new = [ 'dynamicTotalRequests' => 110, 'apiPostTotalRequests' => 40, 'apiGetTotalRequests' => 30,
		'externalDynamicRequests' => 90, 'externalApiPostRequests' => 20, 'externalSuspiciousRequests' => 2,
		'confirmedInternalApiPostRequests' => 20, 'confirmedInternalApiPostHttp500' => 2,
		'confirmedInternalApiPostCpuUsec' => 12345, 'claimedInternalApiPostRequests' => 25,
		'legacyExcludedRequests' => 5, 'http500TotalRequests' => 5 ];
	$report = [ 'schema' => 1, 'day' => gmdate( 'Y-m-d', $now ), 'collected_at' => $now,
		'status' => 'observed', 'windows' => [ [ 'at' => $now - 60, 'minutes' => 5,
			'pressure_active' => true, 'recent_saturation' => false, 'signals' => [ 'php-fpm-active' ] ] ] ];
	$project = static function ( array $row, string $task ) use ( $report, $directory, $path, $now ): array {
		$report['windows'][0]['wikis'] = [ 'FR' => $row ];
		file_put_contents( $path, json_encode( $report, JSON_THROW_ON_ERROR ) );
		chmod( $path, 0600 );
		$data = executeTask( $task, 'all', 1, static fn () => [], $directory, $directory, $now );
		verify( !str_contains( json_encode( $data ), 'PRIVATE-FIXTURE' ), 'private identity absent' );
		return $data['data']['windows'][0]['wikis']['FR'];
	};
	foreach ( [ 'incident_windows', 'incident_requests' ] as $task ) {
		$row = $project( $old, $task );
		verify( !array_key_exists( 'dynamicTotalRequests', $row ) && $row['dynamicRequests'] === 105, "$task legacy compatible" );
		$row = $project( $old + $new, $task );
		verify( array_intersect_key( $row, $new ) === $new && $row['rawTotalRequests'] === 120, "$task all twelve counters" );
		foreach ( [ array_replace( $new, [ 'externalApiPostRequests' => 21 ] ),
			array_replace( $new, [ 'confirmedInternalApiPostHttp500' => 6 ] ),
			array_replace( $new, [ 'confirmedInternalApiPostCpuUsec' => true ] ),
			[ 'dynamicTotalRequests' => 110 ] ] as $partial ) {
			$row = $project( $old + $partial, $task );
			verify( array_intersect_key( $row, $new ) === array_fill_keys( array_keys( $new ), null )
				&& $row['rawTotalRequests'] === 120, "$task rejects conflicting or incomplete counters" );
		}
	}
} finally {
	unlink( $path );
	rmdir( $directory );
}
