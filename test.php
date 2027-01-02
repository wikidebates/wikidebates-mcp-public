<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use Firebase\JWT\JWT;
use Nyholm\Psr7\ServerRequest;
use RuntimeException;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Psr18Client;
use Symfony\Component\HttpClient\Response\MockResponse;

require_once __DIR__ . '/test-installation.php';
require __DIR__ . '/bootstrap.php';

function check( bool $value, string $label ): void {
	if ( !$value ) {
		throw new RuntimeException( 'Failed: ' . $label );
	}
	echo "PASS ", $label, PHP_EOL;
}
$sample = summarizeCacheFailureReasons( [
	'open' => 7, 'recent' => array_map( static fn ( $reason ) => [
		'reason' => $reason, 'page_id' => 123, 'revision_id' => 456,
	], [ 'RETRY_REVIEWED_GRAPH_PROOF', 'RETRY_REVIEWED_GRAPH_PROOF', 'HTTP_503', 'HTTP_504',
		'subprocess-exit-1', 'BYPASS-storage-error', 'private-marker' ] ),
] );
check( $sample['errors_recent_sampled'] === 7 && $sample['errors_recent_unknown'] === 1 &&
	$sample['errors_recent_unlisted'] === 0 && $sample['errors_reason_1'] === 'HTTP_5xx' &&
	$sample['errors_reason_1_count'] === 2 && $sample['errors_reason_2'] === 'RETRY_REVIEWED_GRAPH_PROOF' &&
	$sample['errors_reason_3'] === 'BYPASS-storage-error' && $sample['errors_reason_4'] === 'subprocess-exit' &&
	!isset( $sample['errors_reason_5'] ) && !str_contains( json_encode( $sample ), 'private-marker' ) &&
	!str_contains( json_encode( $sample ), 'page_id' ), 'bounded failure reason counts without identities or unknown strings' );
$classes = summarizeCacheFailureReasons( [
	'open' => 6, 'recent' => array_map( static fn ( $reason ) => [ 'reason' => $reason ], [
		'graph-deferred', 'BYPASS-header-private-marker', 'BYPASS-header-set-cookie',
		'CREATED', 'LOCAL_HIT', 'BYPASS-nonce',
	] ),
] );
check( $classes['errors_recent_unknown'] === 0 &&
	$classes['errors_reason_1'] === 'prior-success-state' &&
	$classes['errors_reason_1_count'] === 2 &&
	in_array( 'BYPASS-unapproved-header', $classes, true ) &&
	in_array( 'graph-deferred', $classes, true ) &&
	!str_contains( json_encode( $classes ), 'private-marker' ),
	'known graph deferral and response rejection classes, no header identity or false success cause' );
// Exact historical production outcomes: report counts, never infer a current cause.
$historical = summarizeCacheFailureReasons( [
	'open' => 22, 'recent' => array_map( static fn ( $reason ) => [
		'reason' => $reason, 'page_id' => 123,
	], array_merge( array_fill( 0, 19, 'BYPASS-parser-revision' ),
		array_fill( 0, 3, 'BYPASS-parser-proof-missing' ) ) ),
] );
$projected = selectSnapshotFields( 'cache_status', $historical );
check( $projected['errors_recent_sampled'] === 22 && $projected['errors_recent_unknown'] === 0 &&
	$projected['errors_reason_1'] === 'BYPASS-parser-revision' &&
	$projected['errors_reason_1_count'] === 19 &&
	$projected['errors_reason_2'] === 'BYPASS-parser-proof-missing' &&
	$projected['errors_reason_2_count'] === 3 && !isset( $projected['page_id'] ),
	'historical parser output refusal codes are counted at both boundaries' );
$many = summarizeCacheFailureReasons( [
	'open' => 31, 'recent' => array_map( static fn ( $reason ) => [ 'reason' => $reason ],
		array_slice( cacheFailureReasonCodes(), 0, 30 ) ),
] );
check( $many['errors_recent_sampled'] === 30 && $many['errors_recent_unknown'] === 0 &&
	$many['errors_recent_unlisted'] === 25 && $many['errors_reason_5_count'] === 1,
	'failure sample bound and unlisted counts' );
$empty = summarizeCacheFailureReasons( [ 'open' => 0, 'recent' => [] ] );
check( $empty['errors_recent_sampled'] === 0 && $empty['errors_recent_unknown'] === 0 &&
	!isset( $empty['errors_reason_1'] ), 'empty failure sample is explicit' );
try {
	summarizeCacheFailureReasons( [ 'open' => 2, 'recent' => [] ] );
	throw new \LogicException( 'Incomplete sample accepted' );
} catch ( RuntimeException $e ) {
	check( true, 'incomplete failure sample rejected' );
}
$selected = selectSnapshotFields( 'cache_status', [
	'errors_reason_1' => 'private-marker', 'errors_reason_1_count' => -1,
	'errors_reason_2' => 'HTTP_5xx', 'errors_reason_2_count' => 2, 'page_id' => 123,
] );
check( $selected['errors_reason_1'] === null && $selected['errors_reason_1_count'] === null &&
	$selected['errors_reason_2'] === 'HTTP_5xx' && $selected['errors_reason_2_count'] === 2 &&
	!isset( $selected['page_id'] ), 'failure counts independently validated at public boundary' );

foreach ( [ 'RETRY_REVIEWED_PARSER_DEADLINE', 'BYPASS-parser-deadline-elapsed' ] as $reason ) {
	$deadline = summarizeCacheFailureReasons( [ 'open' => 1, 'recent' => [ [ 'reason' => $reason ] ] ] );
	$deadline = selectSnapshotFields( 'cache_status', $deadline );
	check( $deadline['errors_reason_1'] === $reason && $deadline['errors_reason_1_count'] === 1 &&
		$deadline['errors_recent_unknown'] === 0, 'elapsed parser deadline stays distinguishable' );
}

$now = 1800000000;
$timed = summarizeCacheFailureReasons( [
	'open' => 4, 'recent' => [
		[ 'reason' => 'BYPASS-parser-revision', 'last_at' => $now - 119, 'attempts' => 3, 'page_id' => 123 ],
		[ 'reason' => 'BYPASS-parser-revision', 'last_at' => $now - 600, 'attempts' => 8 ],
		[ 'reason' => 'BYPASS-parser-proof-missing', 'last_at' => $now + 1, 'attempts' => 0 ],
		[ 'reason' => 'private-marker', 'last_at' => $now, 'attempts' => 42 ],
	],
], $now );
$timed = selectSnapshotFields( 'cache_status', $timed );
check( $timed['errors_reason_1_age_minutes_min'] === 1 && $timed['errors_reason_1_age_minutes_max'] === 10 &&
	$timed['errors_reason_1_attempts_min'] === 3 && $timed['errors_reason_1_attempts_max'] === 8 &&
	$timed['errors_reason_2_count'] === 1 && $timed['errors_reason_2_age_minutes_min'] === null &&
	$timed['errors_reason_2_attempts_min'] === null && $timed['errors_recent_unknown'] === 1 &&
	!isset( $timed['page_id'] ) && !isset( $timed['last_at'] ),
	'coarse complete-group ranges, invalid metadata and no identities or raw timestamps' );
$incompleteTiming = summarizeCacheFailureReasons( [
	'open' => 2, 'recent' => [
		[ 'reason' => 'BYPASS-parser-revision', 'last_at' => $now, 'attempts' => 1 ],
		[ 'reason' => 'BYPASS-parser-revision', 'last_at' => 0, 'attempts' => 2 ],
	],
], $now );
check( $incompleteTiming['errors_reason_1_count'] === 2 &&
	!isset( $incompleteTiming['errors_reason_1_age_minutes_min'] ) &&
	$incompleteTiming['errors_reason_1_attempts_min'] === 1 &&
	$incompleteTiming['errors_reason_1_attempts_max'] === 2, 'partial timing does not corrupt counts or valid attempts' );
$bounds = selectSnapshotFields( 'cache_status', [
	'errors_reason_1' => 'BYPASS-parser-revision', 'errors_reason_1_count' => 2,
	'errors_reason_1_age_minutes_min' => 6, 'errors_reason_1_age_minutes_max' => 5,
	'errors_reason_1_attempts_min' => 1, 'errors_reason_1_attempts_max' => 1000001,
	'errors_reason_2' => 'private-marker', 'errors_reason_2_count' => 1,
	'errors_reason_2_age_minutes_min' => 0, 'errors_reason_2_age_minutes_max' => 0,
] );
check( $bounds['errors_reason_1_age_minutes_min'] === null && $bounds['errors_reason_1_age_minutes_max'] === null &&
	$bounds['errors_reason_1_attempts_min'] === null && $bounds['errors_reason_1_attempts_max'] === null &&
	$bounds['errors_reason_2_age_minutes_min'] === null, 'invalid or unclassified projected ranges rejected' );

$emptyMarker = [ 'graph_epoch' => '42', 'generation_id' => null, 'generation_epoch' => null, 'generation_rows' => null,
	'build_id' => null, 'build_epoch' => null, 'build_phase' => null, 'build_rows' => null, 'build_checked' => null ];
$generation = array_replace( $emptyMarker, [ 'generation_id' => '1', 'generation_epoch' => '42', 'generation_rows' => '138641' ] );
$build = array_replace( $emptyMarker, [ 'build_id' => 1, 'build_epoch' => 41, 'build_phase' => 'audit', 'build_rows' => 200, 'build_checked' => 80 ] );
check( projectDependencyIndexMarker( $emptyMarker ) === [ 'status' => 'observed', 'phase' => 'unmarked',
	'epoch_matches_observed' => null, 'rows' => null, 'checked' => null ], 'absent index marker is not a claim of empty storage' );
check( projectDependencyIndexMarker( $generation ) === [ 'status' => 'observed', 'phase' => 'generation',
	'epoch_matches_observed' => true, 'rows' => 138641, 'checked' => null ], 'current generation marker, stored counters only' );
check( projectDependencyIndexMarker( array_replace( $generation, [ 'graph_epoch' => '43' ] ) )['epoch_matches_observed'] === false,
	'stale generation distinguished' );
check( projectDependencyIndexMarker( $build ) === [ 'status' => 'observed', 'phase' => 'audit',
	'epoch_matches_observed' => false, 'rows' => 200, 'checked' => 80 ], 'audit marker is distinct from a completed generation' );
check( projectDependencyIndexMarker( array_replace( $build, [ 'build_phase' => 'discard' ] ) )['rows'] === null,
	'discard does not report misleading progress' );
check( projectDependencyIndexMarker( array_replace( $build, [ 'build_phase' => 'build', 'build_checked' => 0,
	'build_epoch' => 42 ] ) )['epoch_matches_observed'] === true, 'current incomplete build marker' );
foreach ( [
	array_replace( $generation, [ 'generation_rows' => '150001' ] ),
	array_replace( $generation, [ 'generation_id' => 2 ] ),
	array_replace( $generation, [ 'generation_epoch' => 43 ] ),
	array_replace( $generation, [ 'generation_rows' => true ] ),
	array_replace( $build, [ 'build_checked' => 201 ] ),
	array_replace( $build, [ 'build_phase' => 'private-title' ] ),
	array_replace( $build, [ 'build_phase' => 'build' ] ),
	array_replace( $build, [ 'generation_id' => 1 ] ),
	array_replace( $emptyMarker, [ 'build_rows' => 1 ] ),
	array_replace( $emptyMarker, [ 'graph_epoch' => '9223372036854775808' ] ), [],
] as $i => $invalid ) {
	check( projectDependencyIndexMarker( $invalid ) === [ 'status' => 'unavailable' ], 'invalid index marker refused: ' . $i );
}
check( !validDependencyIndexProjection( [ 'phase' => 'generation', 'epoch_matches_observed' => true, 'rows' => 1 ] ),
	'missing index projection field refused' );
check( !validDependencyIndexProjection( [ 'phase' => 'build', 'epoch_matches_observed' => true, 'rows' => 1, 'checked' => false ] ),
	'boolean is not a count' );

$ids = [ 'anything' => 1, 'none' => 0, 'hash' => 'hash', 'accel' => 2 ];
$stores = [
	'secret-selector' => [ 'class' => 'SqlBagOStuff', 'keyspace' => 'never-emit' ],
	'custom' => [ 'class' => 'SqlBagOStuff', 'factory' => 'never-call' ],
	'malformed' => false,
];
check( describeConfiguredCacheBackend( 1, 'secret-selector', $stores, $ids ) ===
	[ 'backend' => 'sql', 'keyspace_override' => true ], 'native anything resolution and explicit keyspace observation' );
check( describeConfiguredCacheBackend( 2, null, $stores, $ids )['backend'] === 'local-auto' &&
	describeConfiguredCacheBackend( 0, null, $stores, $ids )['backend'] === 'disabled' &&
	describeConfiguredCacheBackend( 'custom', null, $stores, $ids )['backend'] === 'custom' &&
	describeConfiguredCacheBackend( 1, 1, $stores, $ids )['backend'] === 'unknown' &&
	describeConfiguredCacheBackend( 'malformed', null, $stores, $ids )['backend'] === 'unknown',
	'unknown factory, malformed, recursive and local selector are not effective-backend proofs' );
$policy = selectSnapshotFields( 'cache_policy', [
	'parser_backend' => 'sql', 'parser_keyspace_override' => true, 'session_backend' => 'never-emit',
	'file_replay_mode' => 'scoped', 'file_replay_scope_count' => 16, 'standard_mobile' => 'true',
	'secret_key' => 'never-emit', 'wan_cache_override' => false,
] );
check( $policy['parser_backend'] === 'sql' && $policy['parser_keyspace_override'] === true &&
	$policy['session_backend'] === null && $policy['standard_mobile'] === null &&
	$policy['file_replay_mode'] === 'scoped' && $policy['file_replay_scope_count'] === 16 &&
	!str_contains( json_encode( $policy ), 'never-emit' ), 'cache policy output is bounded and strictly typed' );

// The new Reading opt-in is a configured CLI observation, not an admission proof.
foreach ( [ true, false, null, 1, 'true', [], 'private-marker' ] as $value ) {
	$reading = selectSnapshotFields( 'cache_policy', [
		'reading_fragments' => $value,
		'reading_shared_requested' => $value,
	] );
	$expected = is_bool( $value ) ? $value : null;
	check( $reading['reading_fragments'] === $expected &&
		$reading['reading_shared_requested'] === $expected,
		'Reading cache policy accepts strictly typed booleans only' );
}
$reading = selectSnapshotFields( 'cache_policy', [ 'reading_fragments' => false ] );
check( $reading['reading_fragments'] === false && $reading['reading_shared_requested'] === null,
	'Older snapshot does not report an absent opt-in as disabled' );

$issuer = 'https://wikidebates-test.eu.auth0.com/';
$config = new Config( $issuer, hash( 'sha256', 'auth0|test-user' ), 'test-client' );
check( Config::fromArray( [ 'enabled' => false ] ) === null, 'disabled configuration' );
$parsed = Config::fromArray( [
	'enabled' => true, 'issuer' => $issuer,
	'allowed_subject_sha256' => hash( 'sha256', 'auth0|test-user' ),
	'allowed_client_id' => 'test-client',
] );
check( $parsed !== null && $parsed->subjectSha256 === $config->subjectSha256, 'hashed principal config' );
try {
	new Config( $issuer, 'auth0|test-user', 'test-client' );
	throw new \LogicException( 'Raw subject accepted' );
} catch ( RuntimeException ) {
	check( true, 'raw subject refused' );
}
foreach ( [ 'http://example.test/', 'https://auth0.com.evil.example/', 'https://x.auth0.com/other' ] as $invalid ) {
	try {
		new Config( $invalid, hash( 'sha256', 'auth0|test-user' ), 'test-client' );
		throw new \LogicException( 'Invalid issuer accepted' );
	} catch ( RuntimeException ) {
		check( true, 'invalid issuer refused' );
	}
}

$key = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
if ( $key === false || !openssl_pkey_export( $key, $private ) ) {
	throw new RuntimeException( 'Fixture key generation failed' );
}
$rsa = openssl_pkey_get_details( $key )['rsa'];
$jwks = [ 'keys' => [ [
	'kty' => 'RSA', 'kid' => 'fixture', 'alg' => 'RS256', 'use' => 'sig',
	'n' => JWT::urlsafeB64Encode( $rsa['n'] ), 'e' => JWT::urlsafeB64Encode( $rsa['e'] ),
] ] ];
$fetches = [];
$mock = new MockHttpClient( static function ( string $method, string $url ) use ( $issuer, $jwks, &$fetches ) {
	$fetches[] = $url;
	if ( $url === $issuer . '.well-known/oauth-authorization-server' ||
		$url === $issuer . '.well-known/openid-configuration' ) {
		return new MockResponse( json_encode( [
			'issuer' => $issuer, 'jwks_uri' => $issuer . '.well-known/jwks.json',
			'authorization_endpoint' => $issuer . 'authorize', 'token_endpoint' => $issuer . 'oauth/token',
		], JSON_THROW_ON_ERROR ) );
	}
	if ( $url === $issuer . '.well-known/jwks.json' ) {
		return new MockResponse( json_encode( $jwks, JSON_THROW_ON_ERROR ) );
	}
	throw new RuntimeException( 'Unexpected outbound request' );
} );
$validator = buildValidator( $config, new ArrayAdapter(), new Psr18Client( $mock ) );
$claims = [
	'iss' => $issuer, 'aud' => RESOURCE, 'sub' => 'auth0|test-user',
	'client_id' => $config->client, 'scope' => SCOPE,
	'iat' => time(), 'exp' => time() + 300, 'jti' => 'test-only',
];
$sign = static fn ( array $overrides = [], string $type = 'at+jwt' ): string =>
	JWT::encode( array_replace( $claims, $overrides ), $private, 'RS256', 'fixture', [ 'typ' => $type ] );
$calls = 0;
$status = static function () use ( &$calls ): array {
	$calls++;
	return [ 'fixture' => 'safe-read-only' ];
};
$send = static function ( ?string $token, array $rpc = [], string $path = '/mcp',
	string $method = 'POST', array $extra = [] ) use ( $config, $validator, $status ) {
	$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json' ];
	if ( $token !== null ) {
		$headers['Authorization'] = 'Bearer ' . $token;
	}
	$request = new ServerRequest( $method, 'https://' . HOST . $path,
		array_replace( $headers, $extra ), $rpc === [] ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) );
	return serve( $request, $config, $validator, $status );
};
$message = static fn ( string $method, array $params = [] ): array =>
	[ 'jsonrpc' => '2.0', 'id' => 1, 'method' => $method, 'params' => (object)$params ];
$init = $message( 'initialize', [
	'protocolVersion' => '2025-11-25', 'capabilities' => new \stdClass(),
	'clientInfo' => [ 'name' => 'isolated-test', 'version' => '1' ],
] );
check( serve( new ServerRequest( 'POST', RESOURCE ), null, null, $status )->getStatusCode() === 503,
	'disabled server fails closed' );
$metadata = $send( null, [], METADATA_PATH, 'GET' );
check( $metadata->getStatusCode() === 200 &&
	json_decode( (string)$metadata->getBody(), true )['resource'] === RESOURCE,
	'public resource metadata' );
check( $fetches === [], 'unauthenticated metadata does not contact issuer' );
check( $send( null, $init )->getStatusCode() === 401, 'unauthenticated initialize refused' );
check( $send( $sign(), $init )->getStatusCode() === 200, 'real SDK discovery and fixture JWKS signature accepted' );
check( in_array( $issuer . '.well-known/jwks.json', $fetches, true ), 'JWKS loaded from configured issuer' );
foreach ( [
	[ 'sub' => 'auth0|other' ], [ 'client_id' => 'other-client' ],
	[ 'sub' => null ], [ 'client_id' => null ],
	[ 'aud' => 'https://other.example.test' ], [ 'iss' => 'https://other.example.test/' ],
	[ 'exp' => time() - 5 ], [ 'nbf' => time() + 3600 ],
] as $i => $overrides ) {
	check( $send( $sign( $overrides ), $init )->getStatusCode() === 401, 'bad claims denied ' . $i );
}
check( $send( $sign( [], 'JWT' ), $init )->getStatusCode() === 401, 'non access-token type denied' );
check( $send( $sign( [ 'scope' => 'other' ] ), $init )->getStatusCode() === 403, 'scope denied' );
check( $send( $sign(), $init, '/mcp', 'POST', [ 'Origin' => 'https://other.example.test' ] )->getStatusCode() === 403,
	'foreign origin denied' );
check( $send( $sign(), $init, '/mcp?x=1' )->getStatusCode() === 403, 'query route denied' );
check( $send( $sign(), $init, '/other' )->getStatusCode() === 404, 'unknown route denied' );
check( $send( $sign(), $init, '/mcp', 'POST', [ 'Host' => 'other.example.test' ] )->getStatusCode() === 403,
	'other host denied' );
$headers = [ 'MCP-Protocol-Version' => '2025-11-25' ];
$call = $message( 'tools/call', [ 'name' => 'wikidebates_installation_status', 'arguments' => new \stdClass() ] );
$bad = $message( 'tools/call', [ 'name' => 'wikidebates_installation_status', 'arguments' => [ 'command' => 'forbidden' ] ] );
$send( $sign(), $bad, '/mcp', 'POST', $headers );
$send( $sign( [ 'sub' => 'auth0|other' ] ), $call, '/mcp', 'POST', $headers );
check( $calls === 0, 'extra args and wrong identity never invoke diagnostics' );
$good = $send( $sign(), $call, '/mcp', 'POST', $headers );
check( $good->getStatusCode() === 200 && str_contains( (string)$good->getBody(), 'safe-read-only' ) && $calls === 1,
	'allowed read-only call' );
check( str_contains( $good->getHeaderLine( 'Cache-Control' ), 'no-store' ), 'diagnostics cannot be cached' );
$portalConfig = new Config( $config->issuer, $config->subjectSha256, $config->client,
	wikidebiaEnabled: true, releaseDiagnosticClient: 'separate-portal' );
$portalValidator = buildValidator( $portalConfig, new ArrayAdapter(), new Psr18Client( $mock ) );
$portalCalls = 0;
$portalStatus = static function () use ( &$portalCalls ): array {
	$portalCalls++;
	return [ 'fixture' => 'safe-read-only' ];
};
$portalSend = static function ( string $token, array $rpc, array $extra = [], string $method = 'POST' )
	use ( $portalConfig, $portalValidator, $portalStatus ) {
	return serve( new ServerRequest( $method, RESOURCE, array_replace( [
		'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
		'Authorization' => 'Bearer ' . $token, 'MCP-Protocol-Version' => '2025-11-25'
	], $extra ), json_encode( $rpc, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) ), $portalConfig, $portalValidator, $portalStatus,
		wikidebiaDirectory: __DIR__ . '/not-provisioned-wdia' );
};
$portalToken = $sign( [ 'client_id' => 'separate-portal' ] );
$before = $portalCalls;
$portalRequest = new ServerRequest( 'POST', RESOURCE, [ 'Content-Type' => 'application/json' ],
	json_encode( $call, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) );
check( $portalValidator->forRequest( $portalRequest )->validate( $portalToken )->isAllowed(),
	'portal exact RPC authorizes only the fixed client' );
$portalResponse = $portalSend( $portalToken, $call );
check( $portalResponse->getStatusCode() === 200 && str_contains( $portalResponse->getHeaderLine( 'Content-Type' ), 'application/json' ),
	'portal diagnostic HTTP status and JSON content: ' . $portalResponse->getStatusCode() );
$portalWire = json_decode( (string)$portalResponse->getBody(), true, flags: JSON_THROW_ON_ERROR );
check( $portalResponse->getStatusCode() === 200 && $portalWire['result']['structuredContent'] === [
	'read_only' => true, 'authorization' => [ 'diagnostics_read_granted' => true ], 'release' => [],
] && $portalCalls === $before, 'separate portal receives only release diagnostic, not general diagnostics' );
foreach ( [ $init, $message( 'tools/list' ), $bad, $message( 'tools/call', [
	'name' => 'wikidebates_execute', 'arguments' => [ 'task' => 'versions' ],
] ), [ $call, $call ] ] as $deniedRpc ) {
	check( $portalSend( $portalToken, $deniedRpc )->getStatusCode() !== 200, 'portal cannot invoke other RPC' );
}
check( $portalSend( $sign( [ 'client_id' => 'separate-portal', 'scope' => 'other' ] ), $call )->getStatusCode() === 401 &&
	$portalSend( $sign( [ 'client_id' => 'separate-portal', 'scope' => SCOPE . ' wikidebates:terminal:operate' ] ), $call )->getStatusCode() === 401 &&
	$portalSend( $sign( [ 'client_id' => 'separate-portal', 'sub' => 'auth0|other' ] ), $call )->getStatusCode() === 401 &&
	$portalSend( $portalToken, $call, [ 'Mcp-Session-Id' => 'not-allowed' ] )->getStatusCode() !== 200 &&
	$send( $portalToken, $call )->getStatusCode() === 401 &&
	$portalCalls === $before, 'portal principal, scope, session, and disabled configuration fail closed' );
check( $portalSend( $sign(), $call )->getStatusCode() === 200 && $portalCalls === $before + 1,
	'primary client remains unchanged with separate portal enabled' );


$machineSubject = 'fixture-machine@clients';
$machineClient = 'separate-machine';
$machineHash = hash( 'sha256', $machineSubject );
$machineConfig = new Config( $config->issuer, $config->subjectSha256, $config->client,
	wikidebiaEnabled: true, releaseDiagnosticClient: 'separate-portal',
	machineDiagnosticClient: $machineClient, machineDiagnosticSubjectSha256: $machineHash );
$machineValidator = buildValidator( $machineConfig, new ArrayAdapter(), new Psr18Client( $mock ) );
$machineSend = static function ( string $token, array $rpc, array $extra = [], string $method = 'POST' )
	use ( $machineConfig, $machineValidator, $portalStatus ) {
	return serve( new ServerRequest( $method, RESOURCE, array_replace( [
		'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
		'Authorization' => 'Bearer ' . $token, 'MCP-Protocol-Version' => '2025-11-25'
	], $extra ), json_encode( $rpc, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) ), $machineConfig,
		$machineValidator, $portalStatus, wikidebiaDirectory: __DIR__ . '/not-provisioned-wdia' );
};
$machineClaims = [ 'client_id' => $machineClient, 'sub' => $machineSubject ];
$machineToken = $sign( $machineClaims );
$before = $portalCalls;
$machineResponse = $machineSend( $machineToken, $call );
check( $machineResponse->getStatusCode() === 200 &&
	json_decode( (string)$machineResponse->getBody(), true, flags: JSON_THROW_ON_ERROR )['result']['structuredContent'] === [
		'read_only' => true, 'authorization' => [ 'diagnostics_read_granted' => true ], 'release' => [],
	] && $portalCalls === $before, 'machine receives only minimal release diagnostic' );
foreach ( [ $init, $message( 'tools/list' ), $bad, $message( 'tools/call', [
	'name' => 'wikidebates_execute', 'arguments' => [ 'task' => 'versions' ],
] ), $message( 'tools/call', [ 'name' => 'wikidebates_social_cancel', 'arguments' => [ 'id' => str_repeat( 'a', 32 ) ] ] ),
	[ $call, $call ] ] as $deniedRpc ) {
	check( $machineSend( $machineToken, $deniedRpc )->getStatusCode() !== 200, 'machine cannot invoke other RPC' );
}
foreach ( [ [ 'sub' => 'auth0|test-user' ], [ 'client_id' => $config->client ],
	[ 'client_id' => 'separate-portal' ], [ 'sub' => 'different-machine@clients' ],
	[ 'scope' => 'other' ], [ 'scope' => SCOPE . ' openid' ],
	[ 'scope' => SCOPE . ' wikidebates:terminal:operate' ],
	[ 'scope' => SCOPE . ' wikidebates:social:manage' ], [ 'aud' => 'https://other.invalid/' ],
	[ 'exp' => time() - 300 ], [ 'iss' => 'https://wrong.auth0.com/' ] ] as $override ) {
	check( $machineSend( $sign( array_replace( $machineClaims, $override ) ), $call )->getStatusCode() === 401,
		'machine wrong identity, scope, audience, issuer or expiry refused' );
}
check( $machineSend( $machineToken, $call, [ 'Mcp-Session-Id' => 'not-allowed' ] )->getStatusCode() !== 200 &&
	$machineSend( $machineToken, $call, [], 'GET' )->getStatusCode() !== 200 &&
	$send( $machineToken, $call )->getStatusCode() === 401 &&
	$portalSend( $machineToken, $call )->getStatusCode() === 401 &&
	$portalCalls === $before, 'machine session, method and absent independent configuration fail closed' );
check( $machineSend( $portalToken, $call )->getStatusCode() === 200 && $portalCalls === $before,
	'human portal remains minimal with machine enabled' );
check( $machineSend( $sign(), $call )->getStatusCode() === 200 && $portalCalls === $before + 1,
	'primary client remains unchanged with machine enabled' );
foreach ( [ [ $machineClient, '' ], [ '', $machineHash ], [ $config->client, $machineHash ],
	[ 'separate-portal', $machineHash ], [ $machineClient, $config->subjectSha256 ], [ $machineClient, 'invalid' ] ] as $pair ) {
	try {
		new Config( $config->issuer, $config->subjectSha256, $config->client,
			releaseDiagnosticClient: 'separate-portal', machineDiagnosticClient: $pair[0],
			machineDiagnosticSubjectSha256: $pair[1] );
		check( false, 'unsafe machine identity configuration accepted' );
	} catch ( RuntimeException $e ) {
		check( $e->getMessage() === 'Invalid machine diagnostic identity', 'unsafe machine identity rejected' );
	}
}

$oversize = new ServerRequest( 'POST', RESOURCE, [ 'Authorization' => 'Bearer ' . $sign() ], str_repeat( 'x', MAX_BODY + 1 ) );
check( serve( $oversize, $config, $validator, $status )->getStatusCode() === 413, 'request size cap' );
check( handleWebRequest( [], __DIR__ . '/not-configured' )->getStatusCode() === 503, 'missing private config fails closed' );

/** Fixtures are private, bounded, and do not require Git or an external process. */
function checkRevisionFixtures(): void {
	$fixture = __DIR__ . '/revision-test-' . bin2hex( random_bytes( 8 ) );
	if ( !mkdir( $fixture, 0700 ) ) {
		throw new RuntimeException( 'Cannot create revision fixture' );
	}
	try {
		$root = $fixture . '/checkout';
		$git = $root . '/.git';
		$a = str_repeat( 'a', 40 );
		$b = str_repeat( 'b', 40 );
		mkdir( $git . '/refs/heads/nested', 0700, true );
		check( revision( $root, $root ) === null, 'missing HEAD fails closed' );
		file_put_contents( $git . '/HEAD', $a . "\n" );
		check( revision( $root, $root ) === $a, 'detached HEAD' );
		file_put_contents( $git . '/HEAD', "ref: refs/heads/nested/main\n" );
		file_put_contents( $git . '/refs/heads/nested/main', $a . "\n" );
		file_put_contents( $git . '/packed-refs', "# pack-refs\n$a refs/heads/nested/main-other\n$b refs/heads/nested/main\n" );
		check( revision( $root, $root ) === $a, 'loose reference takes precedence' );
		unlink( $git . '/refs/heads/nested/main' );
		check( revision( $root, $root ) === $b, 'packed reference exact match' );
		file_put_contents( $git . '/refs/heads/nested/main', "bad-ref\n" );
		check( revision( $root, $root ) === null, 'malformed loose reference does not fall back' );
		unlink( $git . '/refs/heads/nested/main' );
		file_put_contents( $git . '/HEAD', "ref: refs/heads/../../HEAD\n" );
		check( revision( $root, $root ) === null, 'reference traversal refused' );
		file_put_contents( $git . '/HEAD', "ref: refs/heads/nested/main\n" );
		$core = $root . '/extensions/Wikidebates';
		mkdir( $core, 0700, true );
		mkdir( $git . '/modules/extensions/Wikidebates', 0700, true );
		file_put_contents( $core . '/.git', "gitdir: ../../.git/modules/extensions/Wikidebates\n" );
		file_put_contents( $git . '/modules/extensions/Wikidebates/HEAD', $a . "\n" );
		check( revision( $core, $root ) === $a, 'relative submodule gitdir' );
		$linked = $root . '/linked';
		mkdir( $linked, 0700 );
		mkdir( $git . '/worktrees/linked', 0700, true );
		file_put_contents( $linked . '/.git', 'gitdir: ' . $git . "/worktrees/linked\n" );
		file_put_contents( $git . '/worktrees/linked/commondir', "../..\n" );
		file_put_contents( $git . '/worktrees/linked/HEAD', "ref: refs/heads/nested/main\n" );
		check( revision( $linked, $root ) === $b, 'absolute gitdir and shared worktree refs' );
		mkdir( $fixture . '/outside', 0700 );
		file_put_contents( $fixture . '/outside/HEAD', $a . "\n" );
		file_put_contents( $core . '/.git', 'gitdir: ' . $fixture . "/outside\n" );
		check( revision( $core, $root ) === null, 'external gitdir refused' );
		symlink( $fixture . '/outside/HEAD', $git . '/refs/heads/nested/main' );
		check( revision( $root, $root ) === null, 'external reference symlink refused' );
		unlink( $git . '/refs/heads/nested/main' );
		file_put_contents( $git . '/HEAD', str_repeat( 'x', 1025 ) );
		check( revision( $root, $root ) === null, 'oversized metadata refused' );
	} finally {
		$iterator = new \RecursiveIteratorIterator(
			new \RecursiveDirectoryIterator( $fixture, \FilesystemIterator::SKIP_DOTS ),
			\RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ( $iterator as $entry ) {
			if ( $entry->isDir() && !$entry->isLink() ) {
				rmdir( $entry->getPathname() );
			} else {
				unlink( $entry->getPathname() );
			}
		}
		rmdir( $fixture );
	}
}

checkRevisionFixtures();

$catalog = $message( 'tools/call', [ 'name' => 'wikidebates_discover', 'arguments' => new \stdClass() ] );
$tools = $send( $sign(), $message( 'tools/list' ), '/mcp', 'POST', $headers );
check( $tools->getStatusCode() === 200 && str_contains( (string)$tools->getBody(), 'wikidebates_discover' ) &&
	str_contains( (string)$tools->getBody(), 'wikidebates_execute' ) &&
	str_contains( (string)$tools->getBody(), 'wikidebates_installation_status' ) &&
	str_contains( (string)$tools->getBody(), 'wikidebates_submit' ) &&
	str_contains( (string)$tools->getBody(), 'wikidebates_process' ) &&
	str_contains( (string)$tools->getBody(), 'wikidebates_filesystem' ), 'all six MCP tools discoverable' );
$listedTools = array_column( json_decode( (string)$tools->getBody(), true, flags: JSON_THROW_ON_ERROR )['result']['tools'], null, 'name' );

// This opt-in tool is only a harmless protocol diagnostic. Its answers are
// client-reported observations, not an independent authorization receipt.
$probeName = 'wikidebates_confirmation_probe';
check( !isset( $listedTools[$probeName] ), 'confirmation probe absent by default' );
$probeConfig = new Config( $config->issuer, $config->subjectSha256, $config->client,
	confirmationProbeEnabled: true );
$probeSend = static function ( ?string $token, array $rpc, array $extra = [] )
	use ( $probeConfig, $validator, $status ) {
	$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json' ];
	if ( $token !== null ) {
		$headers['Authorization'] = 'Bearer ' . $token;
	}
	return serve( new ServerRequest( 'POST', RESOURCE, array_replace( $headers, $extra ),
		json_encode( $rpc, JSON_THROW_ON_ERROR ) ), $probeConfig, $validator, $status );
};
$probeLegacy = $message( 'tools/call', [ 'name' => $probeName, 'arguments' => new \stdClass() ] );
$legacyResponse = json_decode( (string)$probeSend( $sign(), $probeLegacy, $headers )->getBody(), true,
	flags: JSON_THROW_ON_ERROR )['result']['structuredContent'] ?? [];
check( ( $legacyResponse['probe'] ?? null ) === 'unsupported' &&
	( $legacyResponse['authorizes_access'] ?? null ) === false, 'stateless legacy probe fails closed' );
$modernHeaders = [ 'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'tools/call', 'Mcp-Name' => $probeName ];
$wireProbe = static function ( array $capabilities, array $extra = [] ) use ( $message, $probeName ): array {
	return $message( 'tools/call', array_merge( [
		'name' => $probeName, 'arguments' => new \stdClass(),
		'_meta' => [
			'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
			'io.modelcontextprotocol/clientCapabilities' => (object)$capabilities,
		],
	], $extra ) );
};
$form = [ 'elicitation' => [ 'form' => new \stdClass() ] ];
check( $probeSend( null, $wireProbe( $form ), $modernHeaders )->getStatusCode() === 401 &&
	$probeSend( $sign( [ 'scope' => 'other' ] ), $wireProbe( $form ), $modernHeaders )->getStatusCode() === 403,
	'confirmation probe enforces existing identity and scope' );
$reply = static function ( array $rpc ) use ( $probeSend, $sign, $modernHeaders ): array {
	$response = $probeSend( $sign(), $rpc, $modernHeaders );
	check( $response->getStatusCode() === 200, 'confirmation probe RPC succeeds' );
	return json_decode( (string)$response->getBody(), true, flags: JSON_THROW_ON_ERROR )['result'] ?? [];
};
$noForm = $reply( $wireProbe( [] ) )['structuredContent'] ?? [];
check( ( $noForm['probe'] ?? null ) === 'unsupported' &&
	( $noForm['authorizes_access'] ?? null ) === false, 'missing form capability fails closed' );
$ask = $reply( $wireProbe( $form ) );
check( ( $ask['resultType'] ?? null ) === 'input_required' &&
	( $ask['inputRequests']['probe']['method'] ?? null ) === 'elicitation/create' &&
	( $ask['inputRequests']['probe']['params']['requestedSchema']['properties']['confirm']['type'] ?? null ) === 'boolean',
	'modern form request uses SDK transport' );
foreach ( [
	[ [ 'action' => 'accept', 'content' => [ 'confirm' => true ] ], 'reported_accepted' ],
	[ [ 'action' => 'accept', 'content' => [ 'confirm' => false ] ], 'reported_unchecked' ],
	[ [ 'action' => 'decline' ], 'reported_declined' ],
	[ [ 'action' => 'cancel' ], 'reported_cancelled' ],
	[ [ 'action' => 'accept', 'content' => [ 'confirm' => 'true' ] ], 'invalid_response' ],
] as [ $response, $expected ] ) {
	// Synthetic protocol fixture: it never represents actual human consent.
	$result = $reply( $wireProbe( $form, [ 'inputResponses' => [ 'probe' => $response ] ] ) )['structuredContent'] ?? [];
	check( ( $result['probe'] ?? null ) === $expected &&
		( $result['read_only'] ?? null ) === true && ( $result['authorizes_access'] ?? null ) === false,
		'non-authorizing client response: ' . $expected );
}

// Separate one-use root test, exercised here only with a synthetic IPC fixture.
check( !isset( $listedTools[ROOT_TEST_PROBE] ), 'root test absent by default' );
$rootConfig = new Config( $config->issuer, $config->subjectSha256, $config->client, rootTestSocket: ROOT_TEST_SOCKET );
$rootId = str_repeat( 'a', 32 );
$rootEvents = [];
$rootReceipt = [ 'schema' => 1, 'status' => 'observed', 'result' => [
	'schema' => 1, 'id' => $rootId, 'script_sha256' => ROOT_TEST_PIN, 'state' => 'succeeded',
	'created' => 100, 'updated' => 101, 'probe' => [
		'schema' => 1, 'status' => 'succeeded', 'effective_uid' => 0, 'effective_gid' => 0,
		'directory' => '/var/lib/wikidebates-root-test', 'directory_mode' => '0700', 'file_mode' => '0600',
		'write_verified' => true, 'read_verified' => true, 'temporary_file_removed' => true,
	],
] ];
$rootExchange = static function ( string $path, array $payload ) use ( &$rootEvents, &$rootReceipt ): array {
	$rootEvents[] = [ $path, $payload ];
	return $rootReceipt;
};
$rootToken = $sign( [ 'scope' => SCOPE . ' ' . ROOT_TEST_SCOPE ] );
$rootHeaders = array_replace( $modernHeaders, [ 'Mcp-Name' => ROOT_TEST_PROBE ] );
$rootSend = static function ( ?string $token, array $rpc, array $extra = [] )
	use ( $rootConfig, $validator, $status, $rootExchange ) {
	$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json' ];
	if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
	return serve( new ServerRequest( 'POST', RESOURCE, array_replace( $headers, $extra ),
		json_encode( $rpc, JSON_THROW_ON_ERROR ) ), $rootConfig, $validator, $status, rootTestExchange: $rootExchange );
};
$rootList = json_decode( (string)$rootSend( $sign(), $message( 'tools/list' ), $headers )->getBody(), true,
	flags: JSON_THROW_ON_ERROR )['result']['tools'] ?? [];
$rootTool = array_column( $rootList, null, 'name' )[ROOT_TEST_PROBE] ?? [];
check( ( $rootTool['inputSchema']['additionalProperties'] ?? null ) === false &&
	array_keys( $rootTool['inputSchema']['properties'] ?? [] ) === [ 'action', 'request_id' ],
	'root test advertises only fixed action and approval id' );
$wireRoot = static function ( string $action, array $capabilities, array $extra = [] ) use ( $message, $rootId ): array {
	return $message( 'tools/call', array_merge( [
		'name' => ROOT_TEST_PROBE, 'arguments' => [ 'action' => $action, 'request_id' => $rootId ],
		'_meta' => [
			'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
			'io.modelcontextprotocol/clientCapabilities' => (object)$capabilities,
		],
	], $extra ) );
};
check( $rootSend( null, $wireRoot( 'run', $form ), $rootHeaders )->getStatusCode() === 401 &&
	$rootSend( $sign(), $wireRoot( 'run', $form ), $rootHeaders )->getStatusCode() === 403 &&
	$rootSend( $sign( [ 'scope' => SCOPE . ' wikidebates:terminal:operate wikidebates:administration:operate' ] ),
		$wireRoot( 'run', $form ), $rootHeaders )->getStatusCode() === 403 && $rootEvents === [],
	'root test rejects missing separate OAuth scope including existing privileged scope' );
$rootReply = static function ( array $rpc ) use ( $rootSend, $rootToken, $rootHeaders ): array {
	$response = $rootSend( $rootToken, $rpc, $rootHeaders );
	check( $response->getStatusCode() === 200, 'root test RPC succeeds' );
	return json_decode( (string)$response->getBody(), true, flags: JSON_THROW_ON_ERROR )['result'] ?? [];
};
$rootAsk = $rootReply( $wireRoot( 'run', $form ) );
check( ( $rootAsk['resultType'] ?? null ) === 'input_required' &&
	( $rootAsk['inputRequests']['probe']['method'] ?? null ) === 'elicitation/create' && $rootEvents === [],
	'root test initial form never sends IPC' );
$rootNoForm = $rootReply( $wireRoot( 'run', [] ) )['structuredContent'] ?? [];
check( $rootNoForm === [ 'schema' => 1, 'status' => 'not_confirmed' ] && $rootEvents === [],
	'root test missing form capability refuses dispatch' );
foreach ( [
	[ 'action' => 'accept', 'content' => [ 'confirm' => false ] ],
	[ 'action' => 'decline' ], [ 'action' => 'cancel' ],
	[ 'action' => 'accept', 'content' => [ 'confirm' => 'true' ] ],
] as $answer ) {
	$result = $rootReply( $wireRoot( 'run', $form, [ 'inputResponses' => [ 'probe' => $answer ] ] ) )['structuredContent'] ?? [];
	check( $result === [ 'schema' => 1, 'status' => 'not_confirmed' ] && $rootEvents === [],
		'root test non-confirmation never dispatches' );
}
$rootAccepted = $rootReply( $wireRoot( 'run', $form, [
	'inputResponses' => [ 'probe' => [ 'action' => 'accept', 'content' => [ 'confirm' => true ] ] ],
] ) )['structuredContent'] ?? [];
check( $rootAccepted === $rootReceipt && $rootEvents === [ [ ROOT_TEST_SOCKET, [
	'schema' => 1, 'operation' => 'root-test.probe', 'token' => $rootToken, 'action' => 'run', 'id' => $rootId,
] ] ], 'checked form dispatches only fixed request; simulated IPC receipt' );
check( ( $rootReply( $wireRoot( 'status', [] ) )['structuredContent'] ?? [] ) === $rootReceipt &&
	count( $rootEvents ) === 2 && $rootEvents[1][1]['action'] === 'status', 'root test status does not request new confirmation' );
$rootReceipt['result']['probe']['write_verified'] = 1;
check( ( $rootReply( $wireRoot( 'status', [] ) )['structuredContent'] ?? [] ) === TERMINAL_UNKNOWN,
	'root test rejects non-boolean success evidence' );
$rootReceipt['result']['probe']['write_verified'] = true;
$rootReceipt['result']['id'] = str_repeat( 'b', 32 );
check( ( $rootReply( $wireRoot( 'status', [] ) )['structuredContent'] ?? [] ) === TERMINAL_UNKNOWN,
	'root test rejects a different approval receipt' );

$submitSchema = $listedTools['wikidebates_submit']['inputSchema'];
foreach ( [ 'after' => [ 0, 4294967295 ], 'limit' => [ 1, 1000 ] ] as $parameter => [ $minimum, $maximum ] ) {
	$property = $submitSchema['properties'][$parameter] ?? [];
	check( ( $property['type'] ?? null ) === 'integer' &&
		( $property['minimum'] ?? null ) === $minimum &&
		( $property['maximum'] ?? null ) === $maximum &&
		!in_array( $parameter, $submitSchema['required'] ?? [], true ),
		'Published submit schema preserves optional bounded ' . $parameter );
}
check( ( $submitSchema['additionalProperties'] ?? null ) === false, 'Published submit schema rejects unknown properties' );
check( $send( null, $catalog, '/mcp', 'POST', $headers )->getStatusCode() === 401, 'anonymous catalog refused' );
check( $send( $sign( [ 'scope' => 'other' ] ), $catalog, '/mcp', 'POST', $headers )->getStatusCode() === 403, 'catalog scope enforced' );
$discovery = $send( $sign(), $catalog, '/mcp', 'POST', $headers );
check( $discovery->getStatusCode() === 200 && str_contains( (string)$discovery->getBody(), 'graph_status' ), 'catalog returned through SDK' );
$publishedSchema = json_decode( (string)$discovery->getBody(), true, flags: JSON_THROW_ON_ERROR )['result']['structuredContent']['published_schema'];
check( $publishedSchema['submit_input_schema'] === $submitSchema, 'Discovery reports the actual SDK submit schema' );
check( preg_match( '/^[a-f0-9]{64}$/D', $publishedSchema['registry_input_schemas_sha256'] ) === 1 &&
	$publishedSchema['service_source_sha256'] === hash_file( 'sha256', __DIR__ . '/service.php' ),
	'Discovery reports bounded schema and source fingerprints' );
$generic = static fn ( array $args ): array => $message( 'tools/call', [ 'name' => 'wikidebates_execute', 'arguments' => $args ] );
$genericResult = $send( $sign(), $generic( [ 'task' => 'installation' ] ), '/mcp', 'POST', $headers );
check( $genericResult->getStatusCode() === 200 && str_contains( (string)$genericResult->getBody(), 'safe-read-only' ) && $calls === 2, 'generic read-only dispatch through SDK' );
$send( $sign(), $generic( [ 'task' => 'installation', 'command' => 'forbidden' ] ), '/mcp', 'POST', $headers );
$send( $sign(), $generic( [ 'task' => 'installation', 'scope' => 'fr' ] ), '/mcp', 'POST', $headers );
$send( $sign(), $generic( [ 'task' => 'installation', 'page' => 0 ] ), '/mcp', 'POST', $headers );
$send( $sign(), $generic( [ 'task' => 'installation', 'page' => 2 ] ), '/mcp', 'POST', $headers );
$send( $sign(), $generic( [ 'task' => 'exec' ] ), '/mcp', 'POST', $headers );
$send( $sign( [ 'sub' => 'auth0|other' ] ), $generic( [ 'task' => 'installation' ] ), '/mcp', 'POST', $headers );
check( $calls === 2, 'unknown tasks, extra arguments, invalid scope/page and wrong identity never invoke diagnostics' );
check( executeTask( '../../config.php', 'all', 1, $status )['status'] === 'invalid_request', 'path is not a task' );

function checkTaskFixtures(): void {
	$root = __DIR__ . '/tasks-test-' . bin2hex( random_bytes( 8 ) );
	mkdir( $root, 0700 );
	try {
		$farm = $root . '/farm';
		$reports = $root . '/reports';
		$core = $farm . '/extensions/Wikidebates';
		$a = str_repeat( 'a', 40 );
		$b = str_repeat( 'b', 40 );
		mkdir( $farm . '/.git', 0700, true );
		mkdir( $core . '/.git', 0700, true );
		mkdir( $core . '/maintenance', 0700 );
		mkdir( $reports, 0700 );
		file_put_contents( $farm . '/.git/HEAD', $a );
		file_put_contents( $core . '/.git/HEAD', $b );
		file_put_contents( $farm . '/.gitmodules', "[submodule \"core\"]\n\tpath = extensions/Wikidebates\n\turl = secret-remote-marker\n" );
		file_put_contents( $core . '/maintenance/Audit.php', '<?php /* contents-not-exposed */' );
		file_put_contents( $root . '/private.php', '<?php /* secret */' );
		symlink( $root . '/private.php', $core . '/maintenance/Linked.php' );
		$components = componentInventory( $farm );
		check( $components['count'] === 1 && $components['components'][0]['installed_head'] === $b &&
			!str_contains( json_encode( $components ), 'secret-remote-marker' ), 'component inventory excludes remote URLs' );
		$inventory = maintenanceInventory( $farm, 'core', 1 );
		check( $inventory['programs'] === [ 'Audit.php' ] && !$inventory['execution_authorized'], 'inventory excludes symlinks and never authorizes execution' );
		check( maintenanceInventory( $farm, '../private', 1 )['status'] === 'unavailable', 'inventory rejects other directories' );
		$record = [ 'schema' => 1, 'wiki' => 'fr', 'observed_at' => 1000, 'farm_head' => $a, 'core_head' => $b,
			'sections' => [ 'graph_status' => [ 'status' => 'observed', 'epoch' => 12, 'valid_until' => 1150,
				'fence_matches' => true, 'pending' => -5, 'secret' => 'never-emit' ] ] ];
		$write = static function ( array $record ) use ( $reports ): void {
			file_put_contents( $reports . '/fr.json', json_encode( $record ) );
			chmod( $reports . '/fr.json', 0600 );
		};
		$write( $record );
		$snapshot = snapshotTask( 'graph_status', 'all', $farm, $reports, 1100 )['wikis'];
		check( $snapshot['fr']['status'] === 'observed' && $snapshot['fr']['checkpoint_seconds_remaining'] === 50 &&
			$snapshot['fr']['values']['pending'] === null && $snapshot['en']['status'] === 'unavailable' &&
			!str_contains( json_encode( $snapshot ), 'never-emit' ), 'snapshot strict fields, scope and expiration' );
		check( snapshotTask( 'graph_status', 'fr', $farm, $reports, 1400 )['wikis']['fr']['status'] === 'stale', 'stale snapshot marked' );
		check( snapshotTask( 'graph_status', 'fr', $farm, $reports, 999 )['wikis']['fr']['status'] === 'unavailable', 'future snapshot rejected' );
		$task = 'dependency_index_status';
		check( snapshotTask( $task, 'fr', $farm, $reports, 1100 )['wikis']['fr']['status'] === 'unavailable',
			'old snapshot has no index marker observation' );
		$marker = [ 'status' => 'observed', 'phase' => 'audit', 'epoch_matches_observed' => true,
			'rows' => 100, 'checked' => 80, 'secret' => 'never-emit' ];
		$record['sections'][$task] = $marker;
		$write( $record );
		$index = executeTask( $task, 'all', 1, static fn () => [], $farm, $reports, 1100 );
		$observed = $index['data']['wikis']['fr'];
		check( $index['read_only'] && $observed['status'] === 'observed' && $observed['age_seconds'] === 100 &&
			$observed['values'] === [ 'phase' => 'audit', 'epoch_matches_observed' => true, 'rows' => 100, 'checked' => 80 ] &&
			$index['data']['wikis']['en']['status'] === 'unavailable' && !str_contains( json_encode( $index ), 'never-emit' ) &&
			str_contains( $index['data']['note'], 'not mean empty' ), 'index marker scoped read-only projection and explicit limitations' );
		check( snapshotTask( $task, 'fr', $farm, $reports, 1400 )['wikis']['fr']['status'] === 'stale',
			'index marker expiry preserved' );
		check( snapshotTask( $task, 'fr', $farm, $reports, 999 )['wikis']['fr']['status'] === 'unavailable',
			'future index marker refused' );
		check( executeTask( $task, 'farm', 1, static fn () => [], $farm, $reports, 1100 )['status'] === 'invalid_request' &&
			executeTask( $task, 'fr', 2, static fn () => [], $farm, $reports, 1100 )['status'] === 'invalid_request',
			'index marker scope and pagination fixed' );
		foreach ( [
			array_replace( $marker, [ 'checked' => 101 ] ),
			array_replace( $marker, [ 'rows' => '100' ] ),
			array_replace( $marker, [ 'phase' => 'private-marker' ] ),
			array_replace( $marker, [ 'status' => 'partial' ] ),
		] as $i => $badMarker ) {
			$record['sections'][$task] = $badMarker;
			$write( $record );
			$bad = snapshotTask( $task, 'fr', $farm, $reports, 1100 )['wikis']['fr'];
			check( $bad['status'] === 'unavailable' && $bad['values'] === [
				'phase' => null, 'epoch_matches_observed' => null, 'rows' => null, 'checked' => null ],
				'malformed or partial index projection rejected: ' . $i );
		}
		$record['sections'][$task] = $marker;
		$record['core_head'] = $a;
		$write( $record );
		check( snapshotTask( $task, 'fr', $farm, $reports, 1100 )['wikis']['fr']['status'] === 'unavailable',
			'index marker cannot cross deployment revisions' );
		$record['core_head'] = $b;
		$write( $record );

		foreach ( [ 'complete', 'retired', 'trial-ended', 'failed', 'private-marker' ] as $state ) {
			$record['sections']['cache_status'] = [
				'status' => 'observed', 'backfill_state' => $state, 'backfill_completed' => 17
			];
			$write( $record );
			$cache = snapshotTask( 'cache_status', 'fr', $farm, $reports, 1100 );
			$values = $cache['wikis']['fr']['values'];
			check( $values['backfill_state'] === ( $state === 'private-marker' ? null : $state ) &&
				$values['backfill_completed'] === 17 && str_contains( $cache['note'], 'not complete sweeps' ),
				'parallel checkpoint state stays distinct and bounded: ' . $state );
		}
		$record['core_head'] = $a;
		$write( $record );
		check( snapshotTask( 'graph_status', 'fr', $farm, $reports, 1100 )['wikis']['fr']['status'] === 'unavailable', 'wrong deployment snapshot rejected' );
		chmod( $reports . '/fr.json', 0644 );
		check( loadSnapshot( $reports, 'fr' ) === null, 'nonprivate snapshot rejected' );
		unlink( $reports . '/fr.json' );
		symlink( $root . '/private.php', $reports . '/fr.json' );
		check( loadSnapshot( $reports, 'fr' ) === null, 'snapshot symlink rejected' );
		check( loadSnapshot( $reports, '../private' ) === null, 'snapshot scope traversal rejected' );

		$now = 1797238800;
		$at = $now - 86400;
		$incident = [ 'schema' => 1, 'day' => gmdate( 'Y-m-d', $at ), 'collected_at' => $now,
			'status' => 'observed', 'snapshots' => 3, 'scan_invalid' => 0, 'scan_limited' => false,
			'windows' => [ [ 'at' => $at, 'minutes' => 5, 'pressure_active' => true, 'recent_saturation' => false,
				'signals' => [ 'php-fpm-active', 'private-marker' ],
				'server' => [ 'phpFpmActive' => 20, 'secret' => 'private-marker' ],
				'wikis' => [ 'FR' => [ 'dynamicRequests' => 99, 'url' => 'private-marker' ], 'private-marker' => [ 'uniqueIps' => 2 ] ],
				'fpm' => [ 'completed' => 0, 'access_source' => 'truncated', 'access_state' => 'partial_format',
					'slow_groups' => [ [ 'site' => 'Autre', 'endpoint' => 'Autre PHP', 'count' => 1, 'private' => 'private-marker' ],
						[ 'site' => 'private-marker', 'endpoint' => 'Autre PHP' ] ] ] ] ] ];
		$incidentPath = $reports . '/incidents-2.json';
		file_put_contents( $incidentPath, json_encode( $incident ) );
		chmod( $incidentPath, 0600 );
		$call = executeTask( 'incident_windows', 'all', 2, static fn () => [], $farm, $reports, $now );
		$day = $call['data'];
		check( $day['status'] === 'observed' && $day['windows'][0]['wikis']['FR']['dynamicRequests'] === 99 &&
			$day['windows'][0]['fpm']['access_source'] === 'truncated' &&
			count( $day['windows'][0]['fpm']['slow_groups'] ) === 1 &&
			!str_contains( json_encode( $call ), 'private-marker' ), 'incident windows only expose allowlisted aggregates' );
		check( !array_key_exists( 'dynamicTotalRequests', $day['windows'][0]['wikis']['FR'] ),
			'legacy archives do not manufacture automation counters' );
		check( !array_key_exists( 'max_children_events_at', $day['windows'][0]['fpm'] ), 'legacy warning evidence absent' );
		$incident['windows'][0]['fpm']['end_at'] = $at;
		foreach ( [ [ [], [] ], [ [ $at - 10, $at ], [ $at - 10, $at ] ],
			[ [ $at + 1 ], null ], [ [ $at - 901 ], null ], [ [ $at, $at ], null ],
			[ [ true ], null ], [ [ 'private-marker' ], null ], [ null, null ] ] as [ $events, $expected ] ) {
			$incident['windows'][0]['fpm']['max_children_events_at'] = $events;
			file_put_contents( $incidentPath, json_encode( $incident ) );
			$projected = incidentWindows( $reports, 2, $now )['windows'][0]['fpm'];
			check( array_key_exists( 'max_children_events_at', $projected )
				&& $projected['max_children_events_at'] === $expected, 'bounded warning evidence' );
		}
		unset( $incident['windows'][0]['fpm']['max_children_events_at'], $incident['windows'][0]['fpm']['end_at'] );
		$legacyTraffic = $incident['windows'][0]['wikis']['FR'];
		$extraTraffic = [
			'dynamicTotalRequests' => 110, 'apiPostTotalRequests' => 40, 'apiGetTotalRequests' => 30,
			'externalDynamicRequests' => 90, 'externalApiPostRequests' => 20, 'externalSuspiciousRequests' => 2,
			'confirmedInternalApiPostRequests' => 20, 'confirmedInternalApiPostHttp500' => 2,
			'confirmedInternalApiPostCpuUsec' => 12345, 'claimedInternalApiPostRequests' => 25,
			'legacyExcludedRequests' => 5, 'http500TotalRequests' => 5
		];
		$incident['windows'][0]['wikis']['FR'] = $legacyTraffic + [ 'totalRequests' => 115, 'rawTotalRequests' => 120 ] + $extraTraffic;
		file_put_contents( $incidentPath, json_encode( $incident ) );
		foreach ( [ 'incident_windows', 'incident_requests' ] as $task ) {
			$projected = executeTask( $task, 'all', 2, static fn () => [], $farm, $reports, $now )['data']['windows'][0]['wikis']['FR'];
			check( array_intersect_key( $projected, $extraTraffic ) === $extraTraffic
				&& $projected['dynamicRequests'] === 99 && !isset( $projected['url'] ),
				'new aggregate counters available without changing historical fields: ' . $task );
		}
		$incident['windows'][0]['wikis']['FR']['externalApiPostRequests'] = 21;
		file_put_contents( $incidentPath, json_encode( $incident ) );
		$badTraffic = incidentWindows( $reports, 2, $now )['windows'][0]['wikis']['FR'];
		check( array_intersect_key( $badTraffic, $extraTraffic ) === array_fill_keys( array_keys( $extraTraffic ), null )
			&& $badTraffic['rawTotalRequests'] === 120, 'contradictory ventilation is unavailable, real raw count stays' );
		$incident['windows'][0]['wikis']['FR'] = $legacyTraffic;
		file_put_contents( $incidentPath, json_encode( $incident ) );
		check( incidentWindows( $reports, 2, $now + 901 )['status'] === 'stale', 'incident report freshness' );
		check( incidentWindows( $reports, 2, $now - 1 )['status'] === 'unavailable', 'future collection refused' );
		check( executeTask( 'incident_windows', 'fr', 2, static fn () => [], $farm, $reports, $now )['status'] === 'invalid_request',
			'incident task rejects unsupported scope' );
		check( incidentWindows( $reports, 11, $now )['status'] === 'invalid_request', 'incident task rejects out of range page' );

		$family = [ 'endpoint' => 'index', 'namespace' => 'special', 'special' => 'form-edit',
			'action' => 'default', 'pagination' => false, 'revision' => false ];
		$incident['windows'][0]['request_details'] = [ 'status' => 'observed',
			'scoreboard_modes' => [ 'K' => 15, 'private-marker' => 9 ], 'wikis' => [
				'FR' => [ 'dynamic_requests' => 99, 'top_url_requests' => 25, 'top_urls_observed' => 1,
					'recognized_internal_excluded' => 6, 'sample_lines' => 2,
					'top_groups' => [ $family + [ 'requests' => 25, 'listed_urls' => 1, 'max_ips_one_url' => 4,
						'url' => 'private-marker' ], array_replace( $family, [ 'special' => 'private-marker' ] ) ],
					'sample_groups' => [ $family + [ 'method' => 'GET', 'http_status' => 200, 'sample_lines' => 2,
						'sample_distinct_ips' => 1, 'ip' => 'private-marker' ] ] ],
				'private-marker' => [] ],
			'apache_groups' => [ [ 'endpoint' => 'index', 'namespace' => 'unspecified', 'special' => 'none',
				'wiki' => 'FR', 'method' => 'GET', 'workers' => 3, 'modes' => [ 'K' => 3, 'private-marker' => 3 ],
				'clients_in_group' => 2, 'vhost' => 'private-marker' ] ] ];
		file_put_contents( $incidentPath, json_encode( $incident ) );
		$details = executeTask( 'incident_requests', 'all', 2, static fn () => [], $farm, $reports, $now )['data']['windows'][0]['request_details'];
		check( $details['status'] === 'partial' && $details['wikis']['FR']['top_groups'][0]['special'] === 'form-edit' &&
			count( $details['wikis']['FR']['top_groups'] ) === 1 && $details['wikis']['FR']['sample_groups'][0]['sample_distinct_ips'] === 1 &&
			$details['apache_groups'][0]['modes']['K'] === 3 && !str_contains( json_encode( $details ), 'private-marker' ),
			'incident request projection retains only safe families, counts and scoreboard modes' );
		check( $details['wikis']['FR']['legacy_excluded_requests'] === 6 &&
			$details['wikis']['FR']['recognized_internal_excluded'] === 6 &&
			$details['wikis']['FR']['api_post_sample_claims'] === null,
			'legacy difference retained without treating missing sample claims as zero' );
		$claimRow = &$incident['windows'][0]['request_details']['wikis']['FR'];
		$apiFamily = array_replace( $family, [ 'endpoint' => 'api', 'namespace' => 'unspecified', 'special' => 'none' ] );
		$claimRow['sample_groups'] = [
			$apiFamily + [ 'method' => 'POST', 'http_status' => 200, 'sample_lines' => 1, 'sample_distinct_ips' => 1 ],
			$apiFamily + [ 'method' => 'POST', 'http_status' => 500, 'sample_lines' => 1, 'sample_distinct_ips' => 1 ],
		];
		$claimRow['api_post_sample_claims'] = [ 'wikidebia_claimed' => 1,
			'pywikibot_claimed' => 1, 'other_or_unknown' => 0, 'http_500' => 1 ];
		file_put_contents( $incidentPath, json_encode( $incident ) );
		$details = executeTask( 'incident_requests', 'all', 2, static fn () => [], $farm, $reports, $now )['data']['windows'][0]['request_details'];
		check( $details['wikis']['FR']['api_post_sample_claims'] === $claimRow['api_post_sample_claims'],
			'bounded UA claims only, including HTTP 500' );
		$claimRow['api_post_sample_claims']['other_or_unknown'] = 1;
		$claimRow['legacy_excluded_requests'] = 9;
		file_put_contents( $incidentPath, json_encode( $incident ) );
		$details = executeTask( 'incident_requests', 'all', 2, static fn () => [], $farm, $reports, $now )['data']['windows'][0]['request_details'];
		check( $details['status'] === 'partial' && $details['wikis']['FR']['api_post_sample_claims'] === null &&
			$details['wikis']['FR']['legacy_excluded_requests'] === null &&
			$details['wikis']['FR']['recognized_internal_excluded'] === 6,
			'inconsistent claims rejected; historical count preserved' );
		unset( $claimRow );
		check( !array_key_exists( 'request_details', incidentWindows( $reports, 2, $now )['windows'][0] ),
			'legacy incident window response unchanged' );

		$source = [ 'status' => 'observed', 'bytes' => 100, 'mode' => '600',
			'sha256' => str_repeat( 'a', 64 ), 'git_blob' => str_repeat( 'b', 40 ) ];
		$monitor = [ 'schema' => 1, 'observed_at' => $now, 'directory_status' => 'observed', 'opt_in' => 'absent',
			'sources' => [ 'collector' => $source, 'health_probe' => [ 'status' => 'absent' ],
				'incident_agent' => [ 'status' => 'unavailable' ], 'acl_helper' => [ 'status' => 'absent' ],
				'workload_collector' => [ 'status' => 'absent' ], 'workload_probe' => [ 'status' => 'absent' ] ] ];
		$monitorPath = $reports . '/fpm-sources.json';
		$writeMonitor = static function ( array $row ) use ( $monitorPath ): void {
			file_put_contents( $monitorPath, json_encode( $row, JSON_THROW_ON_ERROR ) );
			chmod( $monitorPath, 0600 );
		};
		$writeMonitor( $monitor );
		$observed = executeTask( 'fpm_collector_sources', 'all', 1, static fn () => [], $farm, $reports, $now )['data'];
		check( $observed['status'] === 'observed' && $observed['sources']['collector'] === $source &&
			$observed['sources']['health_probe']['status'] === 'absent' &&
			$observed['execution_verified'] === false && $observed['notification_policy_verified'] === false,
			'FPM source identity is not execution or policy verification' );
		check( fpmCollectorSources( $reports, $now + 301 )['status'] === 'stale' &&
			!isset( fpmCollectorSources( $reports, $now + 301 )['sources'] ), 'stale source fingerprints withheld' );
		check( fpmCollectorSources( $reports, $now - 1 )['status'] === 'unavailable', 'future FPM source report refused' );
		foreach ( [ [ 'schema' => true ], [ 'opt_in' => 'private-marker' ],
			[ 'directory_status' => 'absent' ], [ 'sources' => [] ], [ 'extra' => 'private-marker' ] ] as $bad ) {
			$writeMonitor( array_replace( $monitor, $bad ) );
			check( fpmCollectorSources( $reports, $now )['status'] === 'unavailable', 'malformed monitor report refused' );
		}
		foreach ( [ [ 'bytes' => true ], [ 'bytes' => 65537 ], [ 'mode' => '644' ],
			[ 'git_blob' => 'private-marker' ], [ 'sha256' => 'private-marker' ], [ 'raw' => 'private-marker' ] ] as $bad ) {
			$invalid = $monitor;
			$invalid['sources']['collector'] = array_replace( $source, $bad );
			$writeMonitor( $invalid );
			$actual = fpmCollectorSources( $reports, $now );
			check( $actual['status'] === 'unavailable' && !str_contains( json_encode( $actual ), 'private-marker' ),
				'malformed monitor fingerprint refused without raw fields' );
		}
		$writeMonitor( $monitor );
		check( executeTask( 'fpm_collector_sources', 'fr', 1, static fn () => [], $farm, $reports, $now )['status'] === 'invalid_request' &&
			executeTask( 'fpm_collector_sources', 'all', 2, static fn () => [], $farm, $reports, $now )['status'] === 'invalid_request',
			'monitor source task has fixed scope and page' );
		chmod( $monitorPath, 0644 );
		check( fpmCollectorSources( $reports, $now )['status'] === 'unavailable', 'nonprivate monitor report refused' );
		unlink( $monitorPath );
		symlink( $root . '/private.php', $monitorPath );
		check( fpmCollectorSources( $reports, $now )['status'] === 'unavailable', 'linked monitor report refused' );

		$day = intdiv( $now, 86400 ) * 86400;
		$workPath = $reports . '/workload-' . ( intdiv( $day, 86400 ) % 14 ) . '.json';
		$group = array_fill( 0, 10, [ 0, 0, null ] );
		$group[0] = [ 1, 1, 0.75 ];
		$scan = [ 1, 1, 0, 0, false, false ];
		$workRow = [ $now - 1, $now, 1.02, [ 12, 1 ], $group, $scan, $scan, [ 0, 0, 0, 0 ] ];
		$work = [ 'schema' => 1, 'day' => $day, 'limited' => false, 'samples' => [ $workRow ], 'raw' => 'secret-workload' ];
		$writeWork = static function ( array $data ) use ( $workPath ): void {
			file_put_contents( $workPath, json_encode( $data, JSON_THROW_ON_ERROR ) );
			chmod( $workPath, 0600 );
		};
		$writeWork( $work );
		$actual = executeTask( 'internal_workload_observations', 'all', 1, static fn () => [], $farm, $reports, $now )['data'];
		check( $actual['status'] === 'observed' && $actual['samples'] === [ $workRow ] &&
			$actual['attribution'] === 'not_established' && $actual['notification_policy'] === 'unchanged' &&
			!str_contains( json_encode( $actual ), 'secret-workload' ), 'workload samples projected without raw keys' );
		check( internalWorkloadObservations( $reports, 1, $now + 421 )['status'] === 'stale',
			'old sample remains stale regardless of report read time' );
		foreach ( [ [ 'day' => $day - 86400 ], [ 'samples' => [ $workRow, $workRow ] ],
			[ 'samples' => [ array_replace( $workRow, [ 3 => [ 1, 2 ] ] ) ] ],
			[ 'samples' => [ array_replace( $workRow, [ 4 => array_replace( $group, [ 0 => [ 1, 0, 0.75 ] ] ) ] ) ] ],
			[ 'samples' => [ array_replace( $workRow, [ 7 => [ 0, 0, 0, 'secret-workload' ] ] ) ] ] ] as $bad ) {
			$writeWork( array_replace( $work, $bad ) );
			check( internalWorkloadObservations( $reports, 1, $now )['status'] === 'unavailable', 'bad workload history refused' );
		}
		$writeWork( $work );
		check( internalWorkloadObservations( $reports, 2, $now + 86400 )['status'] === 'historical',
			'workload UTC day remains accessible after midnight' );
		chmod( $workPath, 0644 );
		check( internalWorkloadObservations( $reports, 1, $now )['status'] === 'unavailable', 'nonprivate workload report refused' );
		unlink( $workPath );
		symlink( $root . '/private.php', $workPath );
		check( internalWorkloadObservations( $reports, 1, $now )['status'] === 'unavailable', 'linked workload report refused' );

		$cgPath = $reports . '/cgroup-cpu-' . ( intdiv( $day, 86400 ) % 14 ) . '.json';
		$cgValues = array_fill( 0, 12, [ 'observed', 123 ] );
		$cgValues[7] = [ 'unavailable', null ];
		$cgRow = [ $now - 300, $now, 300000000, 5000, $cgValues ];
		$cg = [ 'schema' => 1, 'day' => $day, 'limited' => false, 'collected_at' => $now,
			'collection_status' => 'observed', 'intervals' => [ $cgRow ], 'private' => 'secret-boot-id' ];
		$writeCg = static function ( array $data ) use ( $cgPath ): void {
			file_put_contents( $cgPath, json_encode( $data, JSON_THROW_ON_ERROR ) );
			chmod( $cgPath, 0600 );
		};
		$writeCg( $cg );
		$actual = executeTask( 'cgroup_cpu_intervals', 'all', 1, static fn () => [], $farm, $reports, $now )['data'];
		check( $actual['status'] === 'observed' && $actual['intervals'] === [ $cgRow ] &&
			$actual['parent_order'][5] === 'system' && $actual['attribution'] === 'not_established' &&
			$actual['notification_policy'] === 'unchanged' && !str_contains( json_encode( $actual ), 'secret-boot-id' ),
			'cgroup interval projection preserves hierarchy and excludes baseline identifiers' );
		check( cgroupCpuIntervals( $reports, 1, $now + 421 )['status'] === 'stale', 'cgroup freshness' );
		check( cgroupCpuIntervals( $reports, 2, $now + 86400 )['status'] === 'historical', 'cgroup UTC day' );
		$writeCg( array_replace( $cg, [ 'collection_status' => 'baseline', 'intervals' => [] ] ) );
		check( cgroupCpuIntervals( $reports, 1, $now )['status'] === 'baseline', 'cgroup first baseline not zero' );
		foreach ( [ [ 'intervals' => [ $cgRow, $cgRow ] ],
			[ 'intervals' => [ array_replace( $cgRow, [ 2 => 1 ] ) ] ],
			[ 'intervals' => [ array_replace( $cgRow, [ 4 => array_replace( $cgValues, [ 7 => [ 'unavailable', 0 ] ] ) ] ) ] ],
			[ 'intervals' => [ array_replace( $cgRow, [ 4 => array_replace( $cgValues, [ 0 => [ 'counter_regressed', null ] ] ) ] ) ] ],
			[ 'collection_status' => 'unexpected' ] ] as $bad ) {
			$writeCg( array_replace( $cg, $bad ) );
			check( cgroupCpuIntervals( $reports, 1, $now )['status'] === 'unavailable', 'malformed cgroup report refused' );
		}
		$writeCg( $cg );
		chmod( $cgPath, 0644 );
		check( cgroupCpuIntervals( $reports, 1, $now )['status'] === 'unavailable', 'nonprivate cgroup report refused' );
		unlink( $cgPath );
		symlink( $root . '/private.php', $cgPath );
		check( cgroupCpuIntervals( $reports, 1, $now )['status'] === 'unavailable', 'linked cgroup report refused' );
		check( readPrivateReport( $reports, 'cgroup-cpu-state.json', 8192 ) === null, 'baseline filename not exposed to web reader' );

		$reqPath = $reports . '/request-cpu-' . ( intdiv( $day, 86400 ) % 14 ) . '.json';
		$reqEnd = intdiv( $now - 30, 300 ) * 300;
		$reqStart = $reqEnd - 300;
		$reqDay = intdiv( $reqStart, 86400 ) * 86400;
		$reqPath = $reports . '/request-cpu-' . ( intdiv( $reqDay, 86400 ) % 14 ) . '.json';
		$reqPage = $reqDay === $day ? 1 : 2;
		$reqSource = [ 2000, true, $reqStart - 5, $reqEnd + 5, 0, 20 ];
		$reqRow = [ $reqStart, $reqEnd, $now, 'bracketed', $reqSource, $reqSource,
			[ 1, 0, 1, 0, 0, 0, 2, 1 ], [ 250000, 200000, 100000, 1 ],
			[ [ 0, 2, 200000, 1, 100000, 1, 100000 ] ] ];
		$req = [ 'schema' => 1, 'day' => $reqDay, 'windows' => [ $reqRow ], 'private' => 'secret-request-id' ];
		$writeReq = static function ( array $data ) use ( $reqPath ): void {
			file_put_contents( $reqPath, json_encode( $data, JSON_THROW_ON_ERROR ) );
			chmod( $reqPath, 0600 );
		};
		$writeReq( $req );
		$actual = executeTask( 'request_cpu_windows', 'all', $reqPage, static fn () => [], $farm, $reports, $now )['data'];
		check( $actual['windows'] === [ $reqRow ] && $actual['attribution'] === 'not_established' &&
			$actual['notification_policy'] === 'unchanged' && !str_contains( json_encode( $actual ), 'secret-request-id' ),
			'request CPU projection retains only safe aggregate fields' );
		foreach ( [
			[ $reqRow, $reqRow ],
			[ array_replace( $reqRow, [ 3 => 'partial' ] ) ],
			[ array_replace( $reqRow, [ 7 => [ 100000, 200000, 100000, 1 ] ] ) ],
			[ array_replace( $reqRow, [ 8 => [ [ 0, 2, 100000, 1, 100000, 0, 0 ] ] ] ) ],
			[ array_replace( $reqRow, [ 8 => [ [ 9, 2, 200000, 1, 100000, 1, 100000 ] ] ] ) ],
			[ array_replace( $reqRow, [ 6 => [ 0, 0, 0, 0, 0, 0, 'secret-request-id', 0 ] ] ) ]
		] as $bad ) {
			$writeReq( array_replace( $req, [ 'windows' => $bad ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'malformed request CPU history refused' );
		}
		$detailRow = [ ...$reqRow, [ [ [ 0, 0, 2, 200000, 1, 100000 ] ], [ [ 0, 2, 2, 200000 ] ] ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ $detailRow ] ] ) );
		$actual = requestCpuWindows( $reports, $reqPage, $now );
		check( $actual['windows'] === [ $detailRow ] && count( $actual['family_order'] ) === 18 &&
			count( $actual['connection_order'] ) === 6 && $actual['attribution'] === 'not_established',
			'request CPU detail partitions exposed without attribution' );
		foreach ( [
			[ [], [ [ 0, 2, 2, 200000 ] ] ],
			[ [ [ 0, 0, 2, 200000, 0, 1 ] ], [ [ 0, 2, 2, 200000 ] ] ],
			[ [ [ 0, 3, 2, 200000, 0, 0 ] ], [ [ 0, 2, 2, 200000 ] ] ],
			[ [ [ 0, 0, 2, 200000, 1, 100000 ] ], [ [ 0, 6, 2, 200000 ] ] ],
			[ [ [ 0, 0, 2, 200000, 1, 100000 ] ], [ [ 0, 2, 2, 200000 ], [ 0, 2, 2, 200000 ] ] ]
		] as $bad ) {
			$writeReq( array_replace( $req, [ 'windows' => [ array_replace( $detailRow, [ 9 => $bad ] ) ] ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'inconsistent CPU detail partition refused' );
		}
		$cfRow = $detailRow;
		$cfRow[9][1] = [ [ 0, 4, 1, 100000 ], [ 0, 5, 1, 100000 ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ $cfRow ] ] ) );
		$actual = requestCpuWindows( $reports, $reqPage, $now );
		check( $actual['windows'] === [ $cfRow ] &&
			$actual['connection_order'][4] === 'cloudflare_peer_snapshot' &&
			$actual['connection_order'][5] === 'other_remote_peer_snapshot',
			'Cloudflare snapshot classes exposed without changing legacy indices' );
		$originalRow = array_replace( $reqRow, [ 8 => [ [ 0, 2, 200000, 0, 0, 0, 0 ] ] ] );
		$originalRow[] = [ [ [ 0, 14, 2, 200000, 1, 100000 ] ], [ [ 0, 2, 2, 200000 ] ], [ [ 0, 0, 2, 200000 ] ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ $originalRow ] ] ) );
		$actual = requestCpuWindows( $reports, $reqPage, $now );
		check( $actual['windows'] === [ $originalRow ] && count( $actual['route_source_order'] ) === 2,
			'original route label and source partition' );
		foreach ( [
			array_replace( $originalRow, [ 9 => array_slice( $originalRow[9], 0, 2 ) ] ),
			array_replace( $originalRow, [ 9 => [ $originalRow[9][0], $originalRow[9][1], [ [ 0, 0, 2, 199999 ] ] ] ] ),
			array_replace( $originalRow, [ 9 => [ $originalRow[9][0], $originalRow[9][1], [ [ 0, 2, 2, 200000 ] ] ] ] )
		] as $bad ) {
			$writeReq( array_replace( $req, [ 'windows' => [ $bad ] ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'inconsistent original route partition refused' );
		}
		$accountRow = $detailRow;
		$accountRow[9][] = [ [ 0, 1, 2, 200000 ] ];
		$accountRow[] = [ 'observed', [ 120, 2, 0, 0 ], 1, [ [ 0, 1, 100000 ] ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ $accountRow ] ] ) );
		$actual = requestCpuWindows( $reports, $reqPage, $now );
		check( $actual['windows'] === [ $accountRow ] && $actual['attribution'] === 'not_established' &&
			$actual['notification_policy'] === 'unchanged', 'technical API positive subset only' );
		foreach ( [
			[ 'observed', [ 120, 2, 0, 0 ], 0, [ [ 0, 3, 100000 ] ] ],
			[ 'observed', [ 120, 2, 0, 0 ], 0, [ [ 0, 1, 200001 ] ] ],
			[ 'observed', [ 120, 2, 0, 0 ], 2, [ [ 0, 1, 100000 ] ] ],
			[ 'observed', [ 120, 2, 1, 0 ], 0, [ [ 0, 1, 100000 ] ] ],
			[ 'observed', [ 120, 2, 0, 0 ], 0, [ [ 8, 1, 100000 ] ] ],
			[ 'invalid', [ 120, 2, 0, 1 ], 0, [ [ 0, 1, 100000 ] ] ],
			[ 'absent', null, 0, [ [ 0, 1, 100000 ] ] ],
			[ 'unavailable', [ 'secret-request-id' ], 0, [] ]
		] as $bad ) {
			$writeReq( array_replace( $req, [ 'windows' => [ array_replace( $accountRow, [ 10 => $bad ] ) ] ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'inconsistent technical marker subset refused' );
		}
		foreach ( [ [ 'empty', [ 0, 0, 0, 0 ], 0, [] ], [ 'absent', null, 0, [] ],
			[ 'unavailable', null, 0, [] ], [ 'invalid', [ 120, 2, 0, 1 ], 0, [] ] ] as $unknown ) {
			$expected = array_replace( $accountRow, [ 10 => $unknown ] );
			$writeReq( array_replace( $req, [ 'windows' => [ $expected ] ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['windows'] === [ $expected ], 'unknown technical marker evidence retained' );
		}
		$authRow = array_replace( $reqRow, [ 8 => [ [ 0, 2, 200000, 0, 0, 0, 0 ] ] ] );
		$authRow[] = [ [ [ 0, 3, 2, 200000, 1, 100000 ] ], [ [ 0, 2, 2, 200000 ] ], [ [ 0, 0, 2, 200000 ] ] ];
		$authRow[] = [ 'unavailable', null, 0, [] ];
		$authRow[] = [ [ 0, 0, 0, 1, 1, 100000, 0, 0 ], [ 0, 1, 1, 0, 1, 100000, 1, 100000 ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ array_slice( $authRow, 0, 11 ), $authRow ] ] ) );
		check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'auth rows still obey nonoverlapping windows' );
		$writeReq( array_replace( $req, [ 'windows' => [ $authRow ] ] ) );
		$actual = requestCpuWindows( $reports, $reqPage, $now );
		check( $actual['windows'] === [ $authRow ] && count( $actual['auth_kind_order'] ) === 4 &&
			count( $actual['auth_method_order'] ) === 3 && $actual['notification_policy'] === 'unchanged',
			'optional authentication-route subset exposed' );
		foreach ( [
			[], [ $authRow[11][0], $authRow[11][0] ], array_reverse( $authRow[11] ),
			[ [ 0, 0, 0, 1, 3, 200000, 0, 0 ] ], [ [ 0, 0, 0, 1, 1, 200001, 0, 0 ] ],
			[ [ 0, 4, 0, 1, 1, 100000, 0, 0 ] ], [ [ 0, 0, 3, 1, 1, 100000, 0, 0 ] ],
			[ [ 0, 0, 0, 2, 1, 100000, 0, 0 ] ], [ [ 0, 0, 0, 1, 1, 100000, 0, 1 ] ],
			[ [ 0, 0, 0, 1, 2, 200000, 2, 100000 ] ],
			[ [ 2, 0, 0, 1, 1, 100000, 0, 0 ] ], [ [ 0, 'private-title', 0, 1, 1, 100000, 0, 0 ] ]
		] as $bad ) {
			$writeReq( array_replace( $req, [ 'windows' => [ array_replace( $authRow, [ 11 => $bad ] ) ] ] ) );
			check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'inconsistent authentication subset refused' );
		}
		$wrongSource = $authRow;
		$wrongSource[9][2] = [ [ 0, 1, 2, 200000 ] ];
		$writeReq( array_replace( $req, [ 'windows' => [ $wrongSource ] ] ) );
		check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'authentication subset requires original route evidence' );
		$writeReq( $req );
		if ( $reqPage === 1 && $reqEnd + 721 < $day + 86400 ) {
			check( requestCpuWindows( $reports, 1, $reqEnd + 721 )['status'] === 'stale', 'request CPU freshness' );
		}
		chmod( $reqPath, 0644 );
		check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'nonprivate request CPU report refused' );
		unlink( $reqPath );
		symlink( $root . '/private.php', $reqPath );
		check( requestCpuWindows( $reports, $reqPage, $now )['status'] === 'unavailable', 'linked request CPU report refused' );

		chmod( $incidentPath, 0644 );
		check( incidentWindows( $reports, 2, $now )['status'] === 'unavailable', 'nonprivate incident report refused' );
		unlink( $incidentPath );
		symlink( $root . '/private.php', $incidentPath );
		check( incidentWindows( $reports, 2, $now )['status'] === 'unavailable', 'incident symlink refused' );

	} finally {
		$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ),
			\RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $iterator as $entry ) {
			if ( $entry->isDir() && !$entry->isLink() ) {
				rmdir( $entry->getPathname() );
			} else {
				unlink( $entry->getPathname() );
			}
		}
		rmdir( $root );
	}
}
checkTaskFixtures();
$submit = $message( 'tools/call', [ 'name' => 'wikidebates_submit', 'arguments' => [ 'task' => 'shell', 'wiki' => 'fr' ] ] );
check( $send( null, $submit, '/mcp', 'POST', $headers )->getStatusCode() === 401, 'anonymous submit denied' );
check( $send( $sign( [ 'scope' => 'other' ] ), $submit, '/mcp', 'POST', $headers )->getStatusCode() === 403, 'submit scope enforced' );
$invalidJob = $send( $sign(), $submit, '/mcp', 'POST', $headers );
check( $invalidJob->getStatusCode() === 200 && str_contains( (string)$invalidJob->getBody(), 'invalid_request' ), 'unregistered task rejected through SDK' );
$badProcess = $message( 'tools/call', [ 'name' => 'wikidebates_process', 'arguments' => [ 'action' => 'status', 'id' => '../config.php' ] ] );
check( $send( $sign( [ 'sub' => 'auth0|other' ] ), $badProcess, '/mcp', 'POST', $headers )->getStatusCode() === 401, 'wrong principal cannot query jobs' );
check( str_contains( (string)$send( $sign(), $badProcess, '/mcp', 'POST', $headers )->getBody(), 'invalid_request' ), 'invalid process ID rejected through SDK' );
check( count( discoverJobs() ) === 7 && !str_contains( json_encode( discoverJobs() ), 'maintenance/' ) &&
	!str_contains( json_encode( discoverJobs() ), 'maintenance_jobs.py' ), 'maintenance catalog lists capabilities not executable paths' );
$censusEntry = array_column( discoverJobs(), null, 'task' )['redundant_title_census'];
check( $censusEntry['wiki_mutation'] === false && $censusEntry['title_required'] === false &&
	$censusEntry['parameters']['after']['maximum'] === 4294967295 &&
	$censusEntry['parameters']['limit']['maximum'] === 1000, 'Census advertises only bounded numeric parameters' );
check( \Wikidebates\Mcp\jobParametersValid( 'redundant_title_census', 'fr', '', 0, 1000 ) &&
	!\Wikidebates\Mcp\jobParametersValid( 'redundant_title_census', 'fr', '', '0', 1000 ) &&
	!\Wikidebates\Mcp\jobParametersValid( 'redundant_title_census', 'fr', '', 0, 1001 ) &&
	!\Wikidebates\Mcp\jobParametersValid( 'python_runtime', 'fr', '', 0, 1 ) &&
	!\Wikidebates\Mcp\jobParametersValid( 'cache_queue_summary', 'fr', '', 0, 1 ), 'Census bounds and non-census isolation' );
foreach ( [
	[ 'task' => 'redundant_title_census', 'wiki' => 'fr' ],
	[ 'task' => 'redundant_title_census', 'wiki' => 'fr', 'after' => 0 ],
	[ 'task' => 'python_runtime', 'wiki' => 'en', 'after' => 0, 'limit' => 1 ],
	[ 'task' => 'redundant_title_census', 'wiki' => 'fr', 'title' => '--write', 'after' => 0, 'limit' => 1 ],
] as $badCensusArgs ) {
	$badCensus = $message( 'tools/call', [ 'name' => 'wikidebates_submit', 'arguments' => $badCensusArgs ] );
	$badCensusResponse = $send( $sign(), $badCensus, '/mcp', 'POST', $headers );
	check( $badCensusResponse->getStatusCode() === 200 &&
		str_contains( (string)$badCensusResponse->getBody(), 'invalid_request' ), 'SDK refuses invalid census or mixed task parameters' );
}
$pythonTask = array_column( discoverJobs(), null, 'task' )['python_runtime'];
check( $pythonTask['execution'] === 'queued_python' && $pythonTask['wiki_mutation'] === false &&
	$pythonTask['title_required'] === false, 'fixed Python runtime capability' );

$fsCall = $message( 'tools/call', [ 'name' => 'wikidebates_filesystem', 'arguments' => [
	'action' => 'stat', 'scope' => 'farm', 'path' => 'LocalSettings.php' ] ] );
check( $send( null, $fsCall, '/mcp', 'POST', $headers )->getStatusCode() === 401, 'anonymous filesystem denied' );
check( $send( $sign( [ 'scope' => 'other' ] ), $fsCall, '/mcp', 'POST', $headers )->getStatusCode() === 403, 'filesystem scope enforced' );
check( str_contains( (string)$send( $sign(), $fsCall, '/mcp', 'POST', $headers )->getBody(), 'invalid_request' ), 'private settings refused through SDK' );
function checkFilesystemFixtures(): void {
	$fixture = __DIR__ . '/filesystem-test-' . bin2hex( random_bytes( 8 ) );
	mkdir( $fixture, 0700 );
	try {
		$core = $fixture . '/extensions/Wikidebates';
		mkdir( $core . '/src', 0700, true );
		mkdir( $core . '/.git', 0700 );
		mkdir( $fixture . '/maintenance', 0700 );
		file_put_contents( $core . '/.git/HEAD', str_repeat( 'a', 40 ) );
		$body = '<?php /* private fixture content */';
		file_put_contents( $core . '/src/Example.php', $body );
		file_put_contents( $core . '/src/credentials.json', 'private-marker' );
		file_put_contents( $fixture . '/LocalSettings.php', 'private-marker' );
		file_put_contents( $core . '/src/huge.php', str_repeat( 'x', SOURCE_HASH_LIMIT + 1 ) );
		file_put_contents( $core . '/src/.env', 'private-marker' );
		symlink( $fixture . '/LocalSettings.php', $core . '/src/Linked.php' );
		link( $fixture . '/LocalSettings.php', $core . '/src/Hard.php' );
		symlink( $fixture . '/maintenance', $core . '/src/linked-directory' );
		$r = exploreSource( 'stat', 'core', 'src/Example.php', 1, $fixture );
		check( $r['status'] === 'observed' && $r['installed_head'] === str_repeat( 'a', 40 ) &&
			$r['entry']['git_blob_sha1'] === sha1( 'blob ' . strlen( $body ) . "\0" . $body ) &&
			!str_contains( json_encode( $r ), 'private fixture content' ), 'bounded source fingerprint without content' );
		$list = exploreSource( 'list', 'core', 'src', 1, $fixture );
		check( array_column( $list['entries'], 'name' ) === [ 'Example.php', 'huge.php' ], 'source list excludes links, hardlinks, credentials and hidden files' );
		check( exploreSource( 'stat', 'core', 'src/huge.php', 1, $fixture )['entry']['git_blob_sha1'] === null, 'oversize source not hashed' );
		foreach ( [ '../LocalSettings.php', 'src/../LocalSettings.php', '/etc/passwd', 'src/.env',
			'src//Example.php', 'src/credentials.json', 'src/%2e%2e', '.git/HEAD', 'src\\Example.php' ] as $path ) {
			check( exploreSource( 'stat', 'core', $path, 1, $fixture )['status'] === 'invalid_request', 'invalid source path refused' );
		}
		foreach ( [ 'src/Linked.php', 'src/Hard.php', 'src/linked-directory' ] as $path ) {
			check( exploreSource( 'stat', 'core', $path, 1, $fixture )['status'] === 'unavailable', 'linked source refused' );
		}
		check( exploreSource( 'stat', 'farm', 'LocalSettings.php', 1, $fixture )['status'] === 'invalid_request', 'farm root settings not exposed' );
		check( exploreSource( 'stat', 'core', 'src/Example.php', 2, $fixture )['status'] === 'invalid_request', 'stat rejects pagination' );
		check( exploreSource( 'list', 'core', 'src', 41, $fixture )['status'] === 'invalid_request', 'pagination limit' );
		for ( $i = 0; $i < 51; $i++ ) { file_put_contents( $core . '/src/F' . str_pad( (string)$i, 3, '0', STR_PAD_LEFT ) . '.php', '' ); }
		$first = exploreSource( 'list', 'core', 'src', 1, $fixture );
		$second = exploreSource( 'list', 'core', 'src', 2, $fixture );
		check( $first['total'] === 53 && count( $first['entries'] ) === 50 && $first['more'] &&
			count( $second['entries'] ) === 3 && !$second['more'], 'bounded sorted source pagination' );
	} finally {
		$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $fixture, \FilesystemIterator::SKIP_DOTS ),
			\RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $iterator as $item ) {
			if ( $item->isDir() && !$item->isLink() ) { rmdir( $item->getPathname() ); }
			else { unlink( $item->getPathname() ); }
		}
		rmdir( $fixture );
	}
}
checkFilesystemFixtures();

if ( in_array( '--production', $_SERVER['argv'], true ) ) {
	$installed = installationStatus();
	check( $installed['farm_head'] !== null && $installed['core_head'] !== null &&
		$installed['mediawiki'] !== null && str_starts_with( $installed['php'], '8.4.' ),
		'production fixed diagnostics' );
	echo 'INSTALLATION_STATUS=', json_encode( $installed ), PHP_EOL;
}

/** Exercise the real transport, validated JWT, scope policy and dispatcher with no external GitHub calls. */
function checkGithubIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, true );
	$calls = [];
	$entries = [];
	$failAudit = false;
	$failEnd = false;
	$create = static function ( string $name, string $description, bool $private, bool $autoInit ) use ( &$calls ): array {
		$calls[] = [ $name, $description, $private, $autoInit ];
		return [ 'status' => 'created', 'id' => 123, 'token_revoked' => true, 'raw' => 'never-emit' ];
	};
	$audit = static function ( array $entry ) use ( &$entries, &$failAudit, &$failEnd ): void {
		if ( $failAudit || ( $failEnd && $entry['event'] === 'finished' ) ) {
			throw new RuntimeException( 'fixture audit failure' );
		}
		$entries[] = $entry;
	};
	$inspectionCalls = [];
	$inspect = static function ( string $name, bool $rules, bool $protection = false ) use ( &$inspectionCalls ): array {
		$inspectionCalls[] = [ $name, $rules, $protection ];
		return [ 'status' => 'observed' ];
	};
	$receipt = static function ( string $id, string $principal, string $operation = 'repository.create' ) use ( &$entries ): array {
		if ( $operation === 'workflow.dispatch' ) {
			$matches = array_values( array_filter( $entries, static fn ( $entry ) =>
				$entry['operation'] === $operation && $entry['id'] === $id && $entry['principal_sha256'] === $principal ) );
			return [ 'status' => count( $matches ) === 0 ? 'not_found' : ( count( $matches ) === 1 ? 'started_only' : 'completed' ),
				'operation_id' => $id, 'operation' => $operation ];
		}
		return [ 'status' => 'completed', 'operation_id' => $id, 'operation' => $operation ];
	};
	$settingsCalls = [];
	$apply = static function ( string $name, int $id, array $expected, array $desired ) use ( &$settingsCalls ): array {
		$settingsCalls[] = [ $name, $id, $expected, $desired ];
		return [ 'status' => 'updated', 'patch_attempted' => true, 'before' => $expected,
			'after' => $desired, 'token_revoked' => true, 'raw' => 'never-emit' ];
	};
	$protectionCalls = [];
	$protectMinerva = static function ( string $head ) use ( &$protectionCalls ): array {
		$protectionCalls[] = $head;
		return [ 'status' => 'created', 'write_attempted' => true, 'ruleset_id' => 999,
			'token_revoked' => true, 'raw' => 'never-emit' ];
	};
	$dispatchCalls = [];
	$dispatch = static function ( array $target ) use ( &$dispatchCalls ): array {
		$dispatchCalls[] = $target;
		return [ 'status' => 'dispatched', 'dispatch_attempted' => true, 'run_id' => 999,
			'token_revoked' => true, 'raw' => 'never-emit' ];
	};
	$workflowLock = static fn ( Closure $apply ): array => $apply();
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $path = '/mcp',
		string $method = 'POST' ) use ( $validator, $status, $create, $audit, $inspect, $receipt, $apply, $protectMinerva, $dispatch, $workflowLock ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) {
			$headers['Authorization'] = 'Bearer ' . $token;
		}
		return serve( new ServerRequest( $method, 'https://' . HOST . $path, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, $create, $audit, $inspect, $receipt, $apply, WDIA_DIRECTORY, $protectMinerva, githubWorkflowDispatch: $dispatch, githubWorkflowLock: $workflowLock );
	};
	$read = $sign();
	$write = $sign( [ 'scope' => SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE ] );
	$rpc = static fn ( array $parameters, string $operation = 'repository.create' ): array =>
		$message( 'tools/call', [ 'name' => GITHUB_EXECUTE, 'arguments' => [
			'operation' => $operation, 'parameters' => (object)$parameters,
		] ] );
	$listing = $message( 'tools/list' );
	check( !str_contains( (string)$send( $config, $write, $listing )->getBody(), GITHUB_EXECUTE ), 'GitHub writes hidden by default' );
	check( str_contains( (string)$send( $enabled, $read, $listing )->getBody(), GITHUB_EXECUTE ), 'enabled generic GitHub tool discoverable' );
	$metadata = $send( $enabled, null, [], METADATA_PATH, 'GET' );
	check( in_array( GitHubRepositoryCreation::WRITE_SCOPE,
		json_decode( (string)$metadata->getBody(), true )['scopes_supported'], true ), 'enabled metadata advertises write scope' );
	$discovery = $message( 'tools/call', [ 'name' => GITHUB_DISCOVER, 'arguments' => new \stdClass() ] );
	check( str_contains( (string)$send( $enabled, $read, $discovery )->getBody(), 'repository.create' ), 'read-only discovery' );
	// Assert the actual JSON-RPC wire descriptors, not merely tool names in a response.
	$wire = json_decode( (string)$send( $enabled, $read, $listing )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	$tools = array_column( $wire['result']['tools'], null, 'name' );
	$expectedNames = [ 'wikidebates_installation_status', 'wikidebates_discover', 'wikidebates_execute',
		'wikidebates_submit', 'wikidebates_process', 'wikidebates_filesystem', GITHUB_DISCOVER, GITHUB_EXECUTE, GITHUB_INSPECT ];
	check( count( $tools ) === count( $expectedNames ) && array_diff( $expectedNames, array_keys( $tools ) ) === [] &&
		!isset( $wire['result']['nextCursor'] ), 'all nine tools visible with diagnostic token alone' );
	foreach ( $tools as $name => $tool ) {
		$expectedScopes = $name === GITHUB_EXECUTE ? [ SCOPE, GitHubRepositoryCreation::WRITE_SCOPE ] : [ SCOPE ];
		$schemes = [ [ 'type' => 'oauth2', 'scopes' => $expectedScopes ] ];
		check( ( $tool['securitySchemes'] ?? null ) === $schemes &&
			( $tool['_meta']['securitySchemes'] ?? null ) === $schemes,
			'root and compatibility OAuth metadata: ' . $name );
	}
	check( $tools[GITHUB_EXECUTE]['annotations']['readOnlyHint'] === false &&
		$tools[GITHUB_DISCOVER]['annotations']['readOnlyHint'] === true, 'write classification preserved' );
	$challenge = $send( $enabled, null, $listing );
	check( $challenge->getStatusCode() === 401 &&
		str_contains( $challenge->getHeaderLine( 'WWW-Authenticate' ), GitHubRepositoryCreation::WRITE_SCOPE ) &&
		str_contains( $challenge->getHeaderLine( 'WWW-Authenticate' ), SCOPE ), 'initial OAuth challenge announces both scopes' );
	$installation = $message( 'tools/call', [ 'name' => 'wikidebates_installation_status', 'arguments' => new \stdClass() ] );
	foreach ( [ [ $read, false ], [ $write, true ] ] as [ $token, $granted ] ) {
		$wire = json_decode( (string)$send( $enabled, $token, $installation )->getBody(), true, flags: JSON_THROW_ON_ERROR );
		$actual = $wire['result']['structuredContent']['authorization'];
		check( $actual === [ 'server_version' => SERVER_VERSION, 'github_catalog_enabled' => true,
			'diagnostics_read_granted' => true, 'github_repository_create_granted' => $granted,
			'github_repository_settings_enabled' => false, 'github_repository_settings_granted' => false,
			'github_minerva_protection_enabled' => false,
			'administration_read_enabled' => false, 'administration_pair_enabled' => false, 'administration_read_granted' => false,
			'github_workflow_dispatch_enabled' => false, 'github_workflow_dispatch_granted' => false,
			'wikidebia_enabled' => false, 'wikidebia_granted' => false ],
			'validated scope observation without revealing credentials' );
	}
	$authorize = $message( 'tools/call', [ 'name' => GITHUB_DISCOVER, 'arguments' => [ 'check_authorization' => true ] ] );
	$wire = json_decode( (string)$send( $enabled, $read, $authorize )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	$error = $wire['result'];
	check( $error['isError'] === true &&
		str_contains( $error['_meta']['mcp/www_authenticate'][0], 'error="insufficient_scope"' ) &&
		str_contains( $error['_meta']['mcp/www_authenticate'][0], SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE ),
		'non-mutating tool challenge requests both OAuth scopes' );
	$wire = json_decode( (string)$send( $enabled, $write, $authorize )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	check( $wire['result']['structuredContent']['authorization']['github_repository_create_granted'] === true &&
		$wire['result']['isError'] === false, 'authorized discovery needs no further consent' );
	check( $calls === [] && $entries === [], 'scope inspection and challenge never create or audit a repository' );
	$inspection = static fn ( string $operation, array $parameters ): array =>
		$message( 'tools/call', [ 'name' => GITHUB_INSPECT, 'arguments' => [
			'operation' => $operation, 'parameters' => (object)$parameters,
		] ] );
	$readRepo = $inspection( 'repository.inspect', [ 'name' => 'fixture-repo', 'rules' => true ] );
	check( $send( $enabled, null, $readRepo )->getStatusCode() === 401, 'inspection anonymous refused' );
	check( $send( $enabled, $sign( [ 'scope' => 'other' ] ), $readRepo )->getStatusCode() === 403, 'inspection scope required' );
	check( str_contains( (string)$send( $enabled, $read, $readRepo )->getBody(), 'observed' ) &&
		$inspectionCalls === [ [ 'fixture-repo', true, false ] ], 'diagnostics grant sufficient for metadata inspection' );
	check( str_contains( (string)$send( $enabled, $read, $inspection( 'repository.inspect',
		[ 'name' => '../escape' ] ) )->getBody(), 'invalid_request' ) &&
		count( $inspectionCalls ) === 1, 'invalid repo never inspected' );
	$protection = $inspection( 'repository.protection', [ 'name' => 'fixture-repo' ] );
	check( $send( $enabled, null, $protection )->getStatusCode() === 401, 'protection anonymous denied' );
	check( str_contains( (string)$send( $enabled, $read, $protection )->getBody(), 'observed' ) &&
		$inspectionCalls[1] === [ 'fixture-repo', true, true ], 'read-only protection dispatched' );
	check( str_contains( (string)$send( $enabled, $read, $inspection( 'repository.protection',
		[ 'name' => 'fixture-repo', 'branch' => 'other' ] ) )->getBody(), 'invalid_request' ) &&
		count( $inspectionCalls ) === 2, 'arbitrary protection arguments refused' );
	$receiptCall = $inspection( 'operation.receipt', [ 'operation_id' => str_repeat( 'a', 32 ) ] );
	check( str_contains( (string)$send( $enabled, $read, $receiptCall )->getBody(), 'denied' ),
		'diagnostics-only grant cannot read GitHub write receipts' );
	check( str_contains( (string)$send( $enabled, $write, $receiptCall )->getBody(), 'completed' ),
		'authorized principal can read receipt' );
	check( $calls === [] && $entries === [], 'inspection never invokes repository creation or writes audit' );
	$call = $rpc( [ 'name' => 'fixture-repo' ] );
	$denied = $send( $enabled, $read, $call );
	check( $denied->getStatusCode() === 403 && str_contains( $denied->getHeaderLine( 'WWW-Authenticate' ),
		GitHubRepositoryCreation::WRITE_SCOPE ), 'diagnostic scope cannot create; HTTP step-up challenge preserved' );
	check( $send( $enabled, $sign( [ 'permissions' => [ SCOPE, GitHubRepositoryCreation::WRITE_SCOPE ] ] ), $call )->getStatusCode() === 403,
		'assigned permissions alone never replace the actual OAuth scope' );
	check( $send( $enabled, null, $call )->getStatusCode() === 401, 'anonymous creation refused' );
	check( $send( $enabled, $sign( [ 'scope' => GitHubRepositoryCreation::WRITE_SCOPE ] ), $call )->getStatusCode() === 403, 'write scope alone insufficient' );
	check( $send( $enabled, $sign( [ 'scope' => SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE,
		'sub' => 'auth0|other' ] ), $call )->getStatusCode() === 401, 'wrong principal refused' );
	check( $send( $enabled, $sign( [ 'scope' => SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE,
		'client_id' => 'other-client' ] ), $call )->getStatusCode() === 401, 'wrong client refused' );
	$send( $config, $write, $call );
	$send( $enabled, $read, [ $call ] );
	$notification = $call;
	unset( $notification['id'] );
	$send( $enabled, $read, $notification );
	foreach ( [
		$rpc( [ 'name' => '../escape' ] ),
		$rpc( [ 'name' => 'fixture-repo', 'organization' => 'other' ] ),
		$rpc( [ 'name' => 'fixture-repo', 'private' => 'false' ] ),
		$rpc( [ 'name' => 'fixture-repo', 'description' => null ] ),
		$rpc( [ 'name' => 'fixture-repo' ], 'repository.delete' ),
	] as $invalid ) {
		$send( $enabled, $write, $invalid );
	}
	check( $calls === [] && $entries === [], 'disabled, unauthorized and invalid requests never mutate or journal' );
	$failAudit = true;
	$failed = $send( $enabled, $write, $call );
	check( str_contains( (string)$failed->getBody(), 'audit_unavailable' ) && $calls === [], 'audit precondition fails closed' );
	$failAudit = false;
	$good = $send( $enabled, $write, $call );
	$body = (string)$good->getBody();
	check( $good->getStatusCode() === 200 && str_contains( $body, 'created' ) && !str_contains( $body, 'never-emit' ) &&
		$calls === [ [ 'fixture-repo', '', true, false ] ], 'authorized tool executes exactly one private creation' );
	check( count( $entries ) === 2 && $entries[0]['event'] === 'started' && $entries[1]['event'] === 'finished' &&
		$entries[0]['id'] === $entries[1]['id'] && $entries[1]['outcome'] === 'created', 'correlated start and completion audit' );
	$failEnd = true;
	$endFailure = (string)$send( $enabled, $write, $rpc( [ 'name' => 'second-fixture' ] ) )->getBody();
	check( str_contains( $endFailure, 'created' ) && str_contains( $endFailure, 'audit_completed' ) &&
		count( $calls ) === 2, 'journal completion failure preserves result without retry' );

	// Settings activation and authorization are independent of repository creation.
	$settingsConfig = new Config( $config->issuer, $config->subjectSha256, $config->client, true, [ 123 => 'fixture-repo' ] );
	$allScopes = SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE . ' ' . GitHubRepositoryCreation::SETTINGS_SCOPE;
	$settingsToken = $sign( [ 'scope' => $allScopes ] );
	$settingsOnly = $sign( [ 'scope' => SCOPE . ' ' . GitHubRepositoryCreation::SETTINGS_SCOPE ] );
	$expected = [ 'allow_merge_commit' => true, 'allow_squash_merge' => true, 'allow_rebase_merge' => false ];
	$desired = [ 'allow_merge_commit' => false, 'allow_squash_merge' => true, 'allow_rebase_merge' => false ];
	$change = [ 'name' => 'fixture-repo', 'repository_id' => 123, 'expected' => $expected, 'desired' => $desired ];
	$settingsRpc = static fn ( array $params ): array => $rpc( $params, 'repository.merge_methods.set' );
	$entries = [];
	$failEnd = false;
	check( !str_contains( (string)$send( $enabled, $settingsToken, $listing )->getBody(), '"repository.merge_methods.set"' ) &&
		!in_array( GitHubRepositoryCreation::SETTINGS_SCOPE,
			json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true )['scopes_supported'], true ),
		'settings write hidden and scope not advertised without private targets' );
	$metadata = json_decode( (string)$send( $settingsConfig, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $metadata['scopes_supported'] === [ SCOPE, GitHubRepositoryCreation::WRITE_SCOPE, GitHubRepositoryCreation::SETTINGS_SCOPE ],
		'settings scope advertised only with explicitly enabled targets' );
	$settingsListing = json_decode( (string)$send( $settingsConfig, $read, $listing )->getBody(), true );
	$settingsTools = array_column( $settingsListing['result']['tools'], null, 'name' );
	$settingsSchemes = [ [ 'type' => 'oauth2',
		'scopes' => [ SCOPE, GitHubRepositoryCreation::WRITE_SCOPE, GitHubRepositoryCreation::SETTINGS_SCOPE ] ] ];
	check( $settingsTools[GITHUB_EXECUTE]['securitySchemes'] === $settingsSchemes &&
		$settingsTools[GITHUB_EXECUTE]['_meta']['securitySchemes'] === $settingsSchemes,
		'enabled write descriptor advertises all supported write scopes in both locations' );
	$plain = json_decode( (string)$send( $settingsConfig, $write, $discovery )->getBody(), true )['result'];
	check( $plain['isError'] === false && $plain['structuredContent']['authorization']['github_repository_settings_granted'] === false,
		'ordinary discovery never forces step-up' );
	$legacyCheck = json_decode( (string)$send( $settingsConfig, $write, $authorize )->getBody(), true )['result'];
	check( $legacyCheck['isError'] === true &&
		str_contains( $legacyCheck['_meta']['mcp/www_authenticate'][0], 'scope="' . $allScopes . '"' ),
		'legacy boolean authorization check requests all enabled scopes' );
	$allGranted = json_decode( (string)$send( $settingsConfig, $settingsToken, $authorize )->getBody(), true )['result'];
	check( $allGranted['isError'] === false, 'all enabled scopes already granted' );
	$creationOnly = $message( 'tools/call', [ 'name' => GITHUB_DISCOVER, 'arguments' => [
		'check_authorization' => true, 'authorization_operation' => 'repository.create',
	] ] );
	$creationCheck = json_decode( (string)$send( $settingsConfig, $write, $creationOnly )->getBody(), true )['result'];
	check( $creationCheck['isError'] === false &&
		$creationCheck['structuredContent']['authorization']['github_repository_settings_granted'] === false,
		'explicit creation check still needs only the creation scope' );
	check( $settingsCalls === [] && $entries === [], 'all authorization checks are non-mutating' );
	$authorizeSettings = $message( 'tools/call', [ 'name' => GITHUB_DISCOVER, 'arguments' => [
		'check_authorization' => true, 'authorization_operation' => 'repository.merge_methods.set',
	] ] );
	$error = json_decode( (string)$send( $settingsConfig, $write, $authorizeSettings )->getBody(), true )['result'];
	check( $error['isError'] === true && str_contains( $error['_meta']['mcp/www_authenticate'][0], $allScopes ),
		'settings step-up requests dedicated scope without changing the existing creation scope' );
	$good = json_decode( (string)$send( $settingsConfig, $settingsToken, $authorizeSettings )->getBody(), true )['result'];
	check( $good['structuredContent']['authorization']['github_repository_settings_granted'] === true &&
		$good['structuredContent']['authorization']['github_repository_settings_enabled'] === true &&
		isset( $good['structuredContent']['operations']['repository.merge_methods.set'] ), 'settings discovery and authorization' );
	check( $send( $settingsConfig, null, $settingsRpc( $change ) )->getStatusCode() === 401 &&
		$send( $settingsConfig, $settingsOnly, $settingsRpc( $change ) )->getStatusCode() === 403,
		'settings preserves existing transport identity and creation scope gate' );
	check( str_contains( (string)$send( $settingsConfig, $write, $settingsRpc( $change ) )->getBody(), 'denied' ),
		'creation scope alone cannot change settings' );
	$send( $enabled, $settingsToken, $settingsRpc( $change ) );
	foreach ( [
		array_replace( $change, [ 'repository_id' => 124 ] ),
		array_replace( $change, [ 'name' => 'other-repo' ] ),
		$change + [ 'private' => false ],
		array_replace( $change, [ 'desired' => array_fill_keys( array_keys( $desired ), false ) ] ),
	] as $invalid ) {
		$send( $settingsConfig, $settingsToken, $settingsRpc( $invalid ) );
	}
	check( $settingsCalls === [] && $entries === [], 'disabled, unauthorized and invalid settings requests never invoke adapter or journal' );
	$failAudit = true;
	check( str_contains( (string)$send( $settingsConfig, $settingsToken, $settingsRpc( $change ) )->getBody(), 'audit_unavailable' ) &&
		$settingsCalls === [], 'settings refuses writes when audit unavailable' );
	$failAudit = false;
	$good = (string)$send( $settingsConfig, $settingsToken, $settingsRpc( $change ) )->getBody();
	check( str_contains( $good, 'updated' ) && !str_contains( $good, 'never-emit' ) &&
		$settingsCalls === [ [ 'fixture-repo', 123, $expected, $desired ] ] &&
		count( $entries ) === 2 && $entries[0]['event'] === 'started' && $entries[1]['event'] === 'finished' &&
		$entries[0]['id'] === $entries[1]['id'] && $entries[1]['outcome'] === 'updated' &&
		$entries[1]['before'] === $expected && $entries[1]['after'] === $desired, 'authorized settings write with correlated projected audit' );
	$settingsReceipt = $inspection( 'operation.settings_receipt', [ 'operation_id' => str_repeat( 'b', 32 ) ] );
	check( str_contains( (string)$send( $settingsConfig, $write, $settingsReceipt )->getBody(), 'denied' ) &&
		str_contains( (string)$send( $settingsConfig, $settingsToken, $settingsReceipt )->getBody(), 'repository.merge_methods.set' ),
		'settings receipt requires its own scope' );
	$failEnd = true;
	$body = json_decode( (string)$send( $settingsConfig, $settingsToken, $settingsRpc( $change ) )->getBody(), true )['result']['structuredContent'];
	check( $body['status'] === 'updated' && $body['audit_completed'] === false && count( $settingsCalls ) === 2,
		'settings completion audit failure preserves result without retry' );
	$failEnd = false;

	// Protection uses the already granted settings scope, plus a separate private feature switch and fixed ID.
	$minervaId = MinervaInitialProtection::REPOSITORY_ID;
	$minervaConfig = new Config( $config->issuer, $config->subjectSha256, $config->client, true,
		[ $minervaId => 'MinervaNeue' ], false, true );
	$disabledMinerva = new Config( $config->issuer, $config->subjectSha256, $config->client, true,
		[ $minervaId => 'MinervaNeue' ] );
	$wrongMinerva = new Config( $config->issuer, $config->subjectSha256, $config->client, true,
		[ $minervaId => 'other' ], false, true );
	$minervaHead = str_repeat( 'd', 40 );
	$protectRpc = static fn ( array $params ): array => $rpc( $params, 'repository.minerva_protection.create' );
	$entries = [];
	check( isset( githubOperationCatalog( $minervaConfig )['repository.minerva_protection.create'] ) &&
		!isset( githubOperationCatalog( $disabledMinerva )['repository.minerva_protection.create'] ) &&
		!isset( githubOperationCatalog( $wrongMinerva )['repository.minerva_protection.create'] ),
		'protection requires explicit feature switch and fixed approved repository' );
	check( githubScopes( $minervaConfig ) === githubScopes( $disabledMinerva ), 'no broader OAuth scope' );
	$send( $disabledMinerva, $settingsToken, $protectRpc( [ 'expected_main' => $minervaHead ] ) );
	$send( $wrongMinerva, $settingsToken, $protectRpc( [ 'expected_main' => $minervaHead ] ) );
	$send( $minervaConfig, $write, $protectRpc( [ 'expected_main' => $minervaHead ] ) );
	$send( $minervaConfig, $read, $protectRpc( [ 'expected_main' => $minervaHead ] ) );
	$send( $minervaConfig, $settingsToken, $protectRpc( [ 'expected_main' => 'main' ] ) );
	$send( $minervaConfig, $settingsToken, $protectRpc( [ 'expected_main' => $minervaHead, 'rules' => [] ] ) );
	check( $entries === [] && $protectionCalls === [], 'disabled, unauthorized and arbitrary protection input never writes' );
	$failAudit = true;
	check( str_contains( (string)$send( $minervaConfig, $settingsToken,
		$protectRpc( [ 'expected_main' => $minervaHead ] ) )->getBody(), 'audit_unavailable' ) &&
		$protectionCalls === [], 'protection cannot write without audit' );
	$failAudit = false;
	$body = json_decode( (string)$send( $minervaConfig, $settingsToken,
		$protectRpc( [ 'expected_main' => $minervaHead ] ) )->getBody(), true )['result']['structuredContent'];
	check( $body['status'] === 'created' && $body['ruleset_id'] === 999 && $body['audit_completed'] &&
		$protectionCalls === [ $minervaHead ] && count( $entries ) === 2 &&
		$entries[0]['event'] === 'started' && $entries[1]['event'] === 'finished' &&
		$entries[0]['id'] === $entries[1]['id'] && $entries[1]['outcome'] === 'created' &&
		!str_contains( json_encode( $body ), 'never-emit' ), 'authorized fixed protection and correlated audit' );
	$protectionReceipt = $inspection( 'operation.minerva_protection_receipt', [ 'operation_id' => $body['operation_id'] ] );
	check( str_contains( (string)$send( $minervaConfig, $write, $protectionReceipt )->getBody(), 'denied' ) &&
		str_contains( (string)$send( $minervaConfig, $settingsToken, $protectionReceipt )->getBody(),
			'repository.minerva_protection.create' ), 'protection receipt scope' );
	$failEnd = true;
	$body = json_decode( (string)$send( $minervaConfig, $settingsToken,
		$protectRpc( [ 'expected_main' => $minervaHead ] ) )->getBody(), true )['result']['structuredContent'];
	check( $body['status'] === 'created' && $body['audit_completed'] === false && count( $protectionCalls ) === 2,
		'protection audit completion failure preserves result without retry' );
	$failEnd = false;

	// Workflow dispatch has a separate scope, exact private target, durable replay key and no arbitrary input.
	$workflowTarget = [ 'name' => 'fixture-repo', 'repository_id' => 123, 'workflow_id' => 456,
		'filename' => 'audit.yml', 'head' => str_repeat( 'a', 40 ), 'workflow_blob' => str_repeat( 'b', 40 ),
		'allow_private' => false ];
	$workflowConfig = new Config( $config->issuer, $config->subjectSha256, $config->client, true,
		[], false, false, githubWorkflowDispatchTargets: [ 'audit' => $workflowTarget ] );
	$workflowToken = $sign( [ 'scope' => SCOPE . ' ' . GitHubRepositoryCreation::WRITE_SCOPE . ' ' . WorkflowDispatchPolicy::SCOPE ] );
	$request = [ 'target' => 'audit', 'request_id' => str_repeat( 'e', 32 ) ];
	$workflowRpc = static fn ( array $params ): array => $rpc( $params, 'workflow.dispatch' );
	$entries = [];
	check( isset( githubOperationCatalog( $workflowConfig )['workflow.dispatch'] ) &&
		!isset( githubOperationCatalog( $enabled )['workflow.dispatch'] ) &&
		in_array( WorkflowDispatchPolicy::SCOPE, githubScopes( $workflowConfig ), true ), 'workflow explicitly enabled' );
	$metadata = json_decode( (string)$send( $workflowConfig, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( in_array( WorkflowDispatchPolicy::SCOPE, $metadata['scopes_supported'], true ), 'workflow OAuth scope advertised' );
	$send( $enabled, $workflowToken, $workflowRpc( $request ) );
	$send( $workflowConfig, $write, $workflowRpc( $request ) );
	$send( $workflowConfig, $read, $workflowRpc( $request ) );
	$send( $workflowConfig, $workflowToken, $workflowRpc( $request + [ 'ref' => 'other' ] ) );
	$send( $workflowConfig, $workflowToken, $workflowRpc( array_replace( $request, [ 'target' => 'unknown' ] ) ) );
	$send( $workflowConfig, $workflowToken, $workflowRpc( array_replace( $request, [ 'request_id' => 'invalid' ] ) ) );
	check( $entries === [] && $dispatchCalls === [], 'unauthorized or arbitrary workflow call never executes' );
	$failAudit = true;
	check( str_contains( (string)$send( $workflowConfig, $workflowToken, $workflowRpc( $request ) )->getBody(),
		'audit_unavailable' ) && $dispatchCalls === [], 'workflow audit required before dispatch' );
	$failAudit = false;
	$body = json_decode( (string)$send( $workflowConfig, $workflowToken, $workflowRpc( $request ) )->getBody(), true )['result']['structuredContent'];
	check( $body['status'] === 'dispatched' && $body['run_id'] === 999 && $body['audit_completed'] &&
		$dispatchCalls === [ $workflowTarget ] && count( $entries ) === 2 &&
		$entries[0]['id'] === $request['request_id'] && $entries[1]['outcome'] === 'dispatched' &&
		!str_contains( json_encode( $body ), 'never-emit' ), 'approved workflow and correlated audit' );
	check( str_contains( (string)$send( $workflowConfig, $workflowToken, $workflowRpc( $request ) )->getBody(),
		'request_already_recorded' ) && count( $dispatchCalls ) === 1, 'same workflow request cannot replay' );
	$receiptCall = $inspection( 'operation.workflow_dispatch_receipt', [ 'operation_id' => $request['request_id'] ] );
	check( str_contains( (string)$send( $workflowConfig, $write, $receiptCall )->getBody(), 'denied' ) &&
		str_contains( (string)$send( $workflowConfig, $workflowToken, $receiptCall )->getBody(), 'completed' ),
		'workflow receipt requires dedicated scope' );
	$failEnd = true;
	$second = array_replace( $request, [ 'request_id' => str_repeat( 'f', 32 ) ] );
	$body = json_decode( (string)$send( $workflowConfig, $workflowToken, $workflowRpc( $second ) )->getBody(), true )['result']['structuredContent'];
	check( $body['status'] === 'dispatched' && $body['audit_completed'] === false && count( $dispatchCalls ) === 2,
		'completion failure preserves accepted workflow result' );
	check( str_contains( (string)$send( $workflowConfig, $workflowToken, $workflowRpc( $second ) )->getBody(),
		'request_already_recorded' ) && count( $dispatchCalls ) === 2, 'started-only receipt prevents replay' );
	$failEnd = false;

	$dir = __DIR__ . '/.github-audit-test-' . bin2hex( random_bytes( 8 ) );
	mkdir( $dir, 0700 );
	try {
		$path = $dir . '/github-operations.jsonl';
		touch( $path );
		chmod( $path, 0600 );
		appendGithubAudit( $dir, [ 'event' => 'fixture' ] );
		check( json_decode( file_get_contents( $path ), true ) === [ 'event' => 'fixture' ], 'private audit file appends JSON' );
		file_put_contents( $path, '' );
		$id = str_repeat( 'a', 32 );
		$row = [ 'id' => $id, 'principal_sha256' => $config->subjectSha256, 'operation' => 'repository.create',
			'repository' => 'wikidebates/fixture-repo', 'private' => true, 'auto_init' => true,
			'at' => '2026-12-09T21:39:05+00:00', 'secret' => 'never-emit' ];
		appendGithubAudit( $dir, $row + [ 'event' => 'started' ] );
		check( readGithubAuditReceipt( $dir, $id, $config->subjectSha256 )['status'] === 'started_only',
			'incomplete journal not falsely reported complete' );
		appendGithubAudit( $dir, $row + [ 'event' => 'finished', 'outcome' => 'created', 'token_revoked' => true ] );
		$receipt = readGithubAuditReceipt( $dir, $id, $config->subjectSha256 );
		check( $receipt['status'] === 'completed' && $receipt['outcome'] === 'created' && $receipt['token_revoked'] === true &&
			!str_contains( json_encode( $receipt ), 'never-emit' ) &&
			!str_contains( json_encode( $receipt ), $config->subjectSha256 ), 'matched projected audit receipt' );
		check( readGithubAuditReceipt( $dir, $id, str_repeat( 'b', 64 ) )['status'] === 'not_found',
			'other principal receipts unavailable' );
		appendGithubAudit( $dir, $row + [ 'event' => 'finished', 'outcome' => 'created' ] );
		check( readGithubAuditReceipt( $dir, $id, $config->subjectSha256 )['status'] === 'unavailable',
			'duplicate event refused' );
		file_put_contents( $path, '' );
		$id = str_repeat( 'c', 32 );
		$row = [ 'id' => $id, 'principal_sha256' => $config->subjectSha256,
			'operation' => 'repository.merge_methods.set', 'repository' => 'wikidebates/fixture-repo',
			'repository_id' => 123, 'expected' => $expected, 'desired' => $desired,
			'at' => '2026-12-09T21:40:00+00:00', 'secret' => 'never-emit' ];
		appendGithubAudit( $dir, $row + [ 'event' => 'started' ] );
		appendGithubAudit( $dir, $row + [ 'event' => 'finished', 'outcome' => 'updated',
			'before' => $expected, 'after' => $desired, 'patch_attempted' => true, 'token_revoked' => true ] );
		$receipt = readGithubAuditReceipt( $dir, $id, $config->subjectSha256, 'repository.merge_methods.set' );
		check( $receipt['status'] === 'completed' && $receipt['outcome'] === 'updated' &&
			$receipt['before'] === $expected && $receipt['after'] === $desired &&
			!str_contains( json_encode( $receipt ), 'never-emit' ) &&
			!str_contains( json_encode( $receipt ), $config->subjectSha256 ) &&
			readGithubAuditReceipt( $dir, $id, $config->subjectSha256 )['status'] === 'not_found' &&
			readGithubAuditReceipt( $dir, $id, str_repeat( 'd', 64 ), 'repository.merge_methods.set' )['status'] === 'not_found',
			'persisted settings receipt projects only the intended operation and principal' );
		file_put_contents( $path, '' );
		$id = str_repeat( 'e', 32 );
		$row = [ 'id' => $id, 'principal_sha256' => $config->subjectSha256,
			'operation' => 'repository.minerva_protection.create', 'repository' => MinervaInitialProtection::REPOSITORY,
			'repository_id' => MinervaInitialProtection::REPOSITORY_ID, 'expected_main' => $minervaHead,
			'at' => '2026-12-09T21:40:00+00:00', 'secret' => 'never-emit' ];
		appendGithubAudit( $dir, $row + [ 'event' => 'started' ] );
		appendGithubAudit( $dir, $row + [ 'event' => 'finished', 'outcome' => 'created',
			'ruleset_id' => 999, 'write_attempted' => true, 'token_revoked' => true ] );
		$receipt = readGithubAuditReceipt( $dir, $id, $config->subjectSha256, 'repository.minerva_protection.create' );
		check( $receipt['status'] === 'completed' && $receipt['ruleset_id'] === 999 &&
			$receipt['expected_main'] === $minervaHead && $receipt['write_attempted'] === true &&
			!str_contains( json_encode( $receipt ), 'never-emit' ) &&
			readGithubAuditReceipt( $dir, $id, $config->subjectSha256 )['status'] === 'not_found',
			'persisted fixed protection receipt is operation-bound' );
		$id = str_repeat( 'e', 32 );
		$row = [ 'id' => $id, 'operation' => 'workflow.dispatch', 'principal_sha256' => $config->subjectSha256,
			'repository' => 'wikidebates/fixture-repo', 'target' => 'audit', 'at' => '2026-12-09T21:40:00+00:00',
			'secret' => 'never-emit' ] + array_diff_key( $workflowTarget, [ 'name' => true ] );
		appendGithubAudit( $dir, $row + [ 'event' => 'started' ] );
		check( readGithubAuditReceipt( $dir, $id, $config->subjectSha256, 'workflow.dispatch' )['status'] === 'started_only',
			'persisted started workflow receipt' );
		appendGithubAudit( $dir, $row + [ 'event' => 'finished', 'outcome' => 'dispatched',
			'dispatch_attempted' => true, 'run_id' => 999, 'token_revoked' => true ] );
		$actual = readGithubAuditReceipt( $dir, $id, $config->subjectSha256, 'workflow.dispatch' );
		check( $actual['status'] === 'completed' && $actual['run_id'] === 999 && $actual['target'] === 'audit' &&
			!str_contains( json_encode( $actual ), 'never-emit' ) &&
			readGithubAuditReceipt( $dir, $id, str_repeat( 'b', 64 ), 'workflow.dispatch' )['status'] === 'not_found',
			'persisted workflow receipt is bounded and principal-bound' );
		unlink( $path );
		symlink( __FILE__, $path );
		try {
			appendGithubAudit( $dir, [ 'event' => 'forbidden' ] );
			throw new \LogicException( 'symlink audit accepted' );
		} catch ( RuntimeException ) {
			check( true, 'symlink audit refused' );
		}
	} finally {
		@unlink( $dir . '/github-operations.jsonl' );
		@rmdir( $dir );
	}
}

checkGithubIntegration( $config, $validator, $sign, $status, $message );

$receiptDir = __DIR__ . '/receipt-test-' . bin2hex( random_bytes( 8 ) );
mkdir( $receiptDir, 0700 );
try {
	$pendingFile = $receiptDir . '/pending.json';
	$a = str_repeat( 'a', 40 );
	$b = str_repeat( 'b', 40 );
	$runner = [ 'updateWikidebates.py' => str_repeat( 'c', 64 ) ];
	$pointer = [ 'kind' => 'static', 'folder' => $a . '-' . $b, 'runner' => $runner,
		'from' => $a, 'target' => $b ];
	$writePending = static function ( array $data ) use ( $pendingFile ): void {
		file_put_contents( $pendingFile, json_encode( $data, JSON_THROW_ON_ERROR ) );
		chmod( $pendingFile, 0600 );
	};
	check( pendingDeploymentState( $receiptDir )['status'] === 'not_observed', 'absent pending pointer not observed' );
	$writePending( $pointer );
	check( pendingDeploymentState( $receiptDir ) === [ 'status' => 'observed', 'kind' => 'static',
		'from_farm' => $a, 'target_farm' => $b ], 'project only static pending endpoints' );
	$writePending( $pointer + [ 'neutral' => str_repeat( 'd', 64 ) ] );
	check( pendingDeploymentState( $receiptDir )['status'] === 'observed', 'neutral static pointer accepted' );
	$reviewed = [ 'kind' => 'reviewed', 'folder' => $a . '-' . $b, 'runner' => $runner,
		'approval' => str_repeat( 'e', 64 ) ];
	$writePending( $reviewed );
	check( pendingDeploymentState( $receiptDir ) === [ 'status' => 'observed', 'kind' => 'reviewed',
		'from_farm' => $a, 'target_farm' => $b ], 'reviewed pending endpoints without approval or runner digests' );
	foreach ( [ $pointer + [ 'secret' => 'never-emit' ], array_replace( $pointer, [ 'target' => $a ] ),
		array_replace( $pointer, [ 'folder' => '../never-emit' ] ),
		array_replace( $pointer, [ 'runner' => [ 'invalid' => 'never-emit' ] ] ),
		$reviewed + [ 'from' => $a ], array_replace( $reviewed, [ 'approval' => 'never-emit' ] ),
	] as $badPointer ) {
		$writePending( $badPointer );
		check( pendingDeploymentState( $receiptDir ) === [ 'status' => 'unavailable', 'reason' => 'invalid_pointer' ],
			'malformed pending pointer rejected without raw data' );
	}
	$writePending( $pointer );
	chmod( $pendingFile, 0644 );
	check( pendingDeploymentState( $receiptDir )['status'] === 'unavailable', 'nonprivate pending pointer refused' );
	chmod( $pendingFile, 0600 );
	link( $pendingFile, $receiptDir . '/pending-hardlink' );
	check( pendingDeploymentState( $receiptDir )['status'] === 'unavailable', 'hardlinked pending pointer refused' );
	unlink( $receiptDir . '/pending-hardlink' );
	unlink( $pendingFile );
	symlink( __FILE__, $pendingFile );
	check( pendingDeploymentState( $receiptDir )['status'] === 'unavailable', 'symlink pending pointer refused' );
	unlink( $pendingFile );
	file_put_contents( $pendingFile, str_repeat( 'x', 65537 ) );
	chmod( $pendingFile, 0600 );
	check( pendingDeploymentState( $receiptDir )['status'] === 'unavailable', 'oversized pending pointer refused' );
	unlink( $pendingFile );
	$receiptFile = $receiptDir . '/status.json';
	$row = [ 'schema' => 1, 'request_sha' => str_repeat( 'a', 40 ), 'state' => 'succeeded',
		'reason' => 'complete', 'updated_at' => time(), 'target_farm' => str_repeat( 'b', 40 ),
		'farm_head' => str_repeat( 'b', 40 ), 'secret' => 'never-emit' ];
	check( deploymentReceipt( $receiptDir ) === null, 'absent deployment receipt unavailable' );
	$writeReceipt = static function ( array $row ) use ( $receiptFile ): void {
		file_put_contents( $receiptFile, json_encode( $row, JSON_THROW_ON_ERROR ) );
		chmod( $receiptFile, 0600 );
	};
	$writeReceipt( $row );
	$r = deploymentReceipt( $receiptDir );
	check( $r['state'] === 'succeeded' && $r['target_farm'] === str_repeat( 'b', 40 ) &&
		$r['reason'] === 'complete' && !str_contains( json_encode( $r ), 'never-emit' ),
		'deployment receipt scalar projection' );
	$logFile = $receiptDir . '/deployment-' . $row['request_sha'] . '.log';
	$writeReceipt( array_replace( $row, [ 'state' => 'blocked', 'reason' => 'updater_not_complete' ] ) );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['log_status'] === 'unavailable', 'missing deployment log unavailable' );
	file_put_contents( $logFile, "PRIVATE_LOGS=/private/never-emit\nUPDATE=AVAILABLE\nPREPARATION=COMPLETE\nSTOP: HTTP acceptance failed: never-emit\n" );
	chmod( $logFile, 0600 );
	$diagnostic = deploymentDiagnostics( $receiptDir, $receiptDir );
	check( $diagnostic['log_status'] === 'observed' && $diagnostic['log']['stop_reason'] === 'http_acceptance' &&
		$diagnostic['log']['markers']['preparation_complete'] &&
		!$diagnostic['log']['markers']['deployment_complete'] &&
		!str_contains( json_encode( $diagnostic ), 'never-emit' ), 'project terminal log without private text' );
	check( $diagnostic['receipt_relation'] === 'pending_not_observed' &&
		$diagnostic['log_scope'] === 'mailbox_receipt_only', 'terminal log is scoped to the mailbox receipt' );
	$writePending( $reviewed );
	$diagSame = deploymentDiagnostics( $receiptDir, $receiptDir );
	check( $diagSame['receipt_relation'] === 'same_target_attempt_unverified' &&
		$diagSame['receipt']['state'] === 'blocked', 'same target does not identify a pending attempt' );
	$other = str_repeat( 'f', 40 );
	$writePending( array_replace( $reviewed, [ 'folder' => $a . '-' . $other ] ) );
	$diagOther = deploymentDiagnostics( $receiptDir, $receiptDir );
	check( $diagOther['receipt_relation'] === 'different_target' &&
		$diagOther['pending']['target_farm'] === $other &&
		$diagOther['receipt']['target_farm'] === $b &&
		$diagOther['log_scope'] === 'mailbox_receipt_only' &&
		$diagOther['log']['stop_reason'] === 'http_acceptance',
		'previous blocked mailbox receipt and log cannot describe a different pending target' );
	$writePending( $reviewed + [ 'secret' => 'never-emit' ] );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['receipt_relation'] === 'pending_unavailable',
		'invalid pointer never implies no pending attempt' );
	$writePending( $reviewed );
	$writeReceipt( array_replace( $row, [ 'target_farm' => null ] ) );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['receipt_relation'] === 'receipt_target_unavailable',
		'missing receipt target cannot establish relation' );
	unlink( $receiptFile );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['receipt_relation'] === 'receipt_unavailable',
		'pending without mailbox receipt remains distinct' );
	$writeReceipt( array_replace( $row, [ 'state' => 'blocked', 'reason' => 'updater_not_complete' ] ) );
	unlink( $pendingFile );
	file_put_contents( $logFile, "NOT_UPDATE=AVAILABLE\nDEPLOYMENT=COMPLETE\nSTOP: unexpected private text\n" );
	check( projectDeploymentLog( file_get_contents( $logFile ) )['stop_reason'] === 'other' &&
		!projectDeploymentLog( file_get_contents( $logFile ) )['markers']['check_available'] &&
		projectDeploymentLog( file_get_contents( $logFile ) )['markers']['deployment_complete'], 'exact markers and unknown stop' );
	$pendingLog = projectDeploymentLog( "UPDATE=PENDING\r\nSTOP: Missing durable acceptance\r\n" );
	check( $pendingLog['markers']['check_pending'] && $pendingLog['stop_reason'] === 'missing_acceptance',
		'pending marker and CRLF stop class' );
	check( projectDeploymentLog( "STOP: never-emit failed; inspect private log\n" )['stop_reason'] === 'child_process',
		'child error classification does not expose the private label' );
	chmod( $logFile, 0644 );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['log_status'] === 'unavailable', 'nonprivate deployment log refused' );
	chmod( $logFile, 0600 );
	link( $logFile, $receiptDir . '/log-hardlink' );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['log_status'] === 'unavailable', 'hardlinked deployment log refused' );
	unlink( $receiptDir . '/log-hardlink' );
	unlink( $logFile );
	symlink( __FILE__, $logFile );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['log_status'] === 'unavailable', 'symlink deployment log refused' );
	unlink( $logFile );
	$writeReceipt( array_replace( $row, [ 'state' => 'running' ] ) );
	check( deploymentDiagnostics( $receiptDir, $receiptDir )['log_status'] === 'unavailable', 'running receipt does not read logs' );
	$writeReceipt( array_replace( $row, [ 'reason' => 'never-emit' ] ) );
	check( deploymentReceipt( $receiptDir )['reason'] === 'unavailable', 'deployment reason allowlist' );
	foreach ( [ [ 'schema' => 2 ], [ 'state' => 'unknown' ], [ 'request_sha' => 'not-a-sha' ],
		[ 'updated_at' => time() + 600 ], [ 'updated_at' => -1 ] ] as $bad ) {
		$writeReceipt( array_replace( $row, $bad ) );
		check( deploymentReceipt( $receiptDir ) === null, 'invalid deployment receipt rejected' );
	}
	$writeReceipt( $row );
	chmod( $receiptFile, 0644 );
	check( deploymentReceipt( $receiptDir ) === null, 'nonprivate deployment receipt refused' );
	chmod( $receiptFile, 0600 );
	link( $receiptFile, $receiptDir . '/hardlink' );
	check( deploymentReceipt( $receiptDir ) === null, 'hardlinked deployment receipt refused' );
	unlink( $receiptDir . '/hardlink' );
	unlink( $receiptFile );
	symlink( __FILE__, $receiptFile );
	check( deploymentReceipt( $receiptDir ) === null, 'symlink deployment receipt refused' );
} finally {
	@unlink( $receiptDir . '/hardlink' );
	@unlink( $receiptDir . '/pending-hardlink' );
	@unlink( $receiptDir . '/pending.json' );
	@unlink( $receiptDir . '/log-hardlink' );
	@unlink( $receiptDir . '/deployment-' . str_repeat( 'a', 40 ) . '.log' );
	@unlink( $receiptDir . '/status.json' );
	rmdir( $receiptDir );
}




( static function (): void {
	$reconcileDir = __DIR__ . '/test-reconcile-' . bin2hex( random_bytes( 8 ) );
	mkdir( $reconcileDir, 0700 );
	mkdir( $reconcileDir . '/receipts', 0700 );
	try {
		$id = str_repeat( 'a', 40 );
		$pins = [ 'farm' => str_repeat( 'c', 40 ), 'core' => str_repeat( 'd', 40 ),
			'vector' => str_repeat( 'e', 40 ), 'minerva' => str_repeat( 'f', 40 ) ];
		$now = time();
		$old = [ 'schema' => 1, 'request_sha' => $id, 'state' => 'blocked', 'reason' => 'updater_not_complete',
			'updated_at' => $now - 10, 'target_farm' => str_repeat( 'b', 40 ), 'target_core' => str_repeat( '1', 40 ),
			'farm_head' => null, 'core_head' => null ];
		$log = "private path never-emit\nUPDATE=AVAILABLE\n";
		$raw = json_encode( $old, JSON_THROW_ON_ERROR ) . "\n";
		$archive = $reconcileDir . '/receipts/' . $id . '.json';
		$path = $reconcileDir . '/receipts/' . $id . '-' . $pins['farm'] . '.reconciled.json';
		$status = $reconcileDir . '/status.json';
		$write = static function ( string $name, string $content ): void {
			file_put_contents( $name, $content );
			chmod( $name, 0600 );
		};
		$write( $archive, $raw );
		$write( $status, $raw );
		$record = [ 'schema' => 1, 'kind' => 'superseded', 'request_sha' => $id,
			'original_receipt_sha256' => hash( 'sha256', $raw ), 'original_log_sha256' => hash( 'sha256', $log ),
			'observed' => $pins, 'observed_at' => $now ];
		$observe = static fn () => deploymentReconciliation( $reconcileDir, $old, $log, $pins, $now );
		check( $observe()['status'] === 'not_observed', 'no reconciliation record' );
		$write( $path, json_encode( $record, JSON_THROW_ON_ERROR ) );
		$result = $observe();
		check( $result['status'] === 'recorded' && $result['original_state'] === 'blocked' &&
			$result['deployment_authorized'] === false && $result['observed'] === $pins &&
			!str_contains( json_encode( $result ), 'sha256' ) && !str_contains( json_encode( $result ), 'never-emit' ),
			'reconciliation is a separate historical observation' );
		foreach ( [ [ 'schema' => true ], [ 'request_sha' => str_repeat( '0', 40 ) ],
			[ 'original_receipt_sha256' => str_repeat( '0', 64 ) ], [ 'original_log_sha256' => str_repeat( '0', 64 ) ],
			[ 'observed_at' => $now + 1 ], [ 'observed_at' => $old['updated_at'] - 1 ],
			[ 'observed' => array_replace( $pins, [ 'minerva' => str_repeat( '0', 40 ) ] ) ],
			[ 'secret' => 'never-emit' ] ] as $bad ) {
			$write( $path, json_encode( array_replace( $record, $bad ), JSON_THROW_ON_ERROR ) );
			check( $observe()['status'] === 'unavailable', 'invalid reconciliation refused' );
		}
		$write( $path, json_encode( $record, JSON_THROW_ON_ERROR ) );
		check( deploymentReconciliation( $reconcileDir, $old, $log . 'changed', $pins, $now )['status'] === 'unavailable',
			'changed log refused' );
		check( deploymentReconciliation( $reconcileDir, $old, $log, array_replace( $pins, [ 'farm' => str_repeat( '9', 40 ) ] ),
			$now )['status'] === 'not_observed', 'different Farm requires separate reconciliation' );
		$write( $status, $raw . "\n" );
		check( $observe()['status'] === 'unavailable', 'status and archive mismatch refused' );
		$write( $status, $raw );
		chmod( $path, 0644 );
		check( $observe()['status'] === 'unavailable', 'nonprivate reconciliation refused' );
		chmod( $path, 0600 );
		link( $path, $path . '.link' );
		check( $observe()['status'] === 'unavailable', 'hardlinked reconciliation refused' );
		unlink( $path . '.link' );
		unlink( $path );
		symlink( $archive, $path );
		check( $observe()['status'] === 'unavailable', 'symlinked reconciliation refused' );
		unlink( $path );
	} finally {
		@unlink( $path . '.link' );
		@unlink( $path );
		@unlink( $archive );
		@unlink( $status );
		rmdir( $reconcileDir . '/receipts' );
		rmdir( $reconcileDir );
	}
} )();

/** Verify the new capability at the real transport boundary with signed fixture JWTs. */
function checkWikidebiaIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, false, [], true );
	$directory = __DIR__ . '/not-provisioned-wdia';
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $path = '/mcp', string $method = 'POST' )
		use ( $validator, $status, &$directory ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $path, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, wikidebiaDirectory: $directory );
	};
	$read = $sign();
	$operate = $sign( [ 'scope' => SCOPE . ' ' . WDIA_SCOPE ] );
	$list = $message( 'tools/list' );
	check( !str_contains( (string)$send( $config, $operate, $list )->getBody(), WDIA_DISCOVER ), 'Wikidebia disabled by default' );
	$wire = json_decode( (string)$send( $enabled, $read, $list )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	$tools = array_column( $wire['result']['tools'], null, 'name' );
	check( count( $tools ) === 10, 'four generic Wikidebia tools' );
	foreach ( WDIA_TOOLS as $name ) {
		$schemes = [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, WDIA_SCOPE ] ] ];
		check( $tools[$name]['securitySchemes'] === $schemes && $tools[$name]['_meta']['securitySchemes'] === $schemes,
			'Wikidebia OAuth descriptor ' . $name );
	}
	$metadata = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $metadata['scopes_supported'] === [ SCOPE, WDIA_SCOPE ], 'Wikidebia scope advertised' );
	$diagnostic = $message( 'tools/call', [
		'name' => 'wikidebates_installation_status', 'arguments' => new \stdClass(),
	] );
	$reply = $send( $enabled, $read, $diagnostic );
	$wire = json_decode( (string)$reply->getBody(), true, flags: JSON_THROW_ON_ERROR );
	check( $reply->getStatusCode() === 200 && is_array( $wire['result']['structuredContent']['release'] ) &&
		!isset( $wire['result']['structuredContent']['release']['worker'] ),
		'diagnostics-only scope can observe release without granting Wikidebia operation' );
	$wire = json_decode( (string)$send( $config, $read, $diagnostic )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	check( !isset( $wire['result']['structuredContent']['release'] ), 'disabled release diagnostic preserves response' );
	$directory = __DIR__ . '/release-diagnostic-test-' . bin2hex( random_bytes( 8 ) );
	mkdir( $directory, 0700 );
	$path = $directory . '/worker-status.json';
	$worker = [ 'status' => 'ready', 'updated' => time(), 'mcp_commit' => str_repeat( 'a', 40 ) ];
	try {
		wdiaWrite( $path, $worker + [ 'version' => 1, 'kit_commit' => str_repeat( 'b', 40 ),
			'maintenance' => [ 'retention' => [ 'updated' => time(), 'status' => 'failed' ] ] ] );
		$wire = json_decode( (string)$send( $enabled, $read, $diagnostic )->getBody(), true, flags: JSON_THROW_ON_ERROR );
		check( $wire['result']['structuredContent']['release']['worker'] === $worker,
			'read-only release diagnostic excludes kit and maintenance metadata' );
		wdiaWrite( $path, array_replace( $worker, [ 'version' => 1, 'status' => 'invalid' ] ) );
		$wire = json_decode( (string)$send( $enabled, $read, $diagnostic )->getBody(), true, flags: JSON_THROW_ON_ERROR );
		check( !isset( $wire['result']['structuredContent']['release']['worker'] ),
			'invalid worker state never presented as ready' );
	} finally {
		@unlink( $path );
		rmdir( $directory );
		$directory = __DIR__ . '/not-provisioned-wdia';
	}
	$call = $message( 'tools/call', [ 'name' => WDIA_DISCOVER, 'arguments' => new \stdClass() ] );
	$denied = $send( $enabled, $read, $call );
	check( $denied->getStatusCode() === 403, 'diagnostic scope cannot operate Wikidebia' );
	check( $send( $enabled, $sign( [ 'scope' => WDIA_SCOPE ] ), $call )->getStatusCode() === 403, 'Wikidebia alone cannot bypass diagnostic identity scope' );
	$allowed = $send( $enabled, $operate, $call );
	check( $allowed->getStatusCode() === 200 && str_contains( (string)$allowed->getBody(), 'unavailable' ), 'authorized tool fails closed without worker' );
}

checkWikidebiaIntegration( $config, $validator, $sign, $status, $message );

/** The social gateway uses independent scopes and does not expose approval or publication. */
function checkSocialIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	check( socialSocketDirectory() === '' && !socialSocketReady( InstallationProfile::PRIVATE_ROOT . '/social-v1' ),
		'Social real transport refuses the legacy same-owner socket without split profile' );
	$dirMeta = [ 'mode' => 0040750, 'uid' => 0, 'gid' => 1234 ];
	$sockMeta = [ 'mode' => 0140660, 'uid' => 1235, 'gid' => 1234, 'nlink' => 1 ];
	check( socialSocketMetadataMatches( $dirMeta, $sockMeta, 1235, 1234 ), 'Separated social socket metadata accepted' );
	foreach ( [ [ 'mode' => 0140666 ], [ 'uid' => 1236 ], [ 'gid' => 1236 ], [ 'nlink' => 2 ] ] as $change ) {
		check( !socialSocketMetadataMatches( $dirMeta, array_replace( $sockMeta, $change ), 1235, 1234 ), 'Unsafe social socket metadata rejected' );
	}
	check( !socialSocketMetadataMatches( array_replace( $dirMeta, [ 'uid' => 1236 ] ), $sockMeta, 1235, 1234 ), 'Writable non-root socket parent rejected' );
	check( socialRootSocketIdentity( $dirMeta, $sockMeta, 1201, 1202 ) === [
		'directory' => SOCIAL_ROOT_SOCKET_DIRECTORY, 'gateway' => 1235, 'group' => 1234,
	], 'Fixed root socket derives separated identity from trusted metadata' );
	foreach ( [
		[ array_replace( $dirMeta, [ 'uid' => 1201 ] ), $sockMeta, 1201, 1202 ],
		[ array_replace( $dirMeta, [ 'mode' => 0040770 ] ), $sockMeta, 1201, 1202 ],
		[ $dirMeta, array_replace( $sockMeta, [ 'mode' => 0120777 ] ), 1201, 1202 ],
		[ $dirMeta, array_replace( $sockMeta, [ 'gid' => 4321 ] ), 1201, 1202 ],
		[ $dirMeta, array_replace( $sockMeta, [ 'nlink' => 2 ] ), 1201, 1202 ],
		[ $dirMeta, array_replace( $sockMeta, [ 'uid' => 0 ] ), 1201, 1202 ],
		[ $dirMeta, $sockMeta, 1235, 1202 ],
		[ $dirMeta, $sockMeta, 1201, 1235 ],
		[ $dirMeta, $sockMeta, 1201, 1201 ],
	] as [ $dir, $socket, $runtime, $delivery ] ) {
		check( socialRootSocketIdentity( $dir, $socket, $runtime, $delivery ) === null,
			'Fixed root socket rejects unsafe or shared identity' );
	}
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, socialEnabled: true );
	$calls = [];
	$exchange = static function ( string $directory, array $request ) use ( &$calls, $enabled ): array {
		check( $directory === socialSocketDirectory() && $request['owner'] === jobOwner( $enabled ), 'Social gateway binds trusted owner and fixed directory' );
		$calls[] = $request['operation'];
		if ( $request['operation'] === 'discover' ) {
			return [ 'status' => 'ok', 'platform' => 'x', 'account' => 'example', 'publication_enabled' => false, 'approval' => 'independent_local' ];
		}
		if ( $request['operation'] === 'request_review' ) {
			$id = $request['parameters']->id;
			return [ 'status' => 'ok', 'review' => [
				'id' => $id, 'approval_digest' => str_repeat( 'd', 64 ),
				'count' => count( $request['parameters']->ids ), 'created_at' => 1800000000,
				'expires_at' => 1800001800, 'approved_at' => null,
				'review_url' => 'https://review.example.org/review/' . $id,
			] ];
		}
		return [ 'status' => 'invalid_request', 'secret' => 'not for client' ];
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $path = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $path, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, socialClientExchange: $exchange );
	};
	$list = $message( 'tools/list' );
	$normal = $sign();
	$read = $sign( [ 'scope' => SCOPE . ' ' . SOCIAL_READ ] );
	$manage = $sign( [ 'scope' => SCOPE . ' ' . SOCIAL_MANAGE ] );
	check( !str_contains( (string)$send( $config, $read, $list )->getBody(), 'wikidebates_social_discover' ),
		'Social capability disabled by default' );
	$wire = json_decode( (string)$send( $enabled, $normal, $list )->getBody(), true, flags: JSON_THROW_ON_ERROR );
	$tools = array_column( $wire['result']['tools'], null, 'name' );
	foreach ( SOCIAL_TOOLS as $name => $scope ) {
		$schemes = [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, $scope ] ] ];
		check( $tools[$name]['securitySchemes'] === $schemes && $tools[$name]['_meta']['securitySchemes'] === $schemes,
			'Social distinct OAuth descriptor ' . $name );
	}
	check( !isset( $tools['wikidebates_social_approve'] ) && !isset( $tools['wikidebates_social_publish'] ),
		'No remote approval or publish operation' );
	$metadata = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $metadata['scopes_supported'] === [ SCOPE, SOCIAL_READ, SOCIAL_MANAGE ], 'Social independent scopes advertised' );
	$discover = $message( 'tools/call', [ 'name' => 'wikidebates_social_discover', 'arguments' => new \stdClass() ] );
	check( $send( $enabled, $normal, $discover )->getStatusCode() === 403, 'Diagnostic scope cannot read social gateway' );
	check( $send( $enabled, $manage, $discover )->getStatusCode() === 403, 'Manage alone cannot read social gateway' );
	$reply = $send( $enabled, $read, $discover );
	check( $reply->getStatusCode() === 200 && str_contains( (string)$reply->getBody(), 'independent_local' ), 'Social discovery with read scope' );
	$draft = $message( 'tools/call', [ 'name' => 'wikidebates_social_draft', 'arguments' => [
		'id' => str_repeat( 'a', 32 ), 'platform' => 'x', 'account' => 'example', 'body' => 'Synthetic draft',
		'due_at' => 1800000000,
	] ] );
	check( $send( $enabled, $read, $draft )->getStatusCode() === 403, 'Social read cannot draft' );
	$reply = $send( $enabled, $manage, $draft );
	check( $reply->getStatusCode() === 200 && !str_contains( (string)$reply->getBody(), 'not for client' ),
		'Social gateway rejects extra provider fields' );
	check( $calls === [ 'discover', 'draft' ], 'Only authorized scoped calls reach the local bridge' );
	$reviewParams = [ 'id' => str_repeat( 'c', 32 ), 'ids' => [ str_repeat( 'a', 32 ) ] ];
	$reviewCall = $message( 'tools/call', [ 'name' => 'wikidebates_social_request_review',
		'arguments' => $reviewParams ] );
	check( $send( $enabled, $read, $reviewCall )->getStatusCode() === 403, 'Social read cannot request owner review' );
	$reply = $send( $enabled, $manage, $reviewCall );
	$body = json_decode( (string)$reply->getBody(), true );
	$reviewResult = $body['result']['structuredContent'] ?? [];
	check( $reply->getStatusCode() === 200 && ( $reviewResult['review']['review_url'] ?? '' ) ===
		'https://review.example.org/review/' . $reviewParams['id'] &&
		$reviewResult['review']['approved_at'] === null, 'Social review tool returns only pending independent review link' );
	$duplicate = $message( 'tools/call', [ 'name' => 'wikidebates_social_request_review',
		'arguments' => [ 'id' => $reviewParams['id'], 'ids' => [ str_repeat( 'a', 32 ), str_repeat( 'a', 32 ) ] ] ] );
	$send( $enabled, $manage, $duplicate );
	check( $calls === [ 'discover', 'draft', 'request_review' ], 'Social review rejects duplicate IDs before gateway' );
	$validReview = $reviewResult['review'];
	foreach ( [
		array_replace( $validReview, [ 'review_url' => 'http://review.example.org/review/' . $reviewParams['id'] ] ),
		array_replace( $validReview, [ 'review_url' => 'https://review.example.org/review/' . str_repeat( 'f', 32 ) ] ),
		array_replace( $validReview, [ 'review_url' => 'https://review.example.org/review/' . $reviewParams['id'] . '?token=secret' ] ),
		array_replace( $validReview, [ 'expires_at' => 1800001801 ] ),
		array_replace( $validReview, [ 'secret' => 'never emit' ] ),
	] as $invalidReview ) {
		check( socialProject( [ 'status' => 'ok', 'review' => $invalidReview ], 'request_review', $reviewParams ) ===
			[ 'status' => 'unavailable' ], 'Social review rejects malformed link or private fields' );
	}
	$receipt = [
		'id' => str_repeat( 'a', 32 ), 'platform' => 'x', 'account' => 'example', 'identity' => '100',
		'body' => 'Synthetic draft', 'due_at' => 1800000000, 'digest' => str_repeat( 'b', 64 ),
		'state' => 'published', 'created_at' => 1799999000, 'approved_at' => 1799999100,
		'attempt_at' => 1800000000, 'reserved_microusd' => 210000, 'remote_id' => '123',
		'reason' => 'operator_confirmed_published',
	];
	$params = [ 'id' => $receipt['id'] ];
	check( socialProject( [ 'status' => 'ok', 'item' => $receipt ], 'status', $params )['item'] === $receipt,
		'Social status projects reconciled published receipt' );
	$absent = array_replace( $receipt, [ 'state' => 'failed', 'remote_id' => null, 'reason' => 'operator_confirmed_absence' ] );
	check( socialProject( [ 'status' => 'ok', 'item' => $absent ], 'status', $params )['item'] === $absent,
		'Social status projects reconciled absent receipt' );
	foreach ( [ array_replace( $receipt, [ 'state' => 'failed' ] ),
		array_replace( $absent, [ 'remote_id' => '123' ] ),
		array_replace( $receipt, [ 'reason' => 'unexpected private provider response' ] ) ] as $invalid ) {
		check( socialProject( [ 'status' => 'ok', 'item' => $invalid ], 'status', $params ) === [ 'status' => 'unavailable' ],
			'Social status refuses inconsistent or unrecognized reconciliation' );
	}
	// The image tools have the same least-privilege scope boundary.
	$uploadParams = [ 'id' => str_repeat( 'e', 32 ), 'size' => 80, 'sha256' => str_repeat( 'a', 64 ) ];
	$uploadCall = $message( 'tools/call', [ 'name' => 'wikidebates_social_image_begin', 'arguments' => $uploadParams ] );
	check( $send( $enabled, $read, $uploadCall )->getStatusCode() === 403, 'Social read cannot upload image' );
	check( $send( $enabled, $normal, $uploadCall )->getStatusCode() === 403, 'Diagnostic scope cannot upload image' );
	$appendCall = $message( 'tools/call', [ 'name' => 'wikidebates_social_image_append', 'arguments' =>
		[ 'id' => $uploadParams['id'], 'offset' => 0, 'chunk_b64' => 'not/base64!' ] ] );
	$before = count( $calls );
	$send( $enabled, $manage, $appendCall );
	check( count( $calls ) === $before, 'Invalid image chunk not sent to gateway' );
	$send( $enabled, $manage, $uploadCall );
	check( end( $calls ) === 'image_begin', 'Scoped manage can stage image only' );
	$stage = [ 'id' => $uploadParams['id'], 'size' => 80, 'sha256' => $uploadParams['sha256'],
		'received' => 0, 'sealed' => false, 'expires_at' => 1800000000 ];
	check( socialProject( [ 'status' => 'ok', 'stage' => $stage ], 'image_begin', $uploadParams )['stage'] === $stage,
		'Image receipt includes only typed manifest and progress' );
	check( socialProject( [ 'status' => 'ok', 'stage' => $stage + [ 'payload' => 'private' ] ],
		'image_begin', $uploadParams ) === [ 'status' => 'unavailable' ], 'Image receipt refuses bytes or extra fields' );
	$image = [ 'upload_id' => $uploadParams['id'], 'sha256' => $uploadParams['sha256'], 'size' => 80,
		'width' => 2, 'height' => 2, 'mime' => 'image/png', 'alt' => 'Synthetic', 'reserve' => 250000, 'ai' => true ];
	check( socialItem( $receipt + [ 'image' => $image ] ) !== null, 'Typed immutable image manifest allowed in receipt' );
	check( socialItem( $receipt + [ 'image' => $image + [ 'payload' => 'private' ] ] ) === null,
		'Image publication receipt refuses raw content' );
	check( socialItem( $receipt + [ 'image' => array_replace( $image, [ 'mime' => 'text/html' ] ) ] ) === null,
		'Image receipt declines unexpected media type' );

}
checkSocialIntegration( $config, $validator, $sign, $status, $message );



function checkAdministrationIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$path = '/run/example-admin/broker.sock';
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, administrationReadSocket: $path );
	$calls = [];
	$fixture = [
		'status' => 'observed', 'operation' => 'cache.host_preflight', 'wiki' => 'fr', 'observed_at' => time(),
		'fpm_service' => 'active', 'cron_service' => 'active', 'maintenance_timer' => 'active', 'fpm_socket' => 'present',
		'pending' => 'not_observed', 'farm_lock' => 'free_at_observation', 'load_1' => 1.5, 'disk_available_bytes' => 123456,
		'activation_authorized' => false, 'cli_fpm_parity_verified' => false,
	];
	// Broker has fourteen fixed fields, plus the MCP adds one nonauthorizing note.
	$exchange = static function ( string $socket, array $request ) use ( &$calls, &$fixture ): array {
		$calls[] = [ $socket, $request ];
		return array_replace( $fixture, [ 'wiki' => $request['wiki'], 'observed_at' => time() ] );
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $resource = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $resource, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, adminExchange: $exchange );
	};
	$read = $sign();
	$admin = $sign( [ 'scope' => SCOPE . ' ' . ADMIN_READ_SCOPE ] );
	$list = $message( 'tools/list' );
	check( !str_contains( (string)$send( $config, $admin, $list )->getBody(), ADMIN_PREFLIGHT ), 'administration disabled by default' );
	$tools = array_column( json_decode( (string)$send( $enabled, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $tools ) === 7 && $tools[ADMIN_PREFLIGHT]['securitySchemes'] === [
		[ 'type' => 'oauth2', 'scopes' => [ SCOPE, ADMIN_READ_SCOPE ] ]
	], 'one independently scoped administrative read tool' );
	$meta = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === [ SCOPE, ADMIN_READ_SCOPE ], 'administration scope advertised only when enabled' );
	$call = static fn ( array $args ): array => $message( 'tools/call', [ 'name' => ADMIN_PREFLIGHT, 'arguments' => $args ] );
	check( $send( $enabled, $read, $call( [ 'wiki' => 'fr' ] ) )->getStatusCode() === 403, 'diagnostic scope cannot administer' );
	check( $send( $enabled, $sign( [ 'scope' => ADMIN_READ_SCOPE ] ), $call( [ 'wiki' => 'fr' ] ) )->getStatusCode() === 403,
		'administration scope alone cannot bypass diagnostic identity' );
	$send( $enabled, $admin, $call( [ 'wiki' => 'all' ] ) );
	$send( $enabled, $admin, $call( [ 'wiki' => 'fr', 'token' => 'caller-supplied' ] ) );
	$send( $enabled, $admin, $call( [ 'wiki' => 'fr', 'path' => '/etc/passwd' ] ) );
	check( $calls === [], 'unauthorized or invalid arguments never reach local broker' );
	$response = $send( $enabled, $admin, $call( [ 'wiki' => 'en' ] ) );
	$body = (string)$response->getBody();
	$result = json_decode( $body, true )['result']['structuredContent'];
	check( $result['status'] === 'observed' && $result['wiki'] === 'en' &&
		$result['activation_authorized'] === false && $result['cli_fpm_parity_verified'] === false &&
		!str_contains( $body, $admin ) && !str_contains( $body, $path ), 'valid broker observation is expurgated' );
	check( $calls === [ [ $path, [ 'schema' => 1, 'operation' => 'cache.host_preflight', 'wiki' => 'en', 'token' => $admin ] ] ],
		'only original validated token and fixed operation reach broker' );
	$now = time();
	foreach ( [
		[ 'secret' => 'never-emit' ], [ 'wiki' => 'en' ], [ 'observed_at' => $now - 31 ],
		[ 'activation_authorized' => true ], [ 'cli_fpm_parity_verified' => true ],
		[ 'fpm_service' => '/secret' ], [ 'load_1' => '1.0' ], [ 'disk_available_bytes' => -1 ],
	] as $bad ) {
		check( projectAdministrationPreflight( array_replace( $fixture, $bad ), 'fr', $now )['status'] === 'unavailable',
			'invalid broker output refused' );
	}
	check( administrationExchange( '/run/example-admin/no-such.sock', [] ) === null, 'missing local socket fails closed' );
	foreach ( [ '/tmp/socket.sock', '/run/../socket.sock', '/run/example-admin/../socket.sock', 'tcp://127.0.0.1:8080' ] as $bad ) {
		try {
			new Config( $config->issuer, $config->subjectSha256, $config->client, administrationReadSocket: $bad );
			check( false, 'unsafe socket rejected' );
		} catch ( \RuntimeException ) {
			check( true, 'unsafe socket rejected' );
		}
	}
}

checkAdministrationIntegration( $config, $validator, $sign, $status, $message );


function checkAdministrationPairIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$path = '/run/example-admin/policy.sock';
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, administrationPairSocket: $path );
	$both = new Config( $config->issuer, $config->subjectSha256, $config->client,
		administrationReadSocket: '/run/example-admin/broker.sock', administrationPairSocket: $path );
	$now = time();
	$calls = [];
	$fixture = [
		'status' => 'matching_observation', 'wiki' => 'fr', 'differences' => [],
		'facts' => [ 'file_replay_mode' => 'scoped', 'scope_count' => 8,
			'guards' => array_fill_keys( [ 'store', 'move', 'merge', 'hook' ], true ),
			'indirect_effective' => false, 'deadline_effective' => false, 'file_cache' => true,
			'minerva_enabled' => true, 'parent_retention' => true, 'standard_mobile' => true,
			'standard_vector' => true, 'reading_fragments' => true, 'reading_shared_requested' => false,
			'fence' => 'not_required' ],
		'activation_authorized' => false, 'observed_at' => $now,
	];
	$exchange = static function ( string $socket, array $request ) use ( &$calls, &$fixture ): array {
		$calls[] = [ $socket, $request ];
		return array_replace( $fixture, [ 'wiki' => $request['wiki'], 'observed_at' => time() ] );
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $resource = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $resource, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, adminExchange: $exchange );
	};
	$read = $sign();
	$admin = $sign( [ 'scope' => SCOPE . ' ' . ADMIN_READ_SCOPE ] );
	$list = $message( 'tools/list' );
	check( !str_contains( (string)$send( $config, $admin, $list )->getBody(), ADMIN_PAIR ), 'paired observation disabled by default' );
	$tools = array_column( json_decode( (string)$send( $enabled, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $tools ) === 7 && !isset( $tools[ADMIN_PREFLIGHT] ) && $tools[ADMIN_PAIR]['securitySchemes'] === [
		[ 'type' => 'oauth2', 'scopes' => [ SCOPE, ADMIN_READ_SCOPE ] ]
	], 'separate paired operation only' );
	$tools = array_column( json_decode( (string)$send( $both, $admin, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $tools ) === 8 && isset( $tools[ADMIN_PREFLIGHT], $tools[ADMIN_PAIR] ), 'both local tools coexist' );
	$meta = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === [ SCOPE, ADMIN_READ_SCOPE ], 'paired-only configuration advertises dedicated scope' );
	$call = static fn ( array $args ): array => $message( 'tools/call', [ 'name' => ADMIN_PAIR, 'arguments' => $args ] );
	check( $send( $enabled, $read, $call( [ 'wiki' => 'fr' ] ) )->getStatusCode() === 403, 'paired observation needs admin scope' );
	check( $send( $enabled, $sign( [ 'scope' => ADMIN_READ_SCOPE ] ), $call( [ 'wiki' => 'fr' ] ) )->getStatusCode() === 403,
		'paired observation also needs diagnostic scope' );
	foreach ( [ [ 'wiki' => 'all' ], [ 'wiki' => 'fr', 'token' => 'caller-supplied' ],
		[ 'wiki' => 'fr', 'path' => '/private' ], [ 'wiki' => 'fr', 'timeout' => 1000 ] ] as $bad ) {
		$send( $enabled, $admin, $call( $bad ) );
	}
	check( $calls === [], 'unauthorized or extra arguments never reach paired broker' );
	$body = (string)$send( $enabled, $admin, $call( [ 'wiki' => 'en' ] ) )->getBody();
	$result = json_decode( $body, true )['result']['structuredContent'];
	check( $result['status'] === 'matching_observation' && $result['wiki'] === 'en' &&
		$result['activation_authorized'] === false && $result['facts']['scope_count'] === 8 &&
		!str_contains( $body, $admin ) && !str_contains( $body, $path ), 'valid paired observation projected' );
	check( $calls === [ [ $path, [ 'schema' => 1, 'operation' => 'cache.policy_observation', 'wiki' => 'en', 'token' => $admin ] ] ],
		'paired broker receives original token and fixed operation only' );
	$different = array_replace( $fixture, [ 'status' => 'different', 'differences' => [ 'object_caches', 'facts' ], 'facts' => null ] );
	check( projectAdministrationPair( $different, 'fr', $now )['differences'] === [ 'object_caches', 'facts' ],
		'only allowed mismatch labels returned' );
	foreach ( [
		[ 'secret' => 'never-emit' ], [ 'wiki' => 'en' ], [ 'observed_at' => $now - 31 ], [ 'observed_at' => $now + 2 ],
		[ 'activation_authorized' => true ], [ 'differences' => [ 'cache_epoch' ] ], [ 'facts' => null ],
		[ 'facts' => array_replace( $fixture['facts'], [ 'scope_count' => true ] ) ],
		[ 'facts' => array_replace( $fixture['facts'], [ 'fence' => '/private' ] ) ],
		[ 'facts' => array_replace( $fixture['facts'], [ 'guards' => [ 'store' => true ] ] ) ],
		[ 'facts' => array_replace( $fixture['facts'], [ 'reading_shared_requested' => 'false' ] ) ],
		[ 'facts' => $fixture['facts'] + [ 'proofs' => 'private' ] ],
		[ 'status' => 'different', 'differences' => [ 'cache_epoch', 'cache_epoch' ], 'facts' => null ],
		[ 'status' => 'different', 'differences' => [ '/private' ], 'facts' => null ],
		[ 'status' => 'different', 'differences' => [], 'facts' => null ],
	] as $bad ) {
		check( projectAdministrationPair( array_replace( $fixture, $bad ), 'fr', $now )['status'] === 'unavailable',
			'invalid paired broker output refused' );
	}
	check( projectAdministrationPair( [ 'status' => 'rejected', 'activation_authorized' => false ], 'fr', $now )['status'] === 'rejected',
		'broker refusal retained' );
	$refused = false;
	try {
		new Config( $config->issuer, $config->subjectSha256, $config->client, administrationReadSocket: $path,
			administrationPairSocket: $path );
	} catch ( RuntimeException ) { $refused = true; }
	check( $refused, 'same socket rejected' );
	$fromArray = Config::fromArray( [
		'enabled' => true, 'issuer' => $config->issuer, 'allowed_subject_sha256' => $config->subjectSha256,
		'allowed_client_id' => $config->client, 'administration_pair_socket' => $path,
	] );
	check( $fromArray?->administrationPairSocket === $path && $fromArray->administrationReadSocket === '',
		'private configuration enables only the selected paired socket' );
	check( administrationExchange( '/run/example-admin/no-such.sock', [ 'operation' => 'cache.policy_observation' ] ) === null,
		'missing paired socket fails closed' );
	// Real local stream framing, no real broker or production service.
	foreach ( [ [ "{\"status\":\"unavailable\"}\n", [ 'status' => 'unavailable' ] ],
		[ "{}\n{}\n", null ], [ str_repeat( 'x', 4097 ), null ] ] as [ $response, $expected ] ) {
		[ $client, $peer ] = stream_socket_pair( STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP );
		try {
			fwrite( $peer, $response );
			check( administrationStreamExchange( $client, "{}\n", 1 ) === $expected, 'bounded local response frame' );
			check( fgets( $peer ) === "{}\n", 'exact request frame' );
		} finally { fclose( $client ); fclose( $peer ); }
	}
	[ $client, $peer ] = stream_socket_pair( STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP );
	try {
		$start = hrtime( true );
		check( administrationStreamExchange( $client, "{}\n", 1 ) === null &&
			hrtime( true ) - $start < 2500000000, 'absolute timeout for silent local peer' );
	} finally { fclose( $client ); fclose( $peer ); }
}

checkAdministrationPairIntegration( $config, $validator, $sign, $status, $message );


function checkPythonClientIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$path = '/run/example-python/client.sock';
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, pythonClientSocket: $path );
	$calls = [];
	$fixture = null;
	$exchange = static function ( string $socket, array $request ) use ( &$calls, &$fixture ): ?array {
		$calls[] = [ $socket, $request ];
		return $fixture;
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $resource = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $resource, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, pythonClientExchange: $exchange );
	};
	$read = $sign();
	$list = $message( 'tools/list' );
	$disabled = array_column( json_decode( (string)$send( $config, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	$tools = array_column( json_decode( (string)$send( $enabled, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $disabled ) === 6 && count( $tools ) === 9, 'Python adds exactly three opt-in tools' );
	foreach ( PYTHON_TOOLS as $operation => $name ) {
		check( !isset( $disabled[$name] ) && $tools[$name]['securitySchemes'] === [
			[ 'type' => 'oauth2', 'scopes' => [ SCOPE, PYTHON_SCOPES[$operation] ] ]
		], 'Python descriptor dedicated scope ' . $operation );
	}
	$meta = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === array_merge( [ SCOPE ], array_values( PYTHON_SCOPES ) ), 'Python metadata scopes' );
	$installation = $message( 'tools/call', [ 'name' => 'wikidebates_installation_status', 'arguments' => new \stdClass() ] );
	$plain = json_decode( (string)$send( $config, $read, $installation )->getBody(), true )['result']['structuredContent']['authorization'];
	$scoped = $sign( [ 'scope' => SCOPE . ' ' . PYTHON_SCOPES['python.submit'] ] );
	$actual = json_decode( (string)$send( $enabled, $scoped, $installation )->getBody(), true )['result']['structuredContent']['authorization'];
	check( $actual === $plain + [ 'python_client_enabled' => true, 'python_submit_granted' => true,
		'python_dispatch_granted' => false, 'python_result_read_granted' => false ],
		'Python opt-in capability fields preserve legacy disabled response' );
	check( requestBodyLimit( $config ) === MAX_BODY && requestBodyLimit( $enabled ) === PYTHON_HTTP_LIMIT &&
		requestBodyLimit( new Config( $config->issuer, $config->subjectSha256, $config->client, wikidebiaEnabled: true,
			pythonClientSocket: $path ) ) === 1048576, 'existing body limits preserved unless opted in' );
	$now = time();
	$id = str_repeat( 'a', 32 );
	$sha = str_repeat( 'b', 64 );
	$raw = str_repeat( 'x', 65536 );
	$manifest = [ 'request_id' => $id, 'issued_at' => $now - 1, 'expires_at' => $now + 300,
		'source' => [ 'repository_id' => 123, 'commit' => str_repeat( 'c', 40 ), 'tree' => str_repeat( 'd', 40 ),
			'blob' => str_repeat( 'e', 40 ), 'sha256' => $sha, 'size' => 42 ],
		'input' => [ 'size' => strlen( $raw ), 'sha256' => hash( 'sha256', $raw ) ],
		'profile' => [ 'id' => 'python-offline-v1', 'sha256' => $sha ] ];
	$submit = [ 'manifest' => $manifest, 'input' => base64_encode( $raw ) ];
	$params = pythonParameters( 'python.submit', $submit, $config->subjectSha256, $now );
	check( $params !== null && $params['manifest']['principal_sha256'] === $config->subjectSha256, 'principal comes from server' );
	$review = hash( 'sha256', pythonCanonical( [ 'schema' => 1, 'purpose' => 'python-validation-review',
		'manifest_sha256' => hash( 'sha256', pythonCanonical( $params['manifest'] ) ), 'manifest' => $params['manifest'],
		'path' => 'script.py', 'authorization_granted' => false ] ) );
	$receipt = [ 'schema' => 1, 'purpose' => 'python-validation-result', 'request_id' => $id,
		'review_sha256' => $review, 'principal_sha256' => $config->subjectSha256, 'script_sha256' => $sha,
		'input_sha256' => hash( 'sha256', $raw ), 'status' => 'succeeded', 'output_is_untrusted' => true,
		'observation' => [ 'unit' => 'wikidebates-python-offline@' . $id . '.service', 'invocation_id' => str_repeat( '1', 32 ),
			'attempt_sha256' => $sha, 'profile_sha256' => $sha, 'started_at' => $now - 1, 'finished_at' => $now,
			'manager_result' => 'success', 'main_code' => 1, 'main_status' => 0, 'cgroup_empty' => true ],
		'stdout' => [ 'size' => 3, 'sha256' => hash( 'sha256', 'abc' ), 'at_limit' => false ],
		'stderr' => [ 'size' => 0, 'sha256' => hash( 'sha256', '' ), 'at_limit' => false ] ];
	$receiptHash = hash( 'sha256', pythonCanonical( $receipt ) );
	$dispatch = [ 'request_id' => $id, 'review_sha256' => $review ];
	$result = [ 'request_id' => $id, 'stream' => 'stdout', 'offset' => 0, 'limit' => 8 ];
	$cases = [
		'python.submit' => [ $submit, [ 'schema' => 1, 'status' => 'recorded', 'execution_authorized' => false,
			'result' => [ 'request_id' => $id, 'review_sha256' => $review, 'status' => 'review_required', 'execution_authorized' => false ] ] ],
		'python.dispatch' => [ $dispatch, [ 'schema' => 1, 'status' => 'recorded', 'execution_authorized' => false,
			'result' => [ 'request_id' => $id, 'receipt_sha256' => $receiptHash, 'status' => 'succeeded' ] ] ],
		'python.result.read' => [ $result, [ 'schema' => 1, 'status' => 'observed', 'execution_authorized' => false,
			'result' => [ 'receipt' => $receipt, 'receipt_sha256' => $receiptHash, 'stream' => 'stdout', 'offset' => 0,
				'next_offset' => 3, 'complete' => true, 'encoding' => 'base64', 'data' => 'YWJj' ] ] ],
	];
	foreach ( $cases as $operation => [ $args, $answer ] ) {
		$fixture = $answer;
		$call = static fn ( array $input ): array => $message( 'tools/call', [
			'name' => PYTHON_TOOLS[$operation], 'arguments' => $input ] );
		$token = $sign( [ 'scope' => SCOPE . ' ' . PYTHON_SCOPES[$operation] ] );
		$calls = [];
		check( $send( $enabled, null, $call( $args ) )->getStatusCode() === 401 &&
			$send( $enabled, $read, $call( $args ) )->getStatusCode() === 403 &&
			$send( $enabled, $sign( [ 'scope' => PYTHON_SCOPES[$operation] ] ), $call( $args ) )->getStatusCode() === 403,
			'Python requires original identity and both scopes ' . $operation );
		foreach ( array_diff_key( PYTHON_SCOPES, [ $operation => true ] ) as $other ) {
			check( $send( $enabled, $sign( [ 'scope' => SCOPE . ' ' . $other ] ), $call( $args ) )->getStatusCode() === 403,
				'Python rejects another operation scope' );
		}
		$send( $enabled, $token, $call( $args + [ 'token' => 'caller-supplied' ] ) );
		$send( $enabled, $token, $call( $args + [ 'path' => '/not-allowed' ] ) );
		check( $calls === [], 'Python rejects extra inputs before exchange' );
		$response = $send( $enabled, $token, $call( $args ) );
		$body = (string)$response->getBody();
		$returned = json_decode( $body, true, flags: JSON_THROW_ON_ERROR )['result']['structuredContent'] ?? null;
		check( $returned === $answer && count( $calls ) === 1 && $calls[0] === [ $path,
			[ 'schema' => 1, 'operation' => $operation, 'token' => $token ] +
				pythonParameters( $operation, $args, $config->subjectSha256, time() ) ] &&
			!str_contains( $body, $token ) && !str_contains( $body, $path ), 'Python one exact exchange and bounded reply ' . $operation );
		$fixture['result']['secret'] = 'never-emit';
		$body = (string)$send( $enabled, $token, $call( $args ) )->getBody();
		check( json_decode( $body, true )['result']['structuredContent'] === pythonUnknown( $operation ) &&
			!str_contains( $body, 'never-emit' ) && count( $calls ) === 2, 'Python rejects malformed response without retry' );
	}
	$fixture = $cases['python.submit'][1];
	$calls = [];
	$bad = $submit;
	$bad['manifest']['principal_sha256'] = $config->subjectSha256;
	$token = $sign( [ 'scope' => SCOPE . ' ' . PYTHON_SCOPES['python.submit'] ] );
	$send( $enabled, $token, $message( 'tools/call', [ 'name' => PYTHON_TOOLS['python.submit'], 'arguments' => $bad ] ) );
	check( $calls === [], 'Python rejects caller-selected principal' );
	$bad = $submit;
	$bad['manifest']['input']['sha256'] = $sha;
	check( pythonParameters( 'python.submit', $bad, $config->subjectSha256, $now ) === null, 'Python rejects input digest mismatch' );
	$badReceipt = $cases['python.result.read'][1]['result'];
	$badReceipt['data'] = 'YXp6';
	check( !pythonResultValid( $badReceipt, $result, $config->subjectSha256 ), 'Python rejects changed complete output' );
	check( pythonParameters( 'python.dispatch', $dispatch + [ 'input' => '' ], $config->subjectSha256, $now ) === null,
		'Python dispatch cannot change submitted bytes' );
	check( pythonParameters( 'python.result.read', array_replace( $result, [ 'limit' => 8193 ] ), $config->subjectSha256, $now ) === null,
		'Python read limit independently enforced' );
	foreach ( [ '/tmp/socket.sock', '/run/../socket.sock', 'tcp://127.0.0.1:8080', $path ] as $bad ) {
		$refused = false;
		try {
			new Config( $config->issuer, $config->subjectSha256, $config->client, administrationReadSocket: $path, pythonClientSocket: $bad );
		} catch ( \RuntimeException ) { $refused = true; }
		check( $refused, 'Python unsafe or overlapping socket refused' );
	}
	check( pythonExchange( '/run/example-python/no-such.sock', [] ) === null, 'Python missing local socket fails closed' );
}

checkPythonClientIntegration( $config, $validator, $sign, $status, $message );

function checkTerminalIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$path = '/run/example-terminal/client.sock';
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, terminalClientSocket: $path );
	$calls = [];
	$fixture = null;
	$exchange = static function ( string $socket, array $request ) use ( &$calls, &$fixture ): ?array {
		$calls[] = [ $socket, $request ];
		return $fixture;
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $resource = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $resource, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, terminalClientExchange: $exchange );
	};
	$read = $sign();
	$token = $sign( [ 'scope' => SCOPE . ' ' . TERMINAL_SCOPE ] );
	$list = $message( 'tools/list' );
	$disabled = array_column( json_decode( (string)$send( $config, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	$tools = array_column( json_decode( (string)$send( $enabled, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $disabled ) === 6 && count( $tools ) === 8, 'terminal adds exactly two opt-in tools' );
	foreach ( [ TERMINAL_SUBMIT, TERMINAL_PROCESS ] as $name ) {
		check( !isset( $disabled[$name] ) && $tools[$name]['securitySchemes'] === [
			[ 'type' => 'oauth2', 'scopes' => [ SCOPE, TERMINAL_SCOPE ] ]
		], 'terminal dedicated scope ' . $name );
	}
	$meta = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === [ SCOPE, TERMINAL_SCOPE ], 'terminal scope only when enabled' );
	check( requestBodyLimit( $config ) === MAX_BODY && requestBodyLimit( $enabled ) === PYTHON_HTTP_LIMIT,
		'terminal bounded opt-in body limit' );
	$id = str_repeat( 'a', 32 );
	$argv = array_merge( [ '/usr/bin/printf', '%s', '$(literal); é' ], array_map( 'strval', range( 0, 12 ) ) );
	$payload = [ 'request_id' => $id, 'cwd' => '/tmp', 'argv' => $argv ];
	$call = $message( 'tools/call', [ 'name' => TERMINAL_SUBMIT, 'arguments' => $payload ] );
	$state = [ 'id' => $id, 'state' => 'submitted', 'created' => 100, 'updated' => 100, 'exit_code' => null, 'detail' => null ];
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => $state ];
	check( $send( $enabled, $read, $call )->getStatusCode() === 403 &&
		$send( $enabled, $sign( [ 'scope' => TERMINAL_SCOPE ] ), $call )->getStatusCode() === 403 &&
		$calls === [], 'terminal requires original identity and both scopes' );
	$body = (string)$send( $enabled, $token, $call )->getBody();
	check( json_decode( $body, true )['result']['structuredContent'] === $fixture && count( $calls ) === 1,
		'terminal exactly one exchange and projected receipt' );
	$request = $calls[0][1];
	$decoded = json_decode( base64_decode( $request['payload'], true ), true, 16, JSON_THROW_ON_ERROR );
	check( $calls[0][0] === $path && $request['token'] === $token && $request['operation'] === 'terminal.submit' &&
		$decoded === [ 'schema' => 1, 'request_id' => $id, 'cwd' => '/tmp', 'command' => null, 'argv' => $argv ] &&
		!str_contains( $body, $token ) && !str_contains( $body, $path ), 'terminal literal UTF-8 and argv order through existing transport' );
	$calls = [];
	$body = (string)$send( $enabled, $token, $message( 'tools/call', [ 'name' => TERMINAL_SUBMIT,
		'arguments' => $payload + [ 'command' => 'true' ] ] ) )->getBody();
	check( json_decode( $body, true )['result']['structuredContent'] === TERMINAL_UNKNOWN && $calls === [],
		'terminal mutually exclusive argv and shell' );
	check( terminalSubmitParameters( $id, 'relative', 'true', [] ) === null &&
		terminalSubmitParameters( $id, '', '', [] ) === null &&
		terminalSubmitParameters( $id, '', "a\0b", [] ) === null &&
		terminalSubmitParameters( str_repeat( '0', 32 ), '', 'true', [] ) === null,
		'terminal rejects invalid parameters' );
	$poll = $message( 'tools/call', [ 'name' => TERMINAL_PROCESS, 'arguments' => [ 'action' => 'output',
		'id' => $id, 'limit' => 3 ] ] );
	$done = array_replace( $state, [ 'state' => 'succeeded', 'exit_code' => 0, 'detail' => 'success' ] );
	$fixture['result'] = $done + [ 'stream' => 'stdout', 'offset' => 0, 'next_offset' => 3, 'encoding' => 'base64',
		'data' => base64_encode( 'abc' ), 'output_is_untrusted' => true, 'at_limit' => false, 'complete' => true ];
	check( json_decode( (string)$send( $enabled, $token, $poll )->getBody(), true )['result']['structuredContent'] === $fixture &&
		count( $calls ) === 1 && $calls[0][1]['operation'] === 'terminal.process',
		'terminal paginated untrusted output' );
	$fixture['result']['next_offset'] = 999;
	check( json_decode( (string)$send( $enabled, $token, $poll )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN,
		'terminal rejects inconsistent output receipt' );
	$fixture['result'] = [ 'jobs' => [ $done ] ];
	$recent = $message( 'tools/call', [ 'name' => TERMINAL_PROCESS, 'arguments' => [ 'action' => 'list' ] ] );
	check( json_decode( (string)$send( $enabled, $token, $recent )->getBody(), true )['result']['structuredContent'] === $fixture,
		'terminal recent ledger listing' );
	$refused = false;
	try {
		new Config( $config->issuer, $config->subjectSha256, $config->client, pythonClientSocket: $path, terminalClientSocket: $path );
	} catch ( RuntimeException ) { $refused = true; }
	check( $refused && terminalProcessParameters( 'output', $id, 'stdout', 0, 8193 ) === null,
		'terminal socket and pagination restrictions' );
	$privileged = new Config( $config->issuer, $config->subjectSha256, $config->client,
		terminalClientSocket: $path, serviceManagementEnabled: true );
	$rootToken = $sign( [ 'scope' => SCOPE . ' ' . SERVICE_SCOPE ] );
	$tools = array_column( json_decode( (string)$send( $privileged, $read, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( count( $tools ) === 11 && $tools[SERVICE_MANAGE]['securitySchemes'] === [
		[ 'type' => 'oauth2', 'scopes' => [ SCOPE, SERVICE_SCOPE ] ]
	], 'service management is a separate opt-in scope and tool' );
	$meta = json_decode( (string)$send( $privileged, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === [ SCOPE, ADMIN_READ_SCOPE, TERMINAL_SCOPE, SERVICE_SCOPE ],
		'privileged scope published only with explicit enablement' );
	$calls = [];
	$serviceArgs = [ 'action' => 'reload', 'request_id' => $id, 'unit' => 'php8.4-fpm.service' ];
	$serviceCall = $message( 'tools/call', [ 'name' => SERVICE_MANAGE, 'arguments' => $serviceArgs ] );
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => [
		'id' => $id, 'unit' => 'php8.4-fpm.service', 'state' => 'succeeded', 'created' => 100, 'updated' => 101
	] ];
	check( $send( $privileged, $token, $serviceCall )->getStatusCode() === 403 && $calls === [],
		'ordinary terminal scope cannot reload a privileged service' );
	$body = (string)$send( $privileged, $rootToken, $serviceCall )->getBody();
	check( json_decode( $body, true )['result']['structuredContent'] === $fixture && count( $calls ) === 1 &&
		$calls[0][1] === [ 'schema' => 1, 'operation' => 'service.manage', 'token' => $rootToken,
			'action' => 'reload', 'id' => $id, 'unit' => 'php8.4-fpm.service' ] &&
		!str_contains( $body, $rootToken ), 'root service finite exchange and bounded receipt' );
	$calls = [];
	$fixture['result']['unit'] = 'apache2.service';
	check( json_decode( (string)$send( $privileged, $rootToken, $serviceCall )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN,
		'privileged service receipt substitution rejected' );
	$calls = [];
	$bad = $message( 'tools/call', [ 'name' => SERVICE_MANAGE,
		'arguments' => array_replace( $serviceArgs, [ 'unit' => 'sshd.service' ] ) ] );
	$send( $privileged, $rootToken, $bad );
	check( $calls === [], 'arbitrary unit refused before exchange' );

	check( !isset( $disabled[HOST_INSPECT] ) && !isset( $disabled[HOST_MANAGE] ) &&
		$tools[HOST_INSPECT]['securitySchemes'] === [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, ADMIN_READ_SCOPE ] ] ] &&
		$tools[HOST_MANAGE]['securitySchemes'] === [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, SERVICE_SCOPE ] ] ],
		'host maintenance uses only existing administrative scopes' );
	$hostRead = $sign( [ 'scope' => SCOPE . ' ' . ADMIN_READ_SCOPE ] );
	$hostReadCall = $message( 'tools/call', [ 'name' => HOST_INSPECT,
		'arguments' => [ 'action' => 'service', 'target' => 'php8.4-fpm.service' ] ] );
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => [
		'active' => 'active', 'reloadable' => true, 'daemon_reload_needed' => false
	] ];
	check( $send( $privileged, $token, $hostReadCall )->getStatusCode() === 403 && $calls === [],
		'terminal scope cannot inspect root catalogue' );
	check( json_decode( (string)$send( $privileged, $hostRead, $hostReadCall )->getBody(), true )['result']['structuredContent'] === $fixture &&
		$calls[0][1] === [ 'schema' => 1, 'operation' => 'host.inspect', 'token' => $hostRead,
			'action' => 'service', 'target' => 'php8.4-fpm.service' ], 'bounded host read' );
	$calls = [];
	$fixture['result']['secret'] = 'fixture';
	check( json_decode( (string)$send( $privileged, $hostRead, $hostReadCall )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN,
		'host rejects extra unprojected data' );
	$calls = [];
	$syntaxCall = $message( 'tools/call', [ 'name' => HOST_INSPECT,
		'arguments' => [ 'action' => 'syntax', 'target' => 'php8.4-fpm.service' ] ] );
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => [ 'syntax' => 'valid' ] ];
	check( json_decode( (string)$send( $privileged, $hostRead, $syntaxCall )->getBody(), true )['result']['structuredContent'] === $fixture &&
		$calls[0][1]['action'] === 'syntax', 'existing read scope, fixed FPM syntax result' );
	$calls = [];
	$fixture['result']['raw'] = 'fixture';
	check( json_decode( (string)$send( $privileged, $hostRead, $syntaxCall )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN,
		'syntax output must never include raw diagnostics' );
	$calls = [];
	$fixture = [ 'schema' => 1, 'status' => 'rejected' ];
	check( json_decode( (string)$send( $privileged, $hostRead, $syntaxCall )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN &&
		count( $calls ) === 1, 'dependency drift rejection is not a successful syntax check' );
	$calls = [];
	$fingerprintCall = $message( 'tools/call', [ 'name' => HOST_INSPECT,
		'arguments' => [ 'action' => 'fingerprints', 'target' => 'terminal-runtime' ] ] );
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => [
		'terminal_broker.py' => str_repeat( 'a', 64 ), 'host_maintenance.py' => str_repeat( 'b', 64 )
	] ];
	check( json_decode( (string)$send( $privileged, $hostRead, $fingerprintCall )->getBody(), true )['result']['structuredContent'] === $fixture &&
		$calls[0][1]['action'] === 'fingerprints', 'only fixed runtime fingerprints returned' );
	$calls = [];
	$hostArgs = [ 'action' => 'restart', 'target' => 'php8.4-fpm.service', 'request_id' => $id ];
	$hostCall = $message( 'tools/call', [ 'name' => HOST_MANAGE, 'arguments' => $hostArgs ] );
	check( $send( $privileged, $hostRead, $hostCall )->getStatusCode() === 403 && $calls === [],
		'admin read cannot operate host catalogue' );
	check( json_decode( (string)$send( $privileged, $rootToken, $hostCall )->getBody(), true )['result']['structuredContent'] ===
		[ 'schema' => 1, 'status' => 'not_confirmed' ] && $calls === [], 'legacy client refuses host mutation' );
	$hostModern = static function ( array $args, array $response = [] ) use ( $privileged, $validator, $status, $exchange, $rootToken, $message ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'Mcp-Method' => 'tools/call', 'Mcp-Name' => HOST_MANAGE, 'Mcp-Protocol-Version' => '2026-07-28', 'Authorization' => 'Bearer ' . $rootToken ];
		$wire = $message( 'tools/call', [ 'name' => HOST_MANAGE, 'arguments' => $args,
			'_meta' => [ 'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
				'io.modelcontextprotocol/clientCapabilities' => (object)[ 'elicitation' => (object)[ 'form' => (object)[] ] ] ],
		] + ( $response === [] ? [] : [ 'inputResponses' => [ 'confirm' => $response ] ] ) );
		return json_decode( (string)serve( new ServerRequest( 'POST', RESOURCE, $headers,
			json_encode( $wire, JSON_THROW_ON_ERROR ) ), $privileged, $validator, $status,
			terminalClientExchange: $exchange )->getBody(), true, flags: JSON_THROW_ON_ERROR )['result'] ?? [];
	};
	foreach ( [ [ 'action' => 'reload', 'target' => 'php8.4-fpm.service' ],
		[ 'action' => 'restart', 'target' => 'wikidebates-mobile-owner-portal.service' ] ] as $refused ) {
		$result = $hostModern( $refused + [ 'request_id' => $id ], [ 'action' => 'accept', 'content' => [ 'confirm' => true ] ] );
		check( $calls === [] && ( ( $result['structuredContent'] ?? TERMINAL_UNKNOWN ) === TERMINAL_UNKNOWN ),
			'no duplicate reload or privileged portal restart in host catalogue' );
	}
	check( ( $hostModern( $hostArgs )['resultType'] ?? null ) === 'input_required' && $calls === [],
		'first native form never sends host IPC' );
	foreach ( [ [ 'action' => 'decline' ], [ 'action' => 'cancel' ],
		[ 'action' => 'accept', 'content' => [ 'confirm' => false ] ] ] as $answer ) {
		check( ( $hostModern( $hostArgs, $answer )['structuredContent'] ?? [] ) === [ 'schema' => 1, 'status' => 'not_confirmed' ] &&
			$calls === [], 'host refusal never sends IPC' );
	}
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'result' => [
		'id' => $id, 'action' => 'restart', 'target' => 'php8.4-fpm.service', 'value' => null,
		'state' => 'succeeded', 'created' => 100, 'updated' => 101
	] ];
	check( ( $hostModern( $hostArgs, [ 'action' => 'accept', 'content' => [ 'confirm' => true ] ] )['structuredContent'] ?? [] ) === $fixture &&
		count( $calls ) === 1 && $calls[0][1]['operation'] === 'host.manage', 'native confirmed host fixture' );
	$calls = [];
	$fixture['result']['state'] = 'uncertain';
	$answer = [ 'action' => 'accept', 'content' => [ 'confirm' => true ] ];
	check( ( $hostModern( $hostArgs, $answer )['structuredContent'] ?? [] ) === $fixture &&
		count( $calls ) === 1, 'timeout or unverified rollback remains uncertain' );
	$calls = [];
	$fixture['result']['preimage'] = [ 'old_value' => 60, 'prior_backup' => 45 ];
	check( ( $hostModern( $hostArgs, $answer )['structuredContent'] ?? [] ) === TERMINAL_UNKNOWN &&
		count( $calls ) === 1, 'root recovery metadata never crosses public projection' );
	$calls = [];
	check( hostValue( 'set', 'apache-timeout', 300 ), 'existing Apache timeout accepted without a change' );
	check( ( $hostModern( [ 'action' => 'set', 'target' => 'apache-timeout', 'request_id' => $id, 'value' => 301 ] )['structuredContent'] ?? [] ) === TERMINAL_UNKNOWN &&
		$calls === [], 'out-of-range host parameter rejected' );

}

checkTerminalIntegration( $config, $validator, $sign, $status, $message );

echo "MCP_SERVICE_TEST=PASS\n";

function checkHostReadIntegration( Config $config, $validator, Closure $sign, Closure $status, Closure $message ): void {
	$enabled = new Config( $config->issuer, $config->subjectSha256, $config->client, hostReadSocket: HOST_READ_SOCKET );
	$parsed = Config::fromArray( [ 'enabled' => true, 'issuer' => $config->issuer,
		'allowed_subject_sha256' => $config->subjectSha256, 'allowed_client_id' => $config->client,
		'host_read_socket' => HOST_READ_SOCKET ] );
	check( $parsed !== null && $parsed->hostReadSocket === HOST_READ_SOCKET, 'host config selects only independent reader' );
	$path = '/etc/apache2/apache2.conf';
	$calls = [];
	$fixture = [ 'schema' => 1, 'status' => 'observed', 'action' => 'stat', 'path' => $path,
		'output_is_untrusted' => true, 'result' => [ 'type' => 'file', 'uid' => 0, 'gid' => 0,
			'mode' => '0644', 'size' => 32, 'mtime_ns' => 100 ] ];
	$exchange = static function ( string $socket, array $request ) use ( &$calls, &$fixture ): array {
		$calls[] = [ $socket, $request ];
		return $fixture;
	};
	$send = static function ( Config $cfg, ?string $token, array $rpc, string $resource = '/mcp', string $method = 'POST' )
		use ( $validator, $status, $exchange ) {
		$headers = [ 'Accept' => 'application/json, text/event-stream', 'Content-Type' => 'application/json',
			'MCP-Protocol-Version' => '2025-11-25' ];
		if ( $token !== null ) { $headers['Authorization'] = 'Bearer ' . $token; }
		return serve( new ServerRequest( $method, 'https://' . HOST . $resource, $headers,
			$method === 'GET' ? '' : json_encode( $rpc, JSON_THROW_ON_ERROR ) ),
			$cfg, $validator, $status, adminExchange: $exchange );
	};
	$admin = $sign( [ 'scope' => SCOPE . ' ' . ADMIN_READ_SCOPE ] );
	$list = $message( 'tools/list' );
	check( !str_contains( (string)$send( $config, $admin, $list )->getBody(), HOST_READ ), 'general host read is disabled by default' );
	$tools = array_column( json_decode( (string)$send( $enabled, $admin, $list )->getBody(), true )['result']['tools'], null, 'name' );
	check( $tools[HOST_READ]['securitySchemes'] === [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, ADMIN_READ_SCOPE ] ] ],
		'general reader requires existing scopes only' );
	$legacy = new Config( $config->issuer, $config->subjectSha256, $config->client,
		terminalClientSocket: '/run/example-terminal/client.sock', serviceManagementEnabled: true );
	$both = new Config( $config->issuer, $config->subjectSha256, $config->client,
		terminalClientSocket: '/run/example-terminal/client.sock', serviceManagementEnabled: true,
		hostReadSocket: HOST_READ_SOCKET );
	$legacyNames = array_column( json_decode( (string)$send( $legacy, $admin, $list )->getBody(), true )['result']['tools'], 'name' );
	$bothNames = array_column( json_decode( (string)$send( $both, $admin, $list )->getBody(), true )['result']['tools'], 'name' );
	sort( $legacyNames );
	sort( $bothNames );
	$added = array_values( array_diff( $bothNames, $legacyNames ) );
	check( $added === [ HOST_READ ] && array_diff( $legacyNames, $bothNames ) === [] &&
		in_array( SERVICE_MANAGE, $legacyNames, true ), 'reader adds only one tool and preserves historical reload catalogue' );

	check( in_array( HOST_INSPECT, $bothNames, true ) && in_array( HOST_MANAGE, $bothNames, true ) &&
		!isset( $tools[HOST_INSPECT] ) && !isset( $tools[HOST_MANAGE] ),
		'combined catalogue retains both maintenance tools; reader-only never enables them' );
	$bothMeta = json_decode( (string)$send( $both, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $bothMeta['scopes_supported'] === [ SCOPE, ADMIN_READ_SCOPE, TERMINAL_SCOPE, SERVICE_SCOPE ],
		'combined catalogue advertises the same existing scopes only' );
	$meta = json_decode( (string)$send( $enabled, null, [], METADATA_PATH, 'GET' )->getBody(), true );
	check( $meta['scopes_supported'] === [ SCOPE, ADMIN_READ_SCOPE ], 'general read scope advertised without service or terminal scope' );
	$call = static fn ( array $args ): array => $message( 'tools/call', [ 'name' => HOST_READ, 'arguments' => $args ] );
	$args = [ 'action' => 'stat', 'path' => $path ];
	check( $send( $enabled, $sign(), $call( $args ) )->getStatusCode() === 403 && $calls === [],
		'ordinary diagnostics cannot access privileged reader' );
	$send( $enabled, $admin, $call( [ 'action' => 'stat', 'path' => '/etc/../shadow' ] ) );
	$send( $enabled, $admin, $call( $args + [ 'command' => 'id' ] ) );
	check( $calls === [], 'arbitrary commands, traversal rejected before local exchange' );
	$result = json_decode( (string)$send( $enabled, $admin, $call( $args ) )->getBody(), true )['result']['structuredContent'];
	check( $result === $fixture && $calls === [ [ HOST_READ_SOCKET, [ 'schema' => 1, 'operation' => 'host.read',
		'token' => $admin, 'action' => 'stat', 'path' => $path, 'offset' => 0, 'limit' => 32, 'match' => '' ] ] ],
		'general stat uses separate socket with original token' );
	$fixture['result']['extra'] = 'unprojected';
	check( json_decode( (string)$send( $enabled, $admin, $call( $args ) )->getBody(), true )['result']['structuredContent'] === TERMINAL_UNKNOWN,
		'general reader rejects unexpected reply fields' );
	$fixture['action'] = 'read';
	$fixture['result'] = [ 'encoding' => 'base64', 'data' => base64_encode( 'hello' ), 'offset' => 0,
		'next_offset' => 5, 'size' => 5, 'sha256' => hash( 'sha256', 'hello' ), 'complete' => true ];
	check( hostReadProjection( $fixture, 'read', $path, 0, 5 ) === $fixture &&
		hostReadProjection( $fixture, 'read', $path, 0, 4 ) === TERMINAL_UNKNOWN,
		'general reader bounds returned byte pages and checks offsets' );
	$fixture['action'] = 'count';
	$fixture['result'] = [ 'matches' => 1, 'lines' => 2, 'sha256' => str_repeat( 'a', 64 ) ];
	check( hostReadProjection( $fixture, 'count', $path, 0, 32 ) === $fixture,
		'general reader accepts aggregate count' );
	$fixture['result']['matches'] = 3;
	check( hostReadProjection( $fixture, 'count', $path, 0, 32 ) === TERMINAL_UNKNOWN,
		'general reader rejects impossible count' );
	foreach ( [ '/tmp/reader.sock', '/run/example-admin/broker.sock' ] as $bad ) {
		try {
			new Config( $config->issuer, $config->subjectSha256, $config->client, hostReadSocket: $bad );
			check( false, 'wrong reader socket refused' );
		} catch ( RuntimeException ) { check( true, 'wrong reader socket refused' ); }
	}
	try {
		new Config( $config->issuer, $config->subjectSha256, $config->client,
			administrationReadSocket: HOST_READ_SOCKET, hostReadSocket: HOST_READ_SOCKET );
		check( false, 'reader socket cannot alias another service' );
	} catch ( RuntimeException ) { check( true, 'reader socket cannot alias another service' ); }
}

checkHostReadIntegration( $config, $validator, $sign, $status, $message );
