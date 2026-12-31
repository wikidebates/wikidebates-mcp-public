<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use Mcp\Schema\ToolAnnotations;
use Mcp\Server\RequestContext;
use Throwable;

const SOCIAL_READ = 'wikidebates:social:read';
const SOCIAL_MANAGE = 'wikidebates:social:manage';
const SOCIAL_TOOLS = [
	'wikidebates_social_discover' => SOCIAL_READ,
	'wikidebates_social_draft' => SOCIAL_MANAGE,
	'wikidebates_social_status' => SOCIAL_READ,
	'wikidebates_social_list' => SOCIAL_READ,
	'wikidebates_social_cancel' => SOCIAL_MANAGE,
	'wikidebates_social_request_review' => SOCIAL_MANAGE,
];

/** Fallback only to a fixed root-provisioned socket, never to a request path. */
const SOCIAL_ROOT_SOCKET_DIRECTORY = '/run/wikidebates-social-gateway';

function socialRootSocketIdentity( array $dir, array $socket, int|false $runtime, int|false $delivery ): ?array {
	$gateway = $socket['uid'] ?? null;
	$group = $dir['gid'] ?? null;
	if ( !is_int( $gateway ) || $gateway <= 0 || $gateway >= 4294967295 ||
		!is_int( $group ) || $group <= 0 || $group >= 4294967295 ||
		!is_int( $runtime ) || $runtime <= 0 || !is_int( $delivery ) || $delivery <= 0 ||
		$gateway === $runtime || $gateway === $delivery || $runtime === $delivery ||
		!socialSocketMetadataMatches( $dir, $socket, $gateway, $group ) ) {
		return null;
	}
	return [ 'directory' => SOCIAL_ROOT_SOCKET_DIRECTORY, 'gateway' => $gateway, 'group' => $group ];
}

/** The real transport requires a separately provisioned social state identity. */
function socialSocketConfiguration(): ?array {
	$keys = [ 'SOCIAL_SOCKET_DIRECTORY', 'SOCIAL_GATEWAY_UID', 'SOCIAL_CLIENT_GID' ];
	$count = count( array_filter( $keys, static fn ( string $key ): bool => defined( InstallationProfile::class . '::' . $key ) ) );
	$runtime = installationStateUid( __FILE__ );
	$delivery = @fileowner( __FILE__ );
	if ( $count === 0 ) {
		// In the split deployment the immutable installation profile is carried
		// forward verbatim. Root alone can provision this fixed, non-writable
		// directory and its systemd socket. No runtime configuration grants a
		// path, UID or group, and a missing/unsafe socket fails closed.
		$directory = SOCIAL_ROOT_SOCKET_DIRECTORY;
		clearstatcache( true );
		$dir = @lstat( $directory );
		$socket = @lstat( $directory . '/social.sock' );
		return $dir && $socket && @realpath( $directory ) === $directory
			? socialRootSocketIdentity( $dir, $socket, $runtime, $delivery ) : null;
	}
	if ( $count !== count( $keys ) ) { return null; }
	$directory = InstallationProfile::SOCIAL_SOCKET_DIRECTORY;
	$gateway = InstallationProfile::SOCIAL_GATEWAY_UID;
	$group = InstallationProfile::SOCIAL_CLIENT_GID;
	if ( !is_string( $directory ) || !preg_match( '~\A/run/[A-Za-z0-9][A-Za-z0-9_-]{0,62}\z~D', $directory ) ||
		str_contains( $directory, '//' ) || str_ends_with( $directory, '/' ) ||
		array_intersect( explode( '/', $directory ), [ '.', '..' ] ) || strlen( $directory . '/social.sock' ) > 107 ||
		!is_int( $gateway ) || $gateway <= 0 || $gateway >= 4294967295 ||
		!is_int( $group ) || $group <= 0 || $group >= 4294967295 ||
		!is_int( $runtime ) || $runtime <= 0 || $gateway === $runtime || !is_int( $delivery ) || $delivery <= 0 || $gateway === $delivery ) {
		return null;
	}
	return [ 'directory' => $directory, 'gateway' => $gateway, 'group' => $group ];
}

function socialSocketDirectory(): string {
	return socialSocketConfiguration()['directory'] ?? '';
}

function socialSocketMetadataMatches( array $dir, array $socket, int $gateway, int $group ): bool {
	return $gateway > 0 && $group > 0 && ( $dir['mode'] & 0170777 ) === 0040750 &&
		$dir['uid'] === 0 && $dir['gid'] === $group &&
		( $socket['mode'] & 0170777 ) === 0140660 && $socket['uid'] === $gateway &&
		$socket['gid'] === $group && $socket['nlink'] === 1;
}

function socialSocketReady( string $directory ): bool {
	$cfg = socialSocketConfiguration();
	if ( $cfg === null || $directory !== $cfg['directory'] ) { return false; }
	clearstatcache( true );
	$dir = @lstat( $directory );
	$socket = @lstat( $directory . '/social.sock' );
	return $dir && $socket && @realpath( $directory ) === $directory &&
		socialSocketMetadataMatches( $dir, $socket, $cfg['gateway'], $cfg['group'] );
}

function socialExchange( string $directory, array $request ): ?array {
	if ( !socialSocketReady( $directory ) ) { return null; }
	$wire = json_encode( $request, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE ) . "\n";
	if ( strlen( $wire ) > 8192 ) { return null; }
	$connection = @stream_socket_client( 'unix://' . $directory . '/social.sock', $errno, $error, 0.5 );
	if ( !$connection ) { return null; }
	try {
		if ( !socialSocketReady( $directory ) || !stream_set_timeout( $connection, 6 ) ||
			@fwrite( $connection, $wire ) !== strlen( $wire ) ) { return null; }
		$raw = @fgets( $connection, 32769 );
		if ( !is_string( $raw ) || !str_ends_with( $raw, "\n" ) ||
			strlen( $raw ) > 32768 || stream_get_meta_data( $connection )['timed_out'] ) { return null; }
		$row = json_decode( $raw, true, 12, JSON_THROW_ON_ERROR );
		return is_array( $row ) ? $row : null;
	} finally { fclose( $connection ); }
}

function socialSlug( mixed $value ): bool {
	return is_string( $value ) && preg_match( '/\A[a-z][a-z0-9_-]{0,63}\z/D', $value ) === 1;
}

function socialItem( mixed $value ): ?array {
	$keys = [ 'id', 'platform', 'account', 'identity', 'body', 'due_at', 'digest', 'state',
		'created_at', 'approved_at', 'attempt_at', 'reserved_microusd', 'remote_id', 'reason' ];
	if ( !is_array( $value ) || count( $value ) !== count( $keys ) ||
		array_diff( $keys, array_keys( $value ) ) ||
		!jobHex( $value['id'], 32 ) || !jobHex( $value['digest'], 64 ) ||
		!socialSlug( $value['platform'] ) || !socialSlug( $value['account'] ) ||
		!is_string( $value['body'] ) || strlen( $value['body'] ) > 2048 ||
		!in_array( $value['state'], [ 'draft', 'approved', 'sending', 'published',
			'failed', 'uncertain', 'cancelled', 'expired' ], true ) ) { return null; }
	foreach ( [ 'identity', 'remote_id' ] as $key ) {
		if ( $key === 'remote_id' && $value[$key] === null ) { continue; }
		if ( !is_string( $value[$key] ) || !preg_match( '/\A[A-Za-z0-9._:-]{1,128}\z/D', $value[$key] ) ) { return null; }
	}
	foreach ( [ 'due_at', 'created_at', 'approved_at', 'attempt_at', 'reserved_microusd' ] as $key ) {
		if ( !in_array( $key, [ 'due_at', 'created_at' ], true ) && $value[$key] === null ) { continue; }
		if ( !is_int( $value[$key] ) || $value[$key] < 0 || $value[$key] > 1099511627776 ) { return null; }
	}
	if ( !in_array( $value['reason'], [ null, 'missed_window', 'unknown_delivery',
		'provider_rejected_or_preflight_failed', 'operator_confirmed_published',
		'operator_confirmed_absence' ], true ) ) { return null; }
	if ( ( $value['reason'] === 'operator_confirmed_published' &&
		( $value['state'] !== 'published' || $value['remote_id'] === null ) ) ||
		( $value['reason'] === 'operator_confirmed_absence' &&
		( $value['state'] !== 'failed' || $value['remote_id'] !== null ) ) ) { return null; }
	return array_intersect_key( $value, array_flip( $keys ) );
}

function socialProject( mixed $response, string $operation, array $params ): array {
	$unknown = [ 'status' => 'unavailable' ];
	if ( !is_array( $response ) ) { return $unknown; }
	if ( in_array( $response['status'] ?? null,
		[ 'invalid_request', 'not_authorized', 'invalid_or_unavailable_publication', 'unavailable' ], true ) ) {
		return [ 'status' => $response['status'] ];
	}
	if ( ( $response['status'] ?? null ) !== 'ok' ) { return $unknown; }
	if ( $operation === 'discover' ) {
		if ( count( $response ) !== 5 || !socialSlug( $response['platform'] ?? null ) ||
			!socialSlug( $response['account'] ?? null ) || !is_bool( $response['publication_enabled'] ?? null ) ||
			!in_array( $response['approval'] ?? null, [ 'independent_local', 'independent_browser' ], true ) ) { return $unknown; }
		return $response;
	}
	if ( $operation === 'request_review' ) {
		$r = $response['review'] ?? null;
		$keys = [ 'id', 'approval_digest', 'count', 'created_at', 'expires_at', 'approved_at', 'review_url' ];
		if ( count( $response ) !== 2 || !is_array( $r ) || count( $r ) !== count( $keys ) ||
			array_diff( $keys, array_keys( $r ) ) || $r['id'] !== $params['id'] ||
			!jobHex( $r['approval_digest'], 64 ) || $r['count'] !== count( $params['ids'] ) ||
			!is_int( $r['created_at'] ) || $r['created_at'] <= 0 || $r['created_at'] > 1099511627776 ||
			!is_int( $r['expires_at'] ) || $r['expires_at'] !== $r['created_at'] + 1800 ||
			( $r['approved_at'] !== null && ( !is_int( $r['approved_at'] ) ||
				$r['approved_at'] < $r['created_at'] || $r['approved_at'] >= $r['expires_at'] ) ) ||
			!is_string( $r['review_url'] ) || strlen( $r['review_url'] ) > 300 ||
			!preg_match( '~\Ahttps://[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9][a-z0-9-]{0,62})+/review/' .
				$params['id'] . '\z~D', $r['review_url'] ) ) { return $unknown; }
		return [ 'status' => 'ok', 'review' => array_intersect_key( $r, array_flip( $keys ) ) ];
	}
	if ( $operation === 'list' ) {
		$items = $response['items'] ?? null;
		if ( count( $response ) !== 2 || !is_array( $items ) || !array_is_list( $items ) ||
			count( $items ) > $params['limit'] ) { return $unknown; }
		$projected = [];
		foreach ( $items as $item ) {
			$row = socialItem( $item );
			if ( $row === null ) { return $unknown; }
			$projected[] = $row;
		}
		return [ 'status' => 'ok', 'items' => $projected ];
	}
	$item = socialItem( $response['item'] ?? null );
	if ( count( $response ) !== 2 || $item === null || $item['id'] !== $params['id'] ) { return $unknown; }
	if ( $operation === 'draft' &&
		( $item['platform'] !== $params['platform'] || $item['account'] !== $params['account'] ||
			$item['due_at'] !== $params['due_at'] || $item['body'] !== $params['body'] ) ) { return $unknown; }
	if ( $operation === 'cancel' && $item['state'] !== 'cancelled' ) { return $unknown; }
	return [ 'status' => 'ok', 'item' => $item ];
}

function socialCall( Config $config, RequestContext $context, string $operation, array $params, Closure $exchange ): array {
	$scope = in_array( $operation, [ 'draft', 'cancel', 'request_review' ], true ) ? SOCIAL_MANAGE : SOCIAL_READ;
	$token = $context->getAccessToken();
	if ( !$config->socialEnabled || $token?->hasScope( SCOPE ) !== true || $token?->hasScope( $scope ) !== true ) {
		return [ 'status' => 'not_authorized' ];
	}
	if ( !in_array( $operation, [ 'discover', 'draft', 'status', 'list', 'cancel', 'request_review' ], true ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	if ( in_array( $operation, [ 'draft', 'status', 'cancel', 'request_review' ], true ) && !jobHex( $params['id'] ?? null, 32 ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	if ( $operation === 'request_review' ) {
		$ids = $params['ids'] ?? null;
		if ( !is_array( $ids ) || !array_is_list( $ids ) || count( $ids ) < 1 || count( $ids ) > 50 ) {
			return [ 'status' => 'invalid_request' ];
		}
		foreach ( $ids as $id ) {
			if ( !jobHex( $id, 32 ) ) { return [ 'status' => 'invalid_request' ]; }
		}
		if ( count( array_unique( $ids ) ) !== count( $ids ) ) { return [ 'status' => 'invalid_request' ]; }
	}
	if ( $operation === 'draft' && ( !socialSlug( $params['platform'] ?? null ) || !socialSlug( $params['account'] ?? null ) ||
		!is_string( $params['body'] ?? null ) || strlen( $params['body'] ) > 2048 ||
		!is_int( $params['due_at'] ?? null ) || $params['due_at'] <= 0 || $params['due_at'] > 1099511627776 ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	if ( $operation === 'list' && ( !is_int( $params['limit'] ?? null ) || $params['limit'] < 1 || $params['limit'] > 10 ||
		!is_int( $params['offset'] ?? null ) || $params['offset'] < 0 || $params['offset'] > 1000000 ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	try {
		return socialProject( $exchange( socialSocketDirectory(), [
			'version' => 1, 'operation' => $operation, 'owner' => jobOwner( $config ),
			'parameters' => (object)$params,
		] ), $operation, $params );
	} catch ( Throwable ) { return [ 'status' => 'unavailable' ]; }
}

function socialRegister( $server, Config $config, Closure $exchange ): void {
	$read = [ 'securitySchemes' => [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, SOCIAL_READ ] ] ] ];
	$manage = [ 'securitySchemes' => [ [ 'type' => 'oauth2', 'scopes' => [ SCOPE, SOCIAL_MANAGE ] ] ] ];
	$id = [ 'type' => 'string', 'pattern' => '^[a-f0-9]{32}$' ];
	$server->addTool(
		handler: static fn ( RequestContext $context ): array => socialCall( $config, $context, 'discover', [], $exchange ),
		name: 'wikidebates_social_discover',
		description: 'Discover the locally configured social platform and account. No publication or provider call.',
		annotations: new ToolAnnotations( readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [], 'additionalProperties' => false ], meta: $read
	)->addTool(
		handler: static fn ( RequestContext $context, string $id, string $platform, string $account, string $body, int $due_at ): array =>
			socialCall( $config, $context, 'draft', compact( 'id', 'platform', 'account', 'body', 'due_at' ), $exchange ),
		name: 'wikidebates_social_draft',
		description: 'Create an immutable draft for one specified account and UTC Unix due time. Reuse the same 32-hex id after uncertain delivery. This never approves or publishes.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'id' => $id, 'platform' => [ 'type' => 'string', 'maxLength' => 64 ],
			'account' => [ 'type' => 'string', 'maxLength' => 64 ],
			'body' => [ 'type' => 'string', 'maxLength' => 2048 ],
			'due_at' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 1099511627776 ],
		], 'required' => [ 'id', 'platform', 'account', 'body', 'due_at' ], 'additionalProperties' => false ], meta: $manage
	)->addTool(
		handler: static fn ( RequestContext $context, string $id ): array => socialCall( $config, $context, 'status', [ 'id' => $id ], $exchange ),
		name: 'wikidebates_social_status',
		description: 'Inspect the receipt of one own social publication. A sending or uncertain receipt is not evidence that no post was delivered.',
		annotations: new ToolAnnotations( readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [ 'id' => $id ], 'required' => [ 'id' ], 'additionalProperties' => false ], meta: $read
	)->addTool(
		handler: static fn ( RequestContext $context, int $limit = 10, int $offset = 0 ): array =>
			socialCall( $config, $context, 'list', compact( 'limit', 'offset' ), $exchange ),
		name: 'wikidebates_social_list',
		description: 'Read a bounded page of the own social publication calendar/receipts. No provider requests.',
		annotations: new ToolAnnotations( readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'limit' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 10, 'default' => 10 ],
			'offset' => [ 'type' => 'integer', 'minimum' => 0, 'maximum' => 1000000, 'default' => 0 ],
		], 'additionalProperties' => false ], meta: $read
	)->addTool(
		handler: static fn ( RequestContext $context, string $id ): array => socialCall( $config, $context, 'cancel', [ 'id' => $id ], $exchange ),
		name: 'wikidebates_social_cancel',
		description: 'Cancel an own draft or approved publication that has not been claimed. Does not delete published posts or interrupt a provider request.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [ 'id' => $id ], 'required' => [ 'id' ], 'additionalProperties' => false ], meta: $manage
	)->addTool(
		handler: static fn ( RequestContext $context, string $id, array $ids ): array =>
			socialCall( $config, $context, 'request_review', compact( 'id', 'ids' ), $exchange ),
		name: 'wikidebates_social_request_review',
		description: 'Prepare an expiring independent owner review of 1–50 exact existing draft IDs. Return an HTTPS review link for the human owner to open directly. Reuse the same review ID after an uncertain response. Never approves, publishes, or authenticates on the owner’s behalf. The link is not a credential.',
		annotations: new ToolAnnotations( readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false ),
		inputSchema: [ 'type' => 'object', 'properties' => [
			'id' => $id, 'ids' => [ 'type' => 'array', 'minItems' => 1, 'maxItems' => 50, 'uniqueItems' => true, 'items' => $id ],
		], 'required' => [ 'id', 'ids' ], 'additionalProperties' => false ], meta: $manage
	);
}
