<?php
declare( strict_types = 1 );

use function Wikidebates\Mcp\Auth0Management\inspect;
use const Wikidebates\Mcp\Auth0Management\MANAGEMENT_SCOPES;
use const Wikidebates\Mcp\Auth0Management\RESOURCE;
use const Wikidebates\Mcp\Auth0Management\READ_SCOPE;
use const Wikidebates\Mcp\Auth0Management\WRITE_SCOPE;
use const Wikidebates\Mcp\Auth0Management\SETTINGS_SCOPE;
use const Wikidebates\Mcp\Auth0Management\WIKIDEBIA_SCOPE;

require_once __DIR__ . '/test-installation.php';
require __DIR__ . '/auth0-management-probe.php';

function check( bool $ok, string $message ): void {
	if ( !$ok ) {
		throw new RuntimeException( $message );
	}
}

$issuer = 'https://fixture.eu.auth0.com/';
$client = 'fixture_m2m';
$target = 'fixture_chatgpt';
$secret = 'synthetic-only-secret';
$token = 'synthetic-only-token';
$calls = [];
$mode = 'missing-write';
$request = static function ( string $method, string $path, ?string $bearer, ?array $body )
	use ( &$calls, &$mode, $issuer, $client, $target, $secret, $token ): array {
	$calls[] = [ $method, $path ];
	if ( $method === 'POST' ) {
		check( $path === 'oauth/token' && $bearer === null && $body === [
			'grant_type' => 'client_credentials', 'client_id' => $client, 'client_secret' => $secret,
			'audience' => $issuer . 'api/v2/', 'scope' => implode( ' ', MANAGEMENT_SCOPES ),
		], 'fixed management token request' );
		return [ 200, [ 'access_token' => $token, 'token_type' => 'Bearer',
			'scope' => implode( ' ', MANAGEMENT_SCOPES ) . ( $mode === 'excessive' ? ' update:clients' : '' ) ] ];
	}
	check( $method === 'GET' && $bearer === $token && $body === null, 'only GET after token issuance' );
	$url = parse_url( $path );
	parse_str( $url['query'] ?? '', $params );
	switch ( $url['path'] ) {
		case 'api/v2/clients/' . $target:
			check( !str_contains( $params['fields'], 'secret' ), 'do not request client secret field' );
			return [ 200, [ 'client_id' => $mode === 'wrong-client' ? 'wrong' : $target,
				'app_type' => 'native', 'is_first_party' => false,
				'grant_types' => [ 'authorization_code', 'refresh_token' ], 'token_endpoint_auth_method' => 'none',
				'client_secret' => $secret ] ];
		case 'api/v2/resource-servers':
			check( $params['identifiers'] === RESOURCE, 'exact API filter' );
			return [ 200, [ [ 'identifier' => $mode === 'wrong-api' ? 'other' : RESOURCE,
				'scopes' => array_merge( [ [ 'value' => READ_SCOPE ], [ 'value' => WRITE_SCOPE ] ],
					$mode === 'settings-undefined' ? [] : [ [ 'value' => SETTINGS_SCOPE ] ],
					$mode === 'wikidebia-undefined' ? [] : [ [ 'value' => WIKIDEBIA_SCOPE ] ] ),
				'enforce_policies' => true, 'signing_alg' => 'RS256', 'token_dialect' => 'rfc9068_profile',
				'allow_offline_access' => true, 'subject_type_authorization' => [ 'user' => [ 'policy' => 'require_client_grant' ] ],
				'signing_secret' => $secret ] ] ];
		case 'api/v2/client-grants':
			check( $params['audience'] === RESOURCE && $params['subject_type'] === 'user', 'exact user grant filters' );
			if ( isset( $params['default_for'] ) ) {
				check( $params['default_for'] === 'third_party_clients' && !isset( $params['client_id'] ), 'default grant filter' );
				return [ 200, [ [ 'audience' => RESOURCE, 'default_for' => 'third_party_clients',
					'scope' => $mode === 'default-settings' ? [ READ_SCOPE, WRITE_SCOPE, SETTINGS_SCOPE ] : [ READ_SCOPE ],
					'subject_type' => 'user', 'allow_all_scopes' => false ] ] ];
			}
			check( $params['client_id'] === $target, 'exact client grant filter' );
			if ( $mode === 'default' || $mode === 'default-settings' ) {
				return [ 200, [] ];
			}
			return [ 200, [ [ 'audience' => RESOURCE, 'client_id' => $target,
				'subject_type' => 'user', 'scope' => match ( $mode ) {
					'settings-success', 'settings-undefined' => [ READ_SCOPE, WRITE_SCOPE, SETTINGS_SCOPE ],
					'wikidebia-success', 'wikidebia-undefined' => [ READ_SCOPE, WIKIDEBIA_SCOPE ],
					'success', 'settings-missing' => [ READ_SCOPE, WRITE_SCOPE ],
					default => [ READ_SCOPE ],
				},
				'allow_all_scopes' => $mode === 'all-scopes' ] ] ];
		case 'api/v2/tenants/settings':
			return [ 200, [ 'resource_parameter_profile' => 'compatibility', 'unrelated' => $secret ] ];
	}
	throw new RuntimeException( 'unexpected route' );
};
foreach ( [ 'missing-write', 'success', 'default', 'settings-missing', 'settings-success',
	'settings-undefined', 'default-settings', 'all-scopes', 'wikidebia-success', 'wikidebia-undefined' ] as $mode ) {
	$calls = [];
	$result = inspect( $request, $issuer, $client, $secret, $target );
	check( $result['api']['github_scope_defined'] === true && $result['api']['rbac_enabled'] === true, 'API configuration' );
	check( $result['oauth_client']['github_scope_allowed_by_observed_grant'] ===
		in_array( $mode, [ 'success', 'settings-missing', 'settings-success', 'settings-undefined', 'default-settings', 'all-scopes' ], true ),
		'creation scope grant distinction' );
	check( $result['api']['github_settings_scope_defined'] === ( $mode !== 'settings-undefined' ),
		'settings scope definition is an independent observation' );
	check( $result['oauth_client']['github_settings_scope_allowed_by_observed_grant'] ===
		in_array( $mode, [ 'settings-success', 'settings-undefined', 'default-settings', 'all-scopes' ], true ),
		'settings scope grant distinction' );
	check( $result['api']['wikidebia_scope_defined'] === ( $mode !== 'wikidebia-undefined' ), 'Wikidebia independent API scope definition' );
	check( $result['oauth_client']['wikidebia_scope_allowed_by_observed_grant'] ===
		in_array( $mode, [ 'wikidebia-success', 'wikidebia-undefined', 'all-scopes' ], true ), 'Wikidebia user-grant observation' );
	if ( $mode === 'all-scopes' ) {
		check( $result['oauth_client']['explicit_user_grant']['all_scopes'] === true,
			'broad grant remains visible, never silently described as least privilege' );
	}
	check( $result['actual_user_token_verified'] === false && $result['user_permissions_verified'] === false, 'no unsupported authorization assertion' );
	check( count( $calls ) === ( in_array( $mode, [ 'default', 'default-settings' ], true ) ? 6 : 5 ), 'bounded call count' );
	check( !str_contains( json_encode( $result ), $secret ) && !str_contains( json_encode( $result ), $token ) &&
		!str_contains( json_encode( $result ), $target ), 'only projected diagnostic fields' );
}
foreach ( [ 'excessive', 'wrong-client', 'wrong-api' ] as $mode ) {
	$calls = [];
	$failed = false;
	try {
		inspect( $request, $issuer, $client, $secret, $target );
	} catch ( RuntimeException $e ) {
		$failed = true;
		check( str_starts_with( $e->getMessage(), 'auth0_' ), 'sanitized failure' );
	}
	check( $failed, 'mismatched or excessive access rejected' );
	if ( $mode === 'excessive' ) {
		check( count( $calls ) === 1, 'overprivileged token never used' );
	}
}
$calls = [];
try {
	inspect( $request, 'https://unrelated.example/', $client, $secret, $target );
	throw new LogicException( 'invalid issuer accepted' );
} catch ( RuntimeException ) {
	check( $calls === [], 'invalid issuer refused before network' );
}
echo "AUTH0_MANAGEMENT_PROBE_TEST=PASS\n";
