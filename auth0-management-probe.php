<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp\Auth0Management;

use Closure;
use RuntimeException;
use Symfony\Component\HttpClient\HttpClient;
use Throwable;

use Wikidebates\Mcp\InstallationProfile;

require_once __DIR__ . '/installation.php';

const RESOURCE = InstallationProfile::RESOURCE;
const READ_SCOPE = 'wikidebates:diagnostics:read';
const WRITE_SCOPE = 'wikidebates:github:repository:create';
const SETTINGS_SCOPE = 'wikidebates:github:repository:settings:write';
const WIKIDEBIA_SCOPE = 'wikidebates:wikidebia:operate';
const MANAGEMENT_SCOPES = [ 'read:clients', 'read:resource_servers', 'read:client_grants', 'read:tenant_settings' ];
const PRIVATE_DIRECTORY = InstallationProfile::PRIVATE_ROOT;

function clientIdValid( string $value ): bool {
	return preg_match( '/\A[A-Za-z0-9_-]{1,255}\z/D', $value ) === 1;
}

function issuerValid( string $value ): bool {
	return preg_match( '~\Ahttps://[a-z0-9-]+(?:\.[a-z0-9-]+)*\.auth0\.com/\z~D', $value ) === 1;
}

function query( string $path, array $parameters ): string {
	return $path . '?' . http_build_query( $parameters, '', '&', PHP_QUERY_RFC3986 );
}

function boolField( array $row, string $key ): ?bool {
	return is_bool( $row[$key] ?? null ) ? $row[$key] : null;
}

function enumField( mixed $value, array $allowed ): ?string {
	return in_array( $value, $allowed, true ) ? $value : null;
}

/** Never forward response bodies, credentials or arbitrary remote exception text. */
function requestJson( Closure $request, string $method, string $path, ?string $token, ?array $body = null ): array {
	try {
		[ $status, $data ] = $request( $method, $path, $token, $body );
	} catch ( Throwable ) {
		throw new RuntimeException( 'auth0_transport_unavailable' );
	}
	if ( $status !== 200 || !is_array( $data ) ) {
		throw new RuntimeException( match ( $status ) {
			401 => 'auth0_authentication_rejected',
			403 => 'auth0_permission_denied',
			429 => 'auth0_rate_limited',
			default => 'auth0_unexpected_response',
		} );
	}
	return $data;
}

/** The query is filtered by the exact target audience and user-delegated access.
 * No global grant listing or management mutation is permitted.
 */
function userGrant( Closure $request, string $token, string $client, bool $default = false ): array {
	$filter = [ 'audience' => RESOURCE, 'subject_type' => 'user', 'per_page' => 100, 'page' => 0 ];
	$filter += $default ? [ 'default_for' => 'third_party_clients' ] : [ 'client_id' => $client ];
	$rows = requestJson( $request, 'GET', query( 'api/v2/client-grants', $filter ), $token );
	if ( !array_is_list( $rows ) || count( $rows ) > 1 ) {
		throw new RuntimeException( 'auth0_ambiguous_user_grant' );
	}
	if ( $rows === [] ) {
		return [ 'present' => false, 'read_allowed' => null, 'write_allowed' => null,
			'settings_allowed' => null, 'wikidebia_allowed' => null, 'all_scopes' => null ];
	}
	$row = $rows[0];
	if ( !is_array( $row ) || ( $row['audience'] ?? null ) !== RESOURCE ||
		( $default ? ( $row['default_for'] ?? null ) !== 'third_party_clients' : ( $row['client_id'] ?? null ) !== $client ) ||
		( isset( $row['subject_type'] ) && $row['subject_type'] !== 'user' ) ||
		!is_array( $row['scope'] ?? null )
	) {
		throw new RuntimeException( 'auth0_user_grant_identity_mismatch' );
	}
	$all = boolField( $row, 'allow_all_scopes' );
	return [
		'present' => true,
		'read_allowed' => $all === true || in_array( READ_SCOPE, $row['scope'], true ),
		'write_allowed' => $all === true || in_array( WRITE_SCOPE, $row['scope'], true ),
		'settings_allowed' => $all === true || in_array( SETTINGS_SCOPE, $row['scope'], true ),
		'wikidebia_allowed' => $all === true || in_array( WIKIDEBIA_SCOPE, $row['scope'], true ),
		'all_scopes' => $all,
	];
}

/** Standalone read-only diagnostic; no MCP endpoint or token passthrough. */
function inspect( Closure $request, string $issuer, string $client, string $secret, string $target ): array {
	if ( !issuerValid( $issuer ) || !clientIdValid( $client ) || !clientIdValid( $target ) ||
		$client === $target || preg_match( '/\A[\x21-\x7e]{16,4096}\z/D', $secret ) !== 1
	) {
		throw new RuntimeException( 'auth0_invalid_private_configuration' );
	}
	$issued = requestJson( $request, 'POST', 'oauth/token', null, [
		'grant_type' => 'client_credentials',
		'client_id' => $client,
		'client_secret' => $secret,
		'audience' => $issuer . 'api/v2/',
		'scope' => implode( ' ', MANAGEMENT_SCOPES ),
	] );
	$token = $issued['access_token'] ?? null;
	$scope = $issued['scope'] ?? null;
	if ( !is_string( $token ) || preg_match( '/\A[A-Za-z0-9._~+\/=-]{1,32768}\z/D', $token ) !== 1 ||
		strtolower( is_string( $issued['token_type'] ?? null ) ? $issued['token_type'] : '' ) !== 'bearer' ||
		!is_string( $scope )
	) {
		throw new RuntimeException( 'auth0_token_response_not_verified' );
	}
	$granted = array_values( array_unique( preg_split( '/ +/', trim( $scope ) ) ) );
	if ( array_diff( $granted, MANAGEMENT_SCOPES ) || array_diff( MANAGEMENT_SCOPES, $granted ) ) {
		throw new RuntimeException( 'auth0_management_scopes_not_exact' );
	}
	unset( $issued, $secret );

	$application = requestJson( $request, 'GET', query( 'api/v2/clients/' . rawurlencode( $target ), [
		'fields' => 'client_id,app_type,is_first_party,grant_types,token_endpoint_auth_method',
		'include_fields' => 'true',
	] ), $token );
	if ( ( $application['client_id'] ?? null ) !== $target ) {
		throw new RuntimeException( 'auth0_client_identity_mismatch' );
	}
	$apis = requestJson( $request, 'GET', query( 'api/v2/resource-servers', [
		'identifiers' => RESOURCE, 'per_page' => 100, 'page' => 0,
	] ), $token );
	if ( !array_is_list( $apis ) || count( $apis ) !== 1 || !is_array( $apis[0] ) ||
		( $apis[0]['identifier'] ?? null ) !== RESOURCE
	) {
		throw new RuntimeException( 'auth0_api_identity_mismatch' );
	}
	$api = $apis[0];
	if ( !is_array( $api['scopes'] ?? null ) ) {
		throw new RuntimeException( 'auth0_api_scope_shape_unavailable' );
	}
	$defined = array_column( array_filter( $api['scopes'], 'is_array' ), 'value' );
	$grant = userGrant( $request, $token, $target );
	$firstParty = boolField( $application, 'is_first_party' );
	$default = !$grant['present'] && $firstParty === false ? userGrant( $request, $token, $target, true ) : null;
	$tenant = requestJson( $request, 'GET', query( 'api/v2/tenants/settings', [
		'fields' => 'resource_parameter_profile', 'include_fields' => 'true',
	] ), $token );
	$policy = enumField( $api['subject_type_authorization']['user']['policy'] ?? null, [ 'allow_all', 'require_client_grant', 'deny_all' ] );
	$effectiveGrant = $grant['present'] ? $grant : ( $default['present'] ?? false ? $default : null );
	$types = is_array( $application['grant_types'] ?? null ) ? $application['grant_types'] : null;
	// Explicitly distinguish configuration observations from the actual OAuth request/token.
	return [
		'status' => 'observed',
		'management_scopes_verified' => true,
		'api' => [
			'identifier_matches' => true,
			'diagnostics_scope_defined' => in_array( READ_SCOPE, $defined, true ),
			'github_scope_defined' => in_array( WRITE_SCOPE, $defined, true ),
			'github_settings_scope_defined' => in_array( SETTINGS_SCOPE, $defined, true ),
			'wikidebia_scope_defined' => in_array( WIKIDEBIA_SCOPE, $defined, true ),
			'rbac_enabled' => boolField( $api, 'enforce_policies' ),
			'signing_algorithm' => enumField( $api['signing_alg'] ?? null, [ 'RS256', 'HS256', 'PS256', 'RS512' ] ),
			'token_dialect' => enumField( $api['token_dialect'] ?? null, [ 'rfc9068_profile', 'rfc9068_profile_authz', 'access_token', 'access_token_authz' ] ),
			'allow_offline_access' => boolField( $api, 'allow_offline_access' ),
			'user_access_policy' => $policy,
		],
		'oauth_client' => [
			'identity_matches' => true,
			'first_party' => $firstParty,
			'app_type' => enumField( $application['app_type'] ?? null, [ 'native', 'spa', 'regular_web', 'non_interactive' ] ),
			'authorization_code_allowed' => $types === null ? null : in_array( 'authorization_code', $types, true ),
			'refresh_token_allowed' => $types === null ? null : in_array( 'refresh_token', $types, true ),
			'token_endpoint_auth_method' => enumField( $application['token_endpoint_auth_method'] ?? null, [ 'none', 'client_secret_post', 'client_secret_basic', 'private_key_jwt' ] ),
			'explicit_user_grant' => $grant,
			'default_third_party_user_grant' => $default,
			'github_scope_allowed_by_observed_grant' => $effectiveGrant['write_allowed'] ?? null,
			'github_settings_scope_allowed_by_observed_grant' => $effectiveGrant['settings_allowed'] ?? null,
			'wikidebia_scope_allowed_by_observed_grant' => $effectiveGrant['wikidebia_allowed'] ?? null,
		],
		'tenant' => [
			'resource_parameter_profile' => enumField( $tenant['resource_parameter_profile'] ?? null, [ 'compatibility', 'strict', 'disabled' ] ),
		],
		'user_permissions_verified' => false,
		'actual_authorization_request_verified' => false,
		'actual_user_token_verified' => false,
	];
}

function privateFile( string $path, int $limit ): string {
	if ( !is_file( $path ) || is_link( $path ) ) {
		throw new RuntimeException( 'auth0_credentials_not_provisioned' );
	}
	$handle = @fopen( $path, 'rb' );
	if ( $handle === false ) {
		throw new RuntimeException( 'auth0_private_file_unavailable' );
	}
	try {
		$stat = fstat( $handle );
		if ( $stat === false || ( $stat['mode'] & 0170777 ) !== 0100600 || $stat['nlink'] !== 1 ||
			$stat['size'] > $limit || ( function_exists( 'posix_geteuid' ) && $stat['uid'] !== posix_geteuid() )
		) {
			throw new RuntimeException( 'auth0_private_file_permissions' );
		}
		$data = stream_get_contents( $handle, $limit + 1 );
		if ( !is_string( $data ) || strlen( $data ) > $limit ) {
			throw new RuntimeException( 'auth0_private_file_unavailable' );
		}
		return $data;
	} finally {
		fclose( $handle );
	}
}

function production(): array {
	$private = PRIVATE_DIRECTORY;
	foreach ( [ $private, $private . '/secrets' ] as $dir ) {
		if ( !is_dir( $dir ) || is_link( $dir ) || realpath( $dir ) !== $dir ||
			( fileperms( $dir ) & 0777 ) !== 0700 ) {
			throw new RuntimeException( 'auth0_private_directory_permissions' );
		}
	}
	$configPath = $private . '/config.php';
	privateFile( $configPath, 32768 );
	$config = require $configPath;
	$issuer = $config['issuer'] ?? null;
	$target = $config['allowed_client_id'] ?? null;
	if ( !is_string( $issuer ) || !issuerValid( $issuer ) || !is_string( $target ) || !clientIdValid( $target ) ) {
		throw new RuntimeException( 'auth0_invalid_private_configuration' );
	}
	$lines = explode( "\n", rtrim( privateFile( $private . '/secrets/auth0-management.credentials', 8192 ), "\r\n" ) );
	if ( count( $lines ) !== 2 ) {
		throw new RuntimeException( 'auth0_invalid_private_configuration' );
	}
	require_once $private . '/current/vendor/autoload.php';
	$http = HttpClient::create( [
		'timeout' => 5.0, 'max_duration' => 10.0, 'max_redirects' => 0,
		'verify_peer' => true, 'verify_host' => true, 'no_proxy' => '*',
	] );
	$request = static function ( string $method, string $path, ?string $token, ?array $body ) use ( $issuer, $http ): array {
		$options = [ 'headers' => [ 'Accept' => 'application/json' ] ];
		if ( $method === 'POST' && $path === 'oauth/token' && $token === null && $body !== null ) {
			$options['json'] = $body;
		} elseif ( $method === 'GET' && str_starts_with( $path, 'api/v2/' ) && $token !== null && $body === null ) {
			$options['headers']['Authorization'] = 'Bearer ' . $token;
		} else {
			throw new RuntimeException( 'auth0_unsupported_request' );
		}
		$response = $http->request( $method, $issuer . $path, $options );
		$status = $response->getStatusCode();
		if ( $status !== 200 ) {
			$response->cancel();
			return [ $status, [] ];
		}
		$raw = '';
		foreach ( $http->stream( $response ) as $chunk ) {
			$raw .= $chunk->getContent();
			if ( strlen( $raw ) > 262144 ) {
				$response->cancel();
				throw new RuntimeException( 'auth0_response_limit' );
			}
		}
		return [ $status, json_decode( $raw, true, 32, JSON_THROW_ON_ERROR ) ];
	};
	return inspect( $request, $issuer, $lines[0], $lines[1], $target );
}

// This file is CLI-only and never loaded by the public MCP service.
if ( PHP_SAPI !== 'cli' ) {
	http_response_code( 404 );
	exit( 1 );
}
if ( realpath( $_SERVER['SCRIPT_FILENAME'] ?? '' ) === __FILE__ ) {
	ini_set( 'display_errors', '0' );
	ini_set( 'log_errors', '0' );
	try {
		echo json_encode( production(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ), PHP_EOL;
	} catch ( Throwable $e ) {
		$reason = $e instanceof RuntimeException && preg_match( '/\Aauth0_[a-z_]{1,80}\z/D', $e->getMessage() )
			? $e->getMessage() : 'auth0_probe_unavailable';
		echo json_encode( [ 'status' => 'unavailable', 'reason' => $reason ] ), PHP_EOL;
		exit( 1 );
	}
}
