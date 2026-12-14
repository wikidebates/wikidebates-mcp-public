<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use RuntimeException;
use Symfony\Component\HttpClient\HttpClient;
use Throwable;

require_once __DIR__ . '/github-minerva-protection.php';

/** Internal policy: only an operator-reviewed, pinned target; no caller inputs or routes. */
final class WorkflowDispatchPolicy {
	public const SCOPE = 'wikidebates:github:workflow:dispatch';
	public const PERMISSIONS = [ 'actions' => 'write', 'contents' => 'read', 'metadata' => 'read' ];
	private const FIELDS = [ 'name', 'repository_id', 'workflow_id', 'filename', 'head', 'workflow_blob', 'allow_private' ];

	public static function validTarget( mixed $target ): bool {
		return is_array( $target ) && count( $target ) === count( self::FIELDS ) &&
			!array_diff( array_keys( $target ), self::FIELDS ) &&
			is_string( $target['name'] ) && preg_match( '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z/D', $target['name'] ) &&
			is_int( $target['repository_id'] ) && $target['repository_id'] > 0 &&
			is_int( $target['workflow_id'] ) && $target['workflow_id'] > 0 &&
			is_string( $target['filename'] ) && preg_match( '/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.ya?ml\z/D', $target['filename'] ) &&
			is_string( $target['head'] ) && preg_match( '/\A[a-f0-9]{40}\z/D', $target['head'] ) &&
			is_string( $target['workflow_blob'] ) && preg_match( '/\A[a-f0-9]{40}\z/D', $target['workflow_blob'] ) &&
			is_bool( $target['allow_private'] );
	}

	public static function validAlias( mixed $alias ): bool {
		return is_string( $alias ) && preg_match( '/\A[a-z][a-z0-9-]{0,47}\z/D', $alias );
	}

	/** One fixed POST at most; verify the returned run, never retry an uncertain dispatch. */
	public static function dispatch( array $target, Closure $send ): array {
		$result = [ 'status' => 'invalid_request', 'dispatch_attempted' => false, 'run_id' => null ];
		if ( !self::validTarget( $target ) ) {
			return $result;
		}
		$result['status'] = 'unavailable';
		$fullName = GitHubRepositoryCreation::ORGANIZATION . '/' . $target['name'];
		$repo = '/repos/' . $fullName;
		$workflow = $repo . '/actions/workflows/' . $target['workflow_id'];
		$file = '.github/workflows/' . $target['filename'];
		try {
			[ $status, $data ] = $send( 'GET', $repo, null );
			if ( $status !== 200 || ( $data['id'] ?? null ) !== $target['repository_id'] ||
				( $data['full_name'] ?? null ) !== $fullName || ( $data['default_branch'] ?? null ) !== 'main' ||
				( $data['archived'] ?? null ) !== false || ( $data['disabled'] ?? null ) !== false ||
				!is_bool( $data['private'] ?? null )
			) {
				$result['status'] = 'target_unverified';
				return $result;
			}
			if ( $data['private'] && !$target['allow_private'] ) {
				$result['status'] = 'private_budget_not_approved';
				return $result;
			}
			[ $status, $data ] = $send( 'GET', $workflow, null );
			if ( $status !== 200 || ( $data['id'] ?? null ) !== $target['workflow_id'] ||
				( $data['path'] ?? null ) !== $file || ( $data['state'] ?? null ) !== 'active'
			) {
				$result['status'] = 'workflow_unverified';
				return $result;
			}
			[ $status, $data ] = $send( 'GET', $repo . '/contents/' . $file . '?ref=' . $target['head'], null );
			if ( $status !== 200 || ( $data['type'] ?? null ) !== 'file' || ( $data['path'] ?? null ) !== $file ||
				( $data['sha'] ?? null ) !== $target['workflow_blob']
			) {
				$result['status'] = 'workflow_unverified';
				return $result;
			}
			[ $status, $data ] = $send( 'GET', $repo . '/git/ref/heads/main', null );
			if ( $status !== 200 || ( $data['ref'] ?? null ) !== 'refs/heads/main' ||
				( $data['object']['type'] ?? null ) !== 'commit' || ( $data['object']['sha'] ?? null ) !== $target['head']
			) {
				$result['status'] = 'head_unverified';
				return $result;
			}
			// GitHub dispatch accepts a branch/tag, not an atomic expected-SHA lease.
			// The exact-head check is a preflight only. No privileged deployment target.
			$result['dispatch_attempted'] = true;
			$result['status'] = 'unknown';
			[ $status, $data ] = $send( 'POST', $workflow . '/dispatches', [ 'ref' => 'main' ] );
			if ( $status === 204 ) {
				$result['status'] = 'accepted_untracked';
			} elseif ( in_array( $status, [ 400, 401, 403, 404, 422 ], true ) ) {
				$result['status'] = 'rejected';
			} elseif ( $status === 200 && is_int( $data['workflow_run_id'] ?? null ) && $data['workflow_run_id'] > 0 ) {
				$result['run_id'] = $data['workflow_run_id'];
				$result['status'] = 'accepted_unverified';
				[ $status, $data ] = $send( 'GET', $repo . '/actions/runs/' . $result['run_id'], null );
				if ( $status === 200 ) {
					$result['status'] = ( $data['id'] ?? null ) === $result['run_id'] &&
						( $data['repository']['id'] ?? null ) === $target['repository_id'] &&
						( $data['head_repository']['id'] ?? null ) === $target['repository_id'] &&
						( $data['workflow_id'] ?? null ) === $target['workflow_id'] &&
						( $data['head_sha'] ?? null ) === $target['head'] &&
						( $data['head_branch'] ?? null ) === 'main' && ( $data['event'] ?? null ) === 'workflow_dispatch'
						? 'dispatched' : 'accepted_mismatch';
				}
			}
		} catch ( Throwable ) {
			// Preserve an already received run ID. Never re-send the POST.
		}
		return $result;
	}

	public static function outcomes(): array {
		return [ 'invalid_request', 'unavailable', 'permission_unavailable', 'scope_unverified',
			'target_unverified', 'private_budget_not_approved', 'workflow_unverified', 'head_unverified',
			'unknown', 'rejected', 'accepted_untracked', 'accepted_unverified', 'accepted_mismatch', 'dispatched' ];
	}

	/** Fixed scalar projection for both the tool response and its audit receipt. */
	public static function project( array $result ): array {
		$outcome = $result['status'] ?? 'unknown';
		$attempted = is_bool( $result['dispatch_attempted'] ?? null ) ? $result['dispatch_attempted'] : null;
		$id = is_int( $result['run_id'] ?? null ) && $result['run_id'] > 0 ? $result['run_id'] : null;
		$tracked = in_array( $outcome, [ 'dispatched', 'accepted_unverified', 'accepted_mismatch' ], true );
		$untracked = in_array( $outcome, [ 'rejected', 'accepted_untracked' ], true );
		if ( !in_array( $outcome, self::outcomes(), true ) ||
			( $tracked && ( $attempted !== true || $id === null ) ) ||
			( $untracked && ( $attempted !== true || $id !== null ) ) ||
			( !$tracked && !$untracked && $outcome !== 'unknown' && ( $attempted !== false || $id !== null ) )
		) {
			$outcome = 'unknown';
		}
		return [ 'outcome' => $outcome, 'dispatch_attempted' => $attempted, 'run_id' => $id,
			'token_revoked' => is_bool( $result['token_revoked'] ?? null ) ? $result['token_revoked'] : null ];
	}
}

/**
 * Internal GitHub adapter. This is NOT a registered MCP tool.
 * The reviewed operation dispatcher enforces the verified write scope before create().
 */
final readonly class GitHubRepositoryCreation {
	public const ORGANIZATION = 'wikidebates';
	public const APP_ID = InstallationProfile::GITHUB_APP_ID;
	public const INSTALLATION_ID = InstallationProfile::GITHUB_INSTALLATION_ID;
	public const WRITE_SCOPE = 'wikidebates:github:repository:create';
	public const SETTINGS_SCOPE = 'wikidebates:github:repository:settings:write';
	// Owner-approved installation ceiling, NOT permissions requested by any operation.
	// Keep organizational membership, secrets, environments and personal account permissions out.
	private const INSTALLATION_CEILING = [
		'repository_creation' => 'write',
		'metadata' => 'read',
		'administration' => 'write',
		'contents' => 'write',
		'actions' => 'write',
		'workflows' => 'write',
		'pull_requests' => 'write',
		'issues' => 'write',
		'checks' => 'write',
		'statuses' => 'write',
	];
	private const CREATION_PERMISSIONS = [ 'repository_creation' => 'write', 'metadata' => 'read' ];
	private const MERGE_SETTINGS_PERMISSIONS = [ 'administration' => 'write', 'metadata' => 'read' ];
	private const MINERVA_PROTECTION_PERMISSIONS = [ 'administration' => 'write', 'metadata' => 'read',
		'contents' => 'read', 'checks' => 'read' ];
	private const MERGE_FIELDS = [ 'allow_merge_commit', 'allow_squash_merge', 'allow_rebase_merge' ];
	private const API = 'https://api.github.com';
	private const API_VERSION = '2026-03-10';
	private \OpenSSLAsymmetricKey $key;

	/** @param Closure(string,string,string,?array):array $request Internal transport only. */
	public function __construct( string $pem, private Closure $request ) {
		$key = @openssl_pkey_get_private( $pem );
		$details = $key === false ? false : openssl_pkey_get_details( $key );
		if ( $key === false || $details === false ||
			$details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048
		) {
			throw new RuntimeException( 'Invalid GitHub App key.' );
		}
		$this->key = $key;
	}

	/** Production factory: the directory is fixed, not an MCP argument. */
	public static function production(): self {
		$dir = InstallationProfile::PRIVATE_ROOT . '/secrets';
		$path = $dir . '/github-app.pem';
		if ( !is_dir( $dir ) || is_link( $dir ) ||
			( fileperms( $dir ) & 0777 ) !== 0700 ||
			!is_file( $path ) || is_link( $path ) ||
			( fileperms( $path ) & 0777 ) !== 0600
		) {
			throw new RuntimeException( 'GitHub App key not provisioned securely.' );
		}
		$pem = @file_get_contents( $path, false, null, 0, 16385 );
		if ( $pem === false || strlen( $pem ) > 16384 ) {
			throw new RuntimeException( 'GitHub App key unavailable.' );
		}
		$client = HttpClient::create( [
			'timeout' => 5.0,
			'max_duration' => 12.0,
			'max_redirects' => 0,
			'verify_peer' => true,
			'verify_host' => true,
		] );
		return new self( $pem, static function (
			string $method, string $path, string $token, ?array $payload
		) use ( $client ): array {
			$options = [
				'headers' => [
					'Authorization' => 'Bearer ' . $token,
					'Accept' => 'application/vnd.github+json',
					'X-GitHub-Api-Version' => self::API_VERSION,
					'User-Agent' => 'Wikidebates-MCP',
				],
			];
			if ( $payload !== null ) {
				$options['json'] = $payload;
			}
			$response = $client->request( $method, self::API . $path, $options );
			$status = $response->getStatusCode();
			$content = $response->getContent( false );
			if ( strlen( $content ) > 524288 ) {
				throw new RuntimeException( 'GitHub response exceeds limit.' );
			}
			if ( $status === 204 && $content === '' ) {
				return [ $status, [] ];
			}
			$data = json_decode( $content, true, 64, JSON_THROW_ON_ERROR );
			if ( !is_array( $data ) ) {
				throw new RuntimeException( 'Invalid GitHub response.' );
			}
			// Do not treat an object (including {}) as an empty ruleset inventory.
			if ( $method === 'GET' && $status === 200 &&
				str_starts_with( $path, MinervaInitialProtection::PATH . '/rulesets?' ) &&
				!str_starts_with( ltrim( $content ), '[' )
			) {
				throw new RuntimeException( 'Invalid ruleset inventory.' );
			}
			return [ $status, $data ];
		} );
	}

	private static function base64url( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	private function jwt(): string {
		$now = time();
		$unsigned = self::base64url( '{"alg":"RS256","typ":"JWT"}' ) . '.' .
			self::base64url( json_encode( [
				'iat' => $now - 60,
				'exp' => $now + 480,
				'iss' => (string)self::APP_ID,
			], JSON_THROW_ON_ERROR ) );
		if ( !openssl_sign( $unsigned, $signature, $this->key, OPENSSL_ALGO_SHA256 ) ) {
			throw new RuntimeException( 'GitHub App signing failed.' );
		}
		return $unsigned . '.' . self::base64url( $signature );
	}

	private function send( string $method, string $path, string $token, ?array $body = null ): array {
		try {
			$result = ( $this->request )( $method, $path, $token, $body );
			if ( !is_int( $result[0] ?? null ) || $result[0] < 100 || $result[0] > 599 ||
				!is_array( $result[1] ?? null )
			) {
				throw new RuntimeException( 'Invalid GitHub response.' );
			}
			return $result;
		} catch ( Throwable ) {
			// Do not retain or serialize transport exceptions (they can contain credentials).
			throw new RuntimeException( 'GitHub transport unavailable.' );
		}
	}

	/** Accept only reviewed installation permissions, including a partial rollout. */
	private static function installationPermissionsValid( mixed $permissions ): bool {
		if ( !is_array( $permissions ) || ( $permissions['repository_creation'] ?? null ) !== 'write' ||
			( $permissions['metadata'] ?? null ) !== 'read'
		) {
			return false;
		}
		foreach ( $permissions as $permission => $level ) {
			$ceiling = self::INSTALLATION_CEILING[$permission] ?? null;
			if ( $ceiling === null || ( $level !== 'read' && !( $level === 'write' && $ceiling === 'write' ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** Compare the effective token permissions exactly, independent of JSON key order. */
	private static function tokenPermissionsMatch( mixed $actual, array $expected ): bool {
		if ( !is_array( $actual ) ) {
			return false;
		}
		ksort( $actual );
		ksort( $expected );
		return $actual === $expected;
	}

	private function installation( string $jwt ): array {
		[ $status, $data ] = $this->send( 'GET', '/app/installations/' . self::INSTALLATION_ID, $jwt );
		if ( $status !== 200 || ( $data['id'] ?? null ) !== self::INSTALLATION_ID ||
			( $data['app_id'] ?? null ) !== self::APP_ID ||
			( $data['account']['login'] ?? null ) !== self::ORGANIZATION ||
			( $data['account']['type'] ?? null ) !== 'Organization' ||
			!array_key_exists( 'suspended_at', $data ) || $data['suspended_at'] !== null ||
			!self::installationPermissionsValid( $data['permissions'] ?? null )
		) {
			throw new RuntimeException( 'GitHub installation identity or permissions not verified.' );
		}
		return $data;
	}

	private function token( string $jwt ): string {
		[ $status, $data ] = $this->send(
			'POST', '/app/installations/' . self::INSTALLATION_ID . '/access_tokens', $jwt,
			[ 'permissions' => self::CREATION_PERMISSIONS ]
		);
		$token = $data['token'] ?? null;
		if ( $status !== 201 || !is_string( $token ) ||
			!preg_match( '/\A[A-Za-z0-9_.-]{1,8192}\z/D', $token )
		) {
			throw new RuntimeException( 'GitHub installation token unavailable.' );
		}
		if ( !self::tokenPermissionsMatch( $data['permissions'] ?? null, self::CREATION_PERMISSIONS ) ) {
			$this->revoke( $token );
			throw new RuntimeException( 'GitHub installation token permissions not verified.' );
		}
		return $token;
	}

	private function revoke( string $token ): bool {
		try {
			[ $status ] = $this->send( 'DELETE', '/installation/token', $token );
			return $status === 204;
		} catch ( Throwable ) {
			return false;
		}
	}

	/** Does not create or alter any repository. Only an ephemeral token is minted and revoked. */
	public function check(): array {
		$jwt = $this->jwt();
		$installation = $this->installation( $jwt );
		$token = $this->token( $jwt );
		return [
			'status' => 'verified',
			'organization' => self::ORGANIZATION,
			'app_id' => self::APP_ID,
			'installation_id' => self::INSTALLATION_ID,
			'repository_creation' => 'write',
			'installation_permissions' => $installation['permissions'],
			'creation_token_permissions' => self::CREATION_PERMISSIONS,
			'token_revoked' => $this->revoke( $token ),
		];
	}

	/** Read-only inspection using a single-repository token. Administration:read only for explicit protection inspection. */
	public function inspect( string $name, bool $rules = false, bool $protection = false ): array {
		if ( !self::validInput( $name, '' ) ) {
			return [ 'status' => 'invalid_request' ];
		}
		$jwt = $this->jwt();
		$installation = $this->installation( $jwt );
		$fullName = self::ORGANIZATION . '/' . $name;
		$permissions = [ 'metadata' => 'read' ];
		if ( $protection ) {
			if ( !in_array( $installation['permissions']['administration'] ?? null, [ 'read', 'write' ], true ) ) {
				return [ 'status' => 'permission_unavailable' ];
			}
			$permissions['administration'] = 'read';
			$rules = true;
		}
		[ $status, $data ] = $this->send(
			'POST', '/app/installations/' . self::INSTALLATION_ID . '/access_tokens', $jwt,
			[ 'permissions' => $permissions, 'repositories' => [ $name ] ]
		);
		$token = $data['token'] ?? null;
		if ( $status !== 201 || !is_string( $token ) ||
			!preg_match( '/\A[A-Za-z0-9_.-]{1,8192}\z/D', $token )
		) {
			return [ 'status' => 'unavailable' ];
		}
		$result = [ 'status' => 'unavailable' ];
		try {
			// A token must be explicitly restricted to this repository and the exact read permissions.
			$repos = $data['repositories'] ?? null;
			$entry = is_array( $repos ) && count( $repos ) === 1 ? reset( $repos ) : null;
			if ( !self::tokenPermissionsMatch( $data['permissions'] ?? null, $permissions ) || !is_array( $entry ) ||
				!is_string( $entry['full_name'] ?? null ) || strcasecmp( $entry['full_name'], $fullName ) !== 0 ||
				!is_int( $entry['id'] ?? null ) || $entry['id'] <= 0
			) {
				return [ 'status' => 'scope_unverified', 'token_revoked' => $this->revoke( $token ) ];
			}
			$path = '/repos/' . self::ORGANIZATION . '/' . rawurlencode( $name );
			[ $status, $data ] = $this->send( 'GET', $path, $token );
			$branch = $data['default_branch'] ?? null;
			if ( $status !== 200 || !is_string( $data['full_name'] ?? null ) ||
				strcasecmp( $data['full_name'], $fullName ) !== 0 || ( $data['id'] ?? null ) !== $entry['id'] ||
				!is_string( $branch ) || $branch === '' || strlen( $branch ) > 250 ||
				preg_match( '/[\x00-\x20\x7f\\\\]/', $branch ) || str_contains( $branch, '..' )
			) {
				throw new RuntimeException( 'Repository identity or default branch unverified.' );
			}
			$result = [
				'status' => 'observed', 'repository' => $data['full_name'], 'id' => $entry['id'],
				'default_branch' => $branch,
				'merge_methods' => self::observedMergeMethods( $data ),
			];
			foreach ( [ 'private', 'archived', 'disabled', 'has_issues', 'has_wiki', 'has_projects', 'has_discussions' ] as $key ) {
				$result[$key] = is_bool( $data[$key] ?? null ) ? $data[$key] : null;
			}
			$result['visibility'] = in_array( $data['visibility'] ?? null, [ 'private', 'public', 'internal' ], true )
				? $data['visibility'] : null;
			if ( $rules ) {
				// This endpoint reports active rulesets, not legacy branch protection or inactive rulesets.
				[ $status, $rows ] = $this->send( 'GET', $path . '/rules/branches/' . rawurlencode( $branch ) . '?per_page=100&page=1', $token );
				$active = [];
				$valid = $status === 200 && array_is_list( $rows ) && count( $rows ) <= 100;
				if ( $valid ) {
					foreach ( $rows as $row ) {
						if ( !is_array( $row ) || !is_string( $row['type'] ?? null ) ||
							!preg_match( '/\A[a-z][a-z0-9_]{0,79}\z/D', $row['type'] )
						) {
							$valid = false;
							break;
						}
						$active[] = [
							'type' => $row['type'],
							'ruleset_id' => is_int( $row['ruleset_id'] ?? null ) ? $row['ruleset_id'] : null,
							'source_type' => in_array( $row['ruleset_source_type'] ?? null,
								[ 'Repository', 'Organization', 'Enterprise' ], true ) ? $row['ruleset_source_type'] : null,
						];
					}
				}
				$result['active_default_branch_rules'] = ( $valid ? [ 'status' => 'observed' ] :
					self::protectionFailure( $status, $rows ) ) + [
					'rules' => $valid ? $active : null,
					'may_have_more' => $valid ? count( $rows ) === 100 : null,
					'legacy_branch_protection_verified' => false,
				];
			}
			if ( $protection ) {
				$result['classic_protection'] = $this->classicProtection( $path, $branch, $token );
				$result['active_default_branch_rules']['legacy_branch_protection_verified'] =
					$result['classic_protection']['status'] === 'observed';
				$result['repository_rulesets'] = $this->rulesetInventory( $path, $token );
			}
		} catch ( Throwable ) {
			$result = [ 'status' => 'unavailable' ];
		}
		$result['token_revoked'] = $this->revoke( $token );
		return $result;
	}


	/** Classify known GitHub failures without returning untrusted error messages or headers.
	 * An unknown 403 must never be treated as proof of a plan restriction or missing protection.
	 */
	private static function protectionFailure( int $status, array $data ): array {
		$message = is_string( $data['message'] ?? null ) ? $data['message'] : '';
		$reason = match ( true ) {
			$status === 403 && in_array( $message, [
				'Upgrade to GitHub Pro or make this repository public to enable this feature.',
				'Upgrade to GitHub Team or make this repository public to enable this feature.',
			], true ) => 'plan_required',
			$status === 403 && $message === 'Resource not accessible by integration' => 'integration_access_denied',
			$status === 429 => 'rate_limited',
			$status === 401 => 'authentication_rejected',
			$status === 403 => 'forbidden',
			$status === 404 => 'not_found_or_hidden',
			default => 'unexpected_response',
		};
		return [ 'status' => 'unavailable', 'http_status' => $status, 'reason' => $reason ];
	}

	/** Fixed GET endpoints, with deliberately projected results. A 404 is not proof of no protection. */
	private function classicProtection( string $path, string $branch, string $token ): array {
		try {
			[ $status, $data ] = $this->send( 'GET',
				$path . '/branches/' . rawurlencode( $branch ) . '/protection', $token );
			if ( $status !== 200 || $data === [] || array_is_list( $data ) ||
				!is_array( $data['enforce_admins'] ?? null ) ||
				!is_bool( $data['enforce_admins']['enabled'] ?? null )
			) {
				return self::protectionFailure( $status, $data );
			}
			$result = [ 'status' => 'observed' ];
			foreach ( [ 'enforce_admins', 'required_linear_history', 'allow_force_pushes', 'allow_deletions',
				'required_conversation_resolution', 'lock_branch', 'required_signatures' ] as $key ) {
				$enabled = is_array( $data[$key] ?? null ) ? ( $data[$key]['enabled'] ?? null ) : null;
				$result[$key] = is_bool( $enabled ) ? $enabled : null;
			}
			$reviews = $data['required_pull_request_reviews'] ?? null;
			$count = is_array( $reviews ) ? ( $reviews['required_approving_review_count'] ?? null ) : null;
			$result['required_approving_review_count'] = is_int( $count ) && $count >= 0 ? $count : null;
			foreach ( [ 'dismiss_stale_reviews', 'require_code_owner_reviews', 'require_last_push_approval' ] as $key ) {
				$value = is_array( $reviews ) ? ( $reviews[$key] ?? null ) : null;
				$result[$key] = is_bool( $value ) ? $value : null;
			}
			$checks = $data['required_status_checks'] ?? null;
			$strict = is_array( $checks ) ? ( $checks['strict'] ?? null ) : null;
			$result['strict_status_checks'] = is_bool( $strict ) ? $strict : null;
			$contexts = is_array( $checks ) ? ( $checks['contexts'] ?? null ) : null;
			$result['required_status_check_context_count'] = is_array( $contexts ) && array_is_list( $contexts )
				? count( $contexts ) : null;
			return $result;
		} catch ( Throwable ) {
			return [ 'status' => 'unavailable' ];
		}
	}

	/** Inventory (including inherited rulesets), first page only; no bypass identities or raw rules. */
	private function rulesetInventory( string $path, string $token ): array {
		try {
			[ $status, $rows ] = $this->send( 'GET', $path . '/rulesets?includes_parents=true&per_page=100&page=1', $token );
			if ( $status !== 200 || !array_is_list( $rows ) || count( $rows ) > 100 ) {
				return self::protectionFailure( $status, $rows );
			}
			$result = [];
			foreach ( $rows as $row ) {
				if ( !is_array( $row ) || !is_int( $row['id'] ?? null ) || $row['id'] <= 0 ||
					!is_string( $row['name'] ?? null ) || strlen( $row['name'] ) > 255 ||
					preg_match( '/[\x00-\x1f\x7f]/', $row['name'] ) ||
					!in_array( $row['enforcement'] ?? null, [ 'active', 'evaluate', 'disabled', 'enabled' ], true )
				) {
					return [ 'status' => 'unavailable' ];
				}
				$result[] = [
					'id' => $row['id'], 'name' => $row['name'], 'enforcement' => $row['enforcement'],
					'source_type' => in_array( $row['source_type'] ?? null, [ 'Repository', 'Organization', 'Enterprise' ], true )
						? $row['source_type'] : null,
					'target' => in_array( $row['target'] ?? null, [ 'branch', 'tag', 'push' ], true ) ? $row['target'] : null,
				];
			}
			return [ 'status' => 'observed', 'rulesets' => $result, 'may_have_more' => count( $rows ) === 100 ];
		} catch ( Throwable ) {
			return [ 'status' => 'unavailable' ];
		}
	}


	/** Full, exact desired/expected state. Never accept arbitrary repository settings. */
	public static function normalizeMergeMethods( mixed $values ): ?array {
		if ( !is_array( $values ) || count( $values ) !== count( self::MERGE_FIELDS ) ||
			array_diff( array_keys( $values ), self::MERGE_FIELDS ) !== []
		) {
			return null;
		}
		return self::observedMergeMethods( $values );
	}

	private static function observedMergeMethods( array $data ): ?array {
		$result = [];
		foreach ( self::MERGE_FIELDS as $field ) {
			if ( !is_bool( $data[$field] ?? null ) ) {
				return null;
			}
			$result[$field] = $data[$field];
		}
		return $result;
	}

	/** Project one independently observed state, tied to the immutable repository ID. */
	private function observeMergeSettings( string $path, string $token, string $fullName, int $id ): ?array {
		[ $status, $data ] = $this->send( 'GET', $path, $token );
		if ( $status !== 200 || ( $data['id'] ?? null ) !== $id ||
			!is_string( $data['full_name'] ?? null ) || strcasecmp( $data['full_name'], $fullName ) !== 0 ||
			( $data['archived'] ?? null ) !== false || ( $data['disabled'] ?? null ) !== false
		) {
			return null;
		}
		return self::observedMergeMethods( $data );
	}

	/**
	 * Internal primitive; never registered directly as an MCP tool.
	 * The dispatcher enforces its own OAuth scope, explicit owner-approved target ID,
	 * validated expected and desired settings, and durable audit before invoking this primitive.
	 * No caller-supplied route, no branch protection or other repository setting changes.
	 */
	public function setMergeMethods( string $name, int $id, array $expected, array $desired ): array {
		$expected = self::normalizeMergeMethods( $expected );
		$desired = self::normalizeMergeMethods( $desired );
		if ( !self::validInput( $name, '' ) || $id <= 0 || $expected === null || $desired === null ||
			!in_array( true, $desired, true )
		) {
			return [ 'status' => 'invalid_request', 'patch_attempted' => false ];
		}
		$result = [ 'status' => 'unavailable', 'patch_attempted' => false ];
		$jwt = $this->jwt();
		$installation = $this->installation( $jwt );
		if ( ( $installation['permissions']['administration'] ?? null ) !== 'write' ) {
			return [ 'status' => 'permission_unavailable', 'patch_attempted' => false ];
		}
		$fullName = self::ORGANIZATION . '/' . $name;
		[ $status, $data ] = $this->send( 'POST', '/app/installations/' . self::INSTALLATION_ID . '/access_tokens', $jwt,
			[ 'permissions' => self::MERGE_SETTINGS_PERMISSIONS, 'repository_ids' => [ $id ] ] );
		$token = $data['token'] ?? null;
		if ( $status !== 201 || !is_string( $token ) ||
			!preg_match( '/\A[A-Za-z0-9_.-]{1,8192}\z/D', $token )
		) {
			return $result;
		}
		try {
			$repos = $data['repositories'] ?? null;
			$entry = is_array( $repos ) && count( $repos ) === 1 ? reset( $repos ) : null;
			if ( !self::tokenPermissionsMatch( $data['permissions'] ?? null, self::MERGE_SETTINGS_PERMISSIONS ) ||
				!is_array( $entry ) || ( $entry['id'] ?? null ) !== $id ||
				!is_string( $entry['full_name'] ?? null ) || strcasecmp( $entry['full_name'], $fullName ) !== 0
			) {
				$result['status'] = 'scope_unverified';
			} else {
				$path = '/repos/' . self::ORGANIZATION . '/' . rawurlencode( $name );
				$before = $this->observeMergeSettings( $path, $token, $fullName, $id );
				$result['before'] = $before;
				if ( $before === null ) {
					$result['status'] = 'unavailable';
				} elseif ( $before !== $expected ) {
					$result['status'] = 'conflict';
				} elseif ( $before === $desired ) {
					$result['status'] = 'unchanged';
					$result['after'] = $before;
				} else {
					// GitHub does not provide an atomic compare-and-swap here; this is a preflight.
					$result['patch_attempted'] = true;
					$result['status'] = 'unknown';
					$patchStatus = null;
					try {
						[ $patchStatus ] = $this->send( 'PATCH', $path, $token, $desired );
					} catch ( Throwable ) {
						// Ambiguous transport result: observe once, never replay the write.
					}
					$after = $this->observeMergeSettings( $path, $token, $fullName, $id );
					$result['after'] = $after;
					if ( $patchStatus === 200 && $after === $desired ) {
						$result['status'] = 'updated';
					} elseif ( in_array( $patchStatus, [ 400, 401, 403, 404, 422 ], true ) &&
						$after === $before
					) {
						$result['status'] = 'rejected';
					}
				}
			}
		} catch ( Throwable ) {
			$result['status'] = $result['patch_attempted'] ? 'unknown' : 'unavailable';
		} finally {
			$result['token_revoked'] = $this->revoke( $token );
		}
		return $result;
	}

	/** Fixed, additive initial protection only; caller enforces activation and audit. */
	public function createMinervaProtection( string $head ): array {
		$result = [ 'status' => 'unavailable', 'write_attempted' => false ];
		if ( !preg_match( '/\A[a-f0-9]{40}\z/D', $head ) ) {
			return [ 'status' => 'invalid_request', 'write_attempted' => false ];
		}
		$jwt = $this->jwt();
		$installation = $this->installation( $jwt );
		foreach ( self::MINERVA_PROTECTION_PERMISSIONS as $name => $level ) {
			$granted = $installation['permissions'][$name] ?? null;
			if ( $granted !== $level && !( $level === 'read' && $granted === 'write' ) ) {
				return [ 'status' => 'permission_unavailable', 'write_attempted' => false ];
			}
		}
		[ $status, $data ] = $this->send( 'POST', '/app/installations/' . self::INSTALLATION_ID . '/access_tokens', $jwt,
			[ 'permissions' => self::MINERVA_PROTECTION_PERMISSIONS,
				'repository_ids' => [ MinervaInitialProtection::REPOSITORY_ID ] ] );
		$token = $data['token'] ?? null;
		if ( $status !== 201 || !is_string( $token ) || !preg_match( '/\A[A-Za-z0-9_.-]{1,8192}\z/D', $token ) ) {
			return $result;
		}
		try {
			$repos = $data['repositories'] ?? null;
			$entry = is_array( $repos ) && count( $repos ) === 1 ? reset( $repos ) : null;
			if ( !self::tokenPermissionsMatch( $data['permissions'] ?? null, self::MINERVA_PROTECTION_PERMISSIONS ) ||
				!is_array( $entry ) || ( $entry['id'] ?? null ) !== MinervaInitialProtection::REPOSITORY_ID ||
				( $entry['full_name'] ?? null ) !== MinervaInitialProtection::REPOSITORY
			) {
				$result['status'] = 'scope_unverified';
			} else {
				// The internal policy owns every route and the only possible mutation.
				$result = MinervaInitialProtection::create( $head,
					fn ( string $method, string $path, ?array $body ): array => $this->send( $method, $path, $token, $body ) );
			}
		} catch ( Throwable ) {
			$result = [ 'status' => 'unknown', 'write_attempted' => null ];
		} finally {
			$result['token_revoked'] = $this->revoke( $token );
		}
		return $result;
	}

	/** Internally scoped installation token; no caller-supplied route or inputs. */
	public function dispatchWorkflow( array $target ): array {
		$result = [ 'status' => 'invalid_request', 'dispatch_attempted' => false, 'run_id' => null ];
		if ( !WorkflowDispatchPolicy::validTarget( $target ) ) {
			return $result;
		}
		$result['status'] = 'unavailable';
		try {
			$jwt = $this->jwt();
			$installation = $this->installation( $jwt );
			foreach ( WorkflowDispatchPolicy::PERMISSIONS as $name => $level ) {
				$granted = $installation['permissions'][$name] ?? null;
				if ( $granted !== $level && !( $level === 'read' && $granted === 'write' ) ) {
					$result['status'] = 'permission_unavailable';
					return $result;
				}
			}
			[ $status, $data ] = $this->send( 'POST', '/app/installations/' . self::INSTALLATION_ID . '/access_tokens', $jwt,
				[ 'permissions' => WorkflowDispatchPolicy::PERMISSIONS, 'repository_ids' => [ $target['repository_id'] ] ] );
		} catch ( Throwable ) {
			return $result;
		}
		$token = $data['token'] ?? null;
		if ( $status !== 201 || !is_string( $token ) || !preg_match( '/\A[A-Za-z0-9_.-]{1,8192}\z/D', $token ) ) {
			return $result;
		}
		try {
			$repos = $data['repositories'] ?? null;
			$entry = is_array( $repos ) && count( $repos ) === 1 ? reset( $repos ) : null;
			if ( !self::tokenPermissionsMatch( $data['permissions'] ?? null, WorkflowDispatchPolicy::PERMISSIONS ) ||
				!is_array( $entry ) || ( $entry['id'] ?? null ) !== $target['repository_id'] ||
				( $entry['full_name'] ?? null ) !== self::ORGANIZATION . '/' . $target['name']
			) {
				$result['status'] = 'scope_unverified';
			} else {
				$result = WorkflowDispatchPolicy::dispatch( $target,
					fn ( string $method, string $path, ?array $body ): array => $this->send( $method, $path, $token, $body ) );
			}
		} finally {
			$result['token_revoked'] = $this->revoke( $token );
		}
		return $result;
	}

	public static function validInput( string $name, string $description ): bool {
		return preg_match( '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z/D', $name ) === 1 &&
			!str_ends_with( strtolower( $name ), '.git' ) &&
			strlen( $description ) <= 350 && preg_match( '//u', $description ) === 1 &&
			preg_match( '/[\x00-\x1f\x7f]/', $description ) === 0;
	}

	/** Internal primitive only; the MCP boundary must authorize the caller. Never auto-retry. */
	public function create(
		string $name, string $description = '', bool $private = true, bool $autoInit = false
	): array {
		if ( !self::validInput( $name, $description ) ) {
			throw new RuntimeException( 'Invalid repository name or description.' );
		}
		$jwt = $this->jwt();
		$this->installation( $jwt );
		$token = $this->token( $jwt );
		$fullName = self::ORGANIZATION . '/' . $name;
		$result = [ 'status' => 'unknown', 'repository' => $fullName ];
		try {
			[ $status, $data ] = $this->send(
				'POST', '/orgs/' . self::ORGANIZATION . '/repos', $token,
				[ 'name' => $name, 'description' => $description, 'private' => $private, 'auto_init' => $autoInit ]
			);
			if ( $status === 201 && ( $data['full_name'] ?? null ) === $fullName &&
				( $data['private'] ?? null ) === $private && is_int( $data['id'] ?? null )
			) {
				$result = [
					'status' => 'created',
					'repository' => $fullName,
					'id' => $data['id'],
					'private' => $private,
					'url' => 'https://github.com/' . $fullName,
				];
			} elseif ( in_array( $status, [ 400, 401, 403, 404, 422 ], true ) ) {
				$result = [ 'status' => 'rejected', 'repository' => $fullName, 'http_status' => $status ];
			}
		} catch ( Throwable ) {
			// The POST may have succeeded before the connection failed. Check by name, never replay.
		} finally {
			$result['token_revoked'] = $this->revoke( $token );
		}
		return $result;
	}
}
