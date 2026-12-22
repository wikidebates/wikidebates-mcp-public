<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use Throwable;

require_once __DIR__ . '/installation.php';

/**
 * Internal fixed policy for the initial protection of the public Minerva fork.
 * Never register the HTTP transport or accept a caller-supplied rule/route.
 * The only production caller is the audited, privately enabled MCP dispatcher.
 */
final class MinervaInitialProtection {
	public const REPOSITORY_ID = InstallationProfile::MINERVA_REPOSITORY_ID;
	public const REPOSITORY = 'wikidebates/MinervaNeue';
	public const PATH = '/repos/' . self::REPOSITORY;
	private const CHECK_APP = 15368;
	private const CHECKS = [ 'php-lint (8.4)', 'php-lint (8.1)', 'javascript-unit',
		'farm-integration', 'minerva-search-http' ];

	/** Serialize this fixed operation on the MCP host; no caller-supplied path. */
	public static function withLocalLock( string $directory, Closure $apply, string $kind = 'minerva-protection' ): array {
		$unavailable = [ 'status' => 'lock_unavailable', 'write_attempted' => false ];
		if ( !in_array( $kind, [ 'minerva-protection', 'workflow-dispatch' ], true ) ) {
			return $unavailable;
		}
		$path = $directory . '/' . $kind . '.lock';
		clearstatcache( true );
		$dir = @lstat( $directory );
		if ( !$dir || ( $dir['mode'] & 0170777 ) !== 0040700 ||
			$dir['uid'] !== installationStateUid( __FILE__ ) || @realpath( $directory ) !== $directory
		) {
			return $unavailable;
		}
		// Exclusive creation, with mode 0600 even if the web worker's umask differs.
		$mask = umask( 0077 );
		try {
			$handle = @fopen( $path, 'x+b' );
		} finally {
			umask( $mask );
		}
		if ( $handle === false ) {
			clearstatcache( true );
			$entry = @lstat( $path );
			if ( !$entry || ( $entry['mode'] & 0170777 ) !== 0100600 ||
				$entry['uid'] !== $dir['uid'] || $entry['nlink'] !== 1
			) {
				return $unavailable;
			}
			$handle = @fopen( $path, 'r+b' );
		}
		if ( $handle === false ) {
			return $unavailable;
		}
		try {
			$info = fstat( $handle );
			clearstatcache( true );
			$entry = @lstat( $path );
			if ( !$info || !$entry || ( $info['mode'] & 0170777 ) !== 0100600 ||
				$info['uid'] !== $dir['uid'] || $info['nlink'] !== 1 ||
				$info['dev'] !== $entry['dev'] || $info['ino'] !== $entry['ino']
			) {
				return $unavailable;
			}
			if ( !flock( $handle, LOCK_EX | LOCK_NB ) ) {
				return [ 'status' => 'operation_busy', 'write_attempted' => false ];
			}
			return $apply();
		} finally {
			fclose( $handle );
		}
	}

	public static function policy(): array {
		return [
			'name' => 'protect-default',
			'target' => 'branch',
			'enforcement' => 'active',
			'bypass_actors' => [],
			'conditions' => [ 'ref_name' => [ 'include' => [ '~DEFAULT_BRANCH' ], 'exclude' => [] ] ],
			'rules' => [
				[ 'type' => 'deletion' ],
				[ 'type' => 'non_fast_forward' ],
				[ 'type' => 'pull_request', 'parameters' => [
					'allowed_merge_methods' => [ 'merge' ],
					'dismiss_stale_reviews_on_push' => false,
					'require_code_owner_review' => false,
					'require_last_push_approval' => false,
					'required_approving_review_count' => 0,
					'required_review_thread_resolution' => true,
				] ],
				[ 'type' => 'required_status_checks', 'parameters' => [
					'strict_required_status_checks_policy' => true,
					'do_not_enforce_on_create' => false,
					'required_status_checks' => array_map( static fn ( string $name ): array =>
						[ 'context' => $name, 'integration_id' => self::CHECK_APP ], self::CHECKS ),
				] ],
			],
		];
	}

	private static function matchesRepo( array $repo ): bool {
		return ( $repo['id'] ?? null ) === self::REPOSITORY_ID &&
			( $repo['full_name'] ?? null ) === self::REPOSITORY &&
			( $repo['private'] ?? null ) === false &&
			( $repo['visibility'] ?? null ) === 'public' &&
			( $repo['default_branch'] ?? null ) === 'main' &&
			( $repo['archived'] ?? null ) === false &&
			( $repo['disabled'] ?? null ) === false &&
			( $repo['allow_merge_commit'] ?? null ) === true;
	}

	private static function matchesChecks( array $data, string $head ): bool {
		$rows = $data['check_runs'] ?? null;
		if ( !is_array( $rows ) || !array_is_list( $rows ) || count( $rows ) >= 100 ||
			( $data['total_count'] ?? null ) !== count( $rows )
		) {
			return false;
		}
		$seen = [];
		foreach ( $rows as $row ) {
			$name = $row['name'] ?? null;
			if ( !in_array( $name, self::CHECKS, true ) ) {
				continue;
			}
			// Ambiguous duplicate or foreign check names fail closed.
			if ( isset( $seen[$name] ) || ( $row['head_sha'] ?? null ) !== $head ||
				( $row['app']['id'] ?? null ) !== self::CHECK_APP ||
				( $row['status'] ?? null ) !== 'completed' || ( $row['conclusion'] ?? null ) !== 'success'
			) {
				return false;
			}
			$seen[$name] = true;
		}
		return count( $seen ) === count( self::CHECKS );
	}

	public static function matchesPolicy( array $row, int $id ): bool {
		if ( $id <= 0 || ( $row['id'] ?? null ) !== $id ||
			( $row['source_type'] ?? null ) !== 'Repository' ||
			( $row['source'] ?? null ) !== self::REPOSITORY
		) {
			return false;
		}
		$policy = self::policy();
		foreach ( [ 'name', 'target', 'enforcement', 'bypass_actors' ] as $key ) {
			if ( ( $row[$key] ?? null ) !== $policy[$key] ) {
				return false;
			}
		}
		$refs = $row['conditions']['ref_name'] ?? null;
		if ( !is_array( $refs ) || ( $refs['include'] ?? null ) !== [ '~DEFAULT_BRANCH' ] ||
			( $refs['exclude'] ?? null ) !== [] || count( $row['conditions'] ) !== 1 ||
			!is_array( $row['rules'] ?? null ) || count( $row['rules'] ) !== count( $policy['rules'] )
		) {
			return false;
		}
		$rules = [];
		foreach ( $row['rules'] as $rule ) {
			$type = $rule['type'] ?? null;
			if ( !is_string( $type ) || isset( $rules[$type] ) ) {
				return false;
			}
			$rules[$type] = $rule;
		}
		foreach ( $policy['rules'] as $expected ) {
			$actual = $rules[$expected['type']] ?? null;
			if ( !is_array( $actual ) ) {
				return false;
			}
			foreach ( $expected['parameters'] ?? [] as $key => $value ) {
				$observed = $actual['parameters'][$key] ?? null;
				if ( $key === 'required_status_checks' ) {
					if ( !is_array( $observed ) || !array_is_list( $observed ) || count( $observed ) !== count( $value ) ) {
						return false;
					}
					$checks = [];
					foreach ( $observed as $check ) {
						$context = $check['context'] ?? null;
						if ( !is_string( $context ) || isset( $checks[$context] ) ||
							( $check['integration_id'] ?? null ) !== self::CHECK_APP
						) {
							return false;
						}
						$checks[$context] = true;
					}
					if ( array_diff( self::CHECKS, array_keys( $checks ) ) ) {
						return false;
					}
				} elseif ( $observed !== $value ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Use an already verified single-repository transport. Fixed endpoint and
	 * payload, no mutation before exact metadata/CI checks. Never auto-replay.
	 * The caller must persist a start audit before invoking this primitive.
	 *
	 * @param Closure(string,string,?array):array $request
	 */
	public static function create( string $expectedHead, Closure $request ): array {
		$result = [ 'status' => 'unavailable', 'write_attempted' => false ];
		if ( !preg_match( '/\A[a-f0-9]{40}\z/D', $expectedHead ) ) {
			return [ 'status' => 'invalid_request', 'write_attempted' => false ];
		}
		$inventory = self::PATH . '/rulesets?includes_parents=true&per_page=100&page=1';
		try {
			[ $code, $repo ] = $request( 'GET', self::PATH, null );
			if ( $code !== 200 || !self::matchesRepo( $repo ) ) {
				return $result;
			}
			[ $code, $branch ] = $request( 'GET', self::PATH . '/branches/main', null );
			if ( $code !== 200 || ( $branch['name'] ?? null ) !== 'main' ||
				( $branch['commit']['sha'] ?? null ) !== $expectedHead
			) {
				return [ 'status' => 'head_unverified', 'write_attempted' => false ];
			}
			if ( ( $branch['protected'] ?? null ) !== false ) {
				return [ 'status' => 'existing_protection', 'write_attempted' => false ];
			}
			[ $code, $rules ] = $request( 'GET', $inventory, null );
			if ( $code !== 200 || $rules !== [] ) {
				return [ 'status' => 'ruleset_inventory_not_empty_or_unavailable', 'write_attempted' => false ];
			}
			[ $code, $checks ] = $request( 'GET', self::PATH . '/commits/' . $expectedHead .
				'/check-runs?filter=latest&per_page=100&page=1', null );
			if ( $code !== 200 || !self::matchesChecks( $checks, $expectedHead ) ) {
				return [ 'status' => 'checks_unverified', 'write_attempted' => false ];
			}
			// Reobserve mutable guards immediately before the single write.
			[ $code, $branch ] = $request( 'GET', self::PATH . '/branches/main', null );
			if ( $code !== 200 || ( $branch['commit']['sha'] ?? null ) !== $expectedHead ||
				( $branch['protected'] ?? null ) !== false
			) {
				return [ 'status' => 'preflight_changed', 'write_attempted' => false ];
			}
			[ $code, $rules ] = $request( 'GET', $inventory, null );
			if ( $code !== 200 || $rules !== [] ) {
				return [ 'status' => 'preflight_changed', 'write_attempted' => false ];
			}
			$result = [ 'status' => 'unknown', 'write_attempted' => true ];
			[ $code, $created ] = $request( 'POST', self::PATH . '/rulesets', self::policy() );
			$id = $created['id'] ?? null;
			if ( $code !== 201 || !is_int( $id ) || $id <= 0 ) {
				// No retry: a transport failure or ambiguous reply may have applied the rule.
				return $result;
			}
			$result['ruleset_id'] = $id;
			[ $code, $observed ] = $request( 'GET', self::PATH . '/rulesets/' . $id, null );
			if ( $code === 200 && self::matchesPolicy( $observed, $id ) ) {
				[ $code, $active ] = $request( 'GET', self::PATH . '/rules/branches/main?per_page=100&page=1', null );
				if ( $code === 200 && is_array( $active ) && array_is_list( $active ) && count( $active ) < 100 ) {
					$types = [];
					foreach ( $active as $rule ) {
						if ( ( $rule['ruleset_id'] ?? null ) === $id && ( $rule['ruleset_source_type'] ?? null ) === 'Repository' &&
							is_string( $rule['type'] ?? null ) ) {
							$types[$rule['type']] = true;
						}
					}
					if ( count( $types ) === 4 && !array_diff( [ 'deletion', 'non_fast_forward', 'pull_request',
						'required_status_checks' ], array_keys( $types ) ) ) {
						$result['status'] = 'created';
					}
				}
			}
		} catch ( Throwable ) {
			// Never return remote error messages, exception text or arbitrary responses.
		}
		return $result;
	}
}
