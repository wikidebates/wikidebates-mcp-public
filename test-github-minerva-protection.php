<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

require_once __DIR__ . '/test-installation.php';
require_once __DIR__ . '/github-repository.php';

function checkMinervaPolicy( bool $ok, string $label ): void {
	if ( !$ok ) {
		throw new \RuntimeException( $label );
	}
}

function testMinervaInitialProtection(): void {
	$p = MinervaInitialProtection::class;
	$head = str_repeat( 'a', 40 );
	$repo = [ 'id' => $p::REPOSITORY_ID, 'full_name' => $p::REPOSITORY, 'private' => false,
		'visibility' => 'public', 'default_branch' => 'main', 'archived' => false,
		'disabled' => false, 'allow_merge_commit' => true ];
	$branch = [ 'name' => 'main', 'commit' => [ 'sha' => $head ], 'protected' => false ];
	$policy = $p::policy();
	$rule = $policy + [ 'id' => 123, 'source_type' => 'Repository', 'source' => $p::REPOSITORY ];
	$checks = array_map( static fn ( array $c ): array => [ 'name' => $c['context'], 'head_sha' => $head,
		'app' => [ 'id' => $c['integration_id'] ], 'status' => 'completed', 'conclusion' => 'success' ],
		$policy['rules'][3]['parameters']['required_status_checks'] );
	$active = array_map( static fn ( array $r ): array => [ 'type' => $r['type'],
		'ruleset_id' => 123, 'ruleset_source_type' => 'Repository' ], $policy['rules'] );
	checkMinervaPolicy( $policy['bypass_actors'] === [] && $p::matchesPolicy( $rule, 123 ), 'exact initial policy' );
	foreach ( [ 'success', 'wrong_repo', 'private', 'wrong_head', 'protected', 'existing', 'check_failure',
		'check_app', 'check_missing', 'duplicate_check', 'inventory_incomplete', 'head_race', 'rules_race',
		'write_ambiguous', 'write_rejected', 'readback_bypass', 'readback_wrong_app', 'active_missing' ] as $mode ) {
		$posts = 0;
		$branchReads = 0;
		$inventoryReads = 0;
		$transport = static function ( string $method, string $path, ?array $payload )
			use ( $p, $head, $repo, $branch, $policy, $rule, $checks, $active, $mode,
				&$posts, &$branchReads, &$inventoryReads ): array {
			if ( $method === 'POST' ) {
				$posts++;
				checkMinervaPolicy( $path === $p::PATH . '/rulesets' && $payload === $policy, 'fixed POST payload' );
				if ( $mode === 'write_ambiguous' ) {
					throw new \RuntimeException( 'private response' );
				}
				return $mode === 'write_rejected' ? [ 422, [ 'message' => 'private response' ] ] : [ 201, $rule ];
			}
			checkMinervaPolicy( $method === 'GET' && $payload === null, 'read-only preflight' );
			if ( $path === $p::PATH ) {
				return [ 200, $mode === 'wrong_repo' ? array_replace( $repo, [ 'id' => 99 ] ) :
					( $mode === 'private' ? array_replace( $repo, [ 'private' => true ] ) : $repo ) ];
			}
			if ( $path === $p::PATH . '/branches/main' ) {
				$branchReads++;
				if ( $mode === 'wrong_head' || ( $mode === 'head_race' && $branchReads > 1 ) ) {
					$branch['commit']['sha'] = str_repeat( 'b', 40 );
				}
				if ( $mode === 'protected' ) {
					$branch['protected'] = true;
				}
				return [ 200, $branch ];
			}
			if ( $path === $p::PATH . '/rulesets?includes_parents=true&per_page=100&page=1' ) {
				$inventoryReads++;
				if ( $mode === 'inventory_incomplete' ) {
					return [ 403, [] ];
				}
				return [ 200, $mode === 'existing' || ( $mode === 'rules_race' && $inventoryReads > 1 ) ? [ $rule ] : [] ];
			}
			if ( $path === $p::PATH . '/commits/' . $head . '/check-runs?filter=latest&per_page=100&page=1' ) {
				switch ( $mode ) {
					case 'check_failure': $checks[0]['conclusion'] = 'failure'; break;
					case 'check_app': $checks[0]['app']['id'] = 999; break;
					case 'check_missing': array_pop( $checks ); break;
					case 'duplicate_check': $checks[] = $checks[0]; break;
				}
				return [ 200, [ 'total_count' => count( $checks ), 'check_runs' => $checks ] ];
			}
			if ( $path === $p::PATH . '/rulesets/123' ) {
				if ( $mode === 'readback_bypass' ) {
					$rule['bypass_actors'] = [ [ 'actor_id' => 1 ] ];
				}
				if ( $mode === 'readback_wrong_app' ) {
					$rule['rules'][3]['parameters']['required_status_checks'][0]['integration_id'] = 999;
				}
				return [ 200, $rule ];
			}
			if ( $path === $p::PATH . '/rules/branches/main?per_page=100&page=1' ) {
				return [ 200, $mode === 'active_missing' ? array_slice( $active, 1 ) : $active ];
			}
			throw new \RuntimeException( 'Unexpected request' );
		};
		$r = $p::create( $head, $transport );
		$attempted = in_array( $mode, [ 'success', 'write_ambiguous', 'write_rejected',
			'readback_bypass', 'readback_wrong_app', 'active_missing' ], true );
		checkMinervaPolicy( $r['write_attempted'] === $attempted && $posts === (int)$attempted &&
			( $r['status'] === 'created' ) === ( $mode === 'success' ) &&
			!str_contains( json_encode( $r ), 'private response' ), 'guarded policy: ' . $mode );
	}
	$r = $p::create( 'main', static fn () => throw new \LogicException( 'unexpected HTTP call' ) );
	checkMinervaPolicy( $r === [ 'status' => 'invalid_request', 'write_attempted' => false ], 'exact SHA required' );
	echo "Minerva initial protection: synthetic checks passed.\n";
}

testMinervaInitialProtection();

/** Synthetic transport tests for the actual scoped installation-token adapter. */
function testMinervaProtectionTokenAdapter(): void {
	$p = MinervaInitialProtection::class;
	$a = GitHubRepositoryCreation::class;
	$key = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
	checkMinervaPolicy( $key !== false && openssl_pkey_export( $key, $pem ), 'synthetic RSA key' );
	$needed = [ 'administration' => 'write', 'metadata' => 'read', 'contents' => 'read', 'checks' => 'read' ];
	$head = str_repeat( 'a', 40 );
	foreach ( [ 'success', 'no_admin', 'no_checks', 'wrong_id', 'wrong_repo', 'extra_permission', 'extra_repo', 'unavailable_token', 'preflight_throw' ] as $mode ) {
		$calls = [];
		$policyCalls = 0;
		$revokes = 0;
		$adapter = new GitHubRepositoryCreation( $pem, static function (
			string $method, string $path, string $token, ?array $body
		) use ( $p, $a, $mode, $needed, &$calls, &$policyCalls, &$revokes ): array {
			$calls[] = [ $method, $path ];
			if ( $method === 'GET' && $path === '/app/installations/' . $a::INSTALLATION_ID ) {
				$permissions = [ 'repository_creation' => 'write' ] + $needed;
				if ( $mode === 'no_admin' ) {
					$permissions['administration'] = 'read';
				}
				if ( $mode === 'no_checks' ) {
					unset( $permissions['checks'] );
				}
				return [ 200, [ 'id' => $a::INSTALLATION_ID, 'app_id' => $a::APP_ID,
					'account' => [ 'login' => 'wikidebates', 'type' => 'Organization' ],
					'suspended_at' => null, 'permissions' => $permissions ] ];
			}
			if ( $method === 'POST' && $path === '/app/installations/' . $a::INSTALLATION_ID . '/access_tokens' ) {
				checkMinervaPolicy( $body === [ 'permissions' => $needed,
					'repository_ids' => [ $p::REPOSITORY_ID ] ], 'minimal fixed Minerva token' );
				if ( $mode === 'unavailable_token' ) {
					return [ 403, [] ];
				}
				$repos = [ [ 'id' => $mode === 'wrong_id' ? 123 : $p::REPOSITORY_ID,
					'full_name' => $mode === 'wrong_repo' ? 'wikidebates/other' : $p::REPOSITORY ] ];
				if ( $mode === 'extra_repo' ) {
					$repos[] = [ 'id' => 123, 'full_name' => 'wikidebates/other' ];
				}
				return [ 201, [ 'token' => 'synthetic-token',
					'permissions' => $mode === 'extra_permission' ? $needed + [ 'actions' => 'write' ] : $needed,
					'repositories' => $repos ] ];
			}
			checkMinervaPolicy( $token === 'synthetic-token', 'only restricted token used for policy' );
			if ( $method === 'DELETE' && $path === '/installation/token' ) {
				$revokes++;
				return [ 204, [] ];
			}
			$policyCalls++;
			checkMinervaPolicy( $method === 'GET' && $path === $p::PATH, 'first policy call has fixed route' );
			if ( $mode === 'preflight_throw' ) {
				throw new \RuntimeException( 'never-emit' );
			}
			return [ 404, [] ];
		} );
		$result = $adapter->createMinervaProtection( $head );
		$hasToken = !in_array( $mode, [ 'no_admin', 'no_checks', 'unavailable_token' ], true );
		checkMinervaPolicy( $revokes === (int)$hasToken && $policyCalls === (int)in_array( $mode,
			[ 'success', 'preflight_throw' ], true ) && $result['write_attempted'] === false &&
			!str_contains( json_encode( $result ), 'never-emit' ), 'adapter gate and revocation: ' . $mode );
	}
	echo "Minerva scoped token adapter: synthetic checks passed.\n";
}
testMinervaProtectionTokenAdapter();

function testMinervaProtectionLock(): void {
	$directory = __DIR__ . '/.minerva-lock-test-' . bin2hex( random_bytes( 8 ) );
	mkdir( $directory, 0700 );
	$path = $directory . '/minerva-protection.lock';
	$calls = 0;
	$apply = static function () use ( &$calls ): array {
		$calls++;
		return [ 'status' => 'fixture' ];
	};
	try {
		checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'fixture' &&
			( fileperms( $path ) & 0777 ) === 0600, 'local lock created privately' );
		$handle = fopen( $path, 'r+b' );
		checkMinervaPolicy( flock( $handle, LOCK_EX | LOCK_NB ), 'hold fixture lock' );
		try {
			checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'operation_busy' &&
				$calls === 1, 'competing operation does not reach adapter' );
		} finally {
			fclose( $handle );
		}
		checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'fixture' &&
			$calls === 2, 'lock released after operation' );
		chmod( $path, 0644 );
		checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'lock_unavailable' &&
			$calls === 2, 'public lock refused' );
		chmod( $path, 0600 );
		link( $path, $directory . '/alias' );
		checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'lock_unavailable' &&
			$calls === 2, 'hardlinked lock refused' );
		unlink( $directory . '/alias' );
		unlink( $path );
		symlink( __FILE__, $path );
		checkMinervaPolicy( MinervaInitialProtection::withLocalLock( $directory, $apply )['status'] === 'lock_unavailable' &&
			$calls === 2, 'symlink lock refused' );
	} finally {
		@unlink( $directory . '/alias' );
		@unlink( $path );
		rmdir( $directory );
	}
	echo "Minerva local operation lock: synthetic checks passed.\n";
}
testMinervaProtectionLock();
