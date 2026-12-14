<?php
declare( strict_types = 1 );

use Wikidebates\Mcp\GitHubRepositoryCreation;
use Wikidebates\Mcp\WorkflowDispatchPolicy;

require_once __DIR__ . '/test-installation.php';
require __DIR__ . '/github-repository.php';

function check( bool $ok, string $label ): void {
	if ( !$ok ) {
		throw new RuntimeException( $label );
	}
}

function reject( Closure $test, string $label ): void {
	try {
		$test();
	} catch ( RuntimeException ) {
		return;
	}
	throw new RuntimeException( $label );
}

$key = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
check( $key !== false && openssl_pkey_export( $key, $pem ), 'generate synthetic key' );
$public = openssl_pkey_get_details( $key )['key'];
$permissions = [ 'repository_creation' => 'write', 'metadata' => 'read' ];
$installation = [
	'id' => GitHubRepositoryCreation::INSTALLATION_ID,
	'app_id' => GitHubRepositoryCreation::APP_ID,
	'account' => [ 'login' => 'wikidebates', 'type' => 'Organization' ],
	'suspended_at' => null,
	'permissions' => $permissions,
];
$expanded = $permissions + [
	'administration' => 'write', 'contents' => 'write', 'actions' => 'write',
	'workflows' => 'write', 'pull_requests' => 'write', 'issues' => 'write',
	'checks' => 'write', 'statuses' => 'write',
];
$fakeToken = 'synthetic-only-token';
$calls = [];
$mode = 'success';
$initialMergeMethods = [
	'allow_merge_commit' => true, 'allow_squash_merge' => true, 'allow_rebase_merge' => false,
];
$desiredMergeMethods = [
	'allow_merge_commit' => false, 'allow_squash_merge' => true, 'allow_rebase_merge' => false,
];
$mergeMethods = $initialMergeMethods;
$patches = 0;
$transport = static function ( string $method, string $path, string $token, ?array $body )
	use ( &$calls, &$mode, $installation, $permissions, $expanded, $fakeToken, $public,
		&$mergeMethods, &$patches, $desiredMergeMethods ): array {
	$calls[] = [ $method, $path, $body ];
	$installPath = '/app/installations/' . GitHubRepositoryCreation::INSTALLATION_ID;
	if ( $method === 'GET' && $path === $installPath ) {
		[ $head, $claims, $sig ] = explode( '.', $token );
		$decode = static fn ( string $s ): string => base64_decode( strtr( $s, '-_', '+/' ), true );
		check( openssl_verify( $head . '.' . $claims, $decode( $sig ), $public, OPENSSL_ALGO_SHA256 ) === 1,
			'JWT signature' );
		$header = json_decode( $decode( $head ), true, flags: JSON_THROW_ON_ERROR );
		$payload = json_decode( $decode( $claims ), true, flags: JSON_THROW_ON_ERROR );
		check( $header['alg'] === 'RS256' && $payload['iss'] === (string)GitHubRepositoryCreation::APP_ID &&
			$payload['iat'] <= time() && $payload['exp'] > time() &&
			$payload['exp'] - $payload['iat'] <= 600, 'JWT claims' );
		$data = $installation;
		if ( $mode === 'wrong-org' ) {
			$data['account']['login'] = 'another-org';
		} elseif ( $mode === 'expanded' || $mode === 'inspect-expanded' || ( str_starts_with( $mode, 'protect-' ) && $mode !== 'protect-missing' )
			|| ( str_starts_with( $mode, 'merge-' ) && $mode !== 'merge-missing' ) ) {
			$data['permissions'] = $expanded;
		} elseif ( $mode === 'partial' ) {
			$data['permissions']['administration'] = 'read';
			$data['permissions']['issues'] = 'write';
		} elseif ( $mode === 'unknown-permission' ) {
			$data['permissions']['secrets'] = 'write';
		} elseif ( $mode === 'organization-permission' ) {
			$data['permissions']['organization_administration'] = 'write';
		} elseif ( $mode === 'invalid-level' ) {
			$data['permissions']['metadata'] = 'write';
		} elseif ( $mode === 'missing-metadata' ) {
			unset( $data['permissions']['metadata'] );
		} elseif ( $mode === 'missing-permission' ) {
			unset( $data['permissions']['repository_creation'] );
		}
		return [ 200, $data ];
	}
	if ( $method === 'POST' && $path === $installPath . '/access_tokens' ) {
		if ( str_starts_with( $mode, 'merge-' ) ) {
			$requested = [ 'administration' => 'write', 'metadata' => 'read' ];
			check( $body === [ 'permissions' => $requested, 'repository_ids' => [ 123 ] ],
				'merge settings token requests only the intended repository ID and required permissions' );
			return [ 201, [
				'token' => $fakeToken,
				'permissions' => $mode === 'merge-excess' ? $requested + [ 'contents' => 'write' ] : $requested,
				'repositories' => [ [ 'id' => $mode === 'merge-wrong-token-id' ? 42 : 123,
					'full_name' => 'wikidebates/test-repo' ] ],
			] ];
		}
		if ( str_starts_with( $mode, 'protect-' ) ) {
			$requested = [ 'metadata' => 'read', 'administration' => 'read' ];
			check( $body === [ 'permissions' => $requested, 'repositories' => [ 'test-repo' ] ],
				'protection inspection requires exactly two read permissions, one repository' );
			return [ 201, [
				'token' => $fakeToken,
				'permissions' => $mode === 'protect-excess' ? [ 'metadata' => 'read', 'administration' => 'write' ] : $requested,
				'repositories' => [ [ 'id' => 123, 'full_name' => 'wikidebates/test-repo' ] ],
			] ];
		}
		if ( str_starts_with( $mode, 'inspect-' ) ) {
			check( $body === [ 'permissions' => [ 'metadata' => 'read' ], 'repositories' => [ 'test-repo' ] ],
				'single repository metadata-only token request' );
			$entries = [ [ 'id' => 123, 'full_name' => 'wikidebates/test-repo' ] ];
			return [ 201, [ 'token' => $fakeToken,
				'permissions' => $mode === 'inspect-excessive' ? $permissions : [ 'metadata' => 'read' ],
				'repositories' => $mode === 'inspect-wrong-repo' ? [ [ 'id' => 1, 'full_name' => 'other/repo' ] ] : $entries,
			] ];
		}
		check( $body === [ 'permissions' => $permissions ], 'narrow token permissions' );
		return [ 201, [
			'token' => $fakeToken,
			'permissions' => match ( $mode ) {
				'token-admin' => $permissions + [ 'administration' => 'write' ],
				'token-expanded' => $expanded,
				'token-missing' => [ 'repository_creation' => 'write' ],
				'token-reversed' => array_reverse( $permissions, true ),
				default => $permissions,
			},
		] ];
	}
	check( $token === $fakeToken, 'installation token only' );
	if ( str_starts_with( $mode, 'merge-' ) && $path === '/repos/wikidebates/test-repo' ) {
		if ( $method === 'GET' ) {
			if ( $mode === 'merge-readback-error' && $patches > 0 ) {
				throw new RuntimeException( 'Synthetic transport error ' . $fakeToken );
			}
			return [ 200, [ 'id' => $mode === 'merge-wrong-repo-id' ? 42 : 123, 'full_name' => 'wikidebates/test-repo',
				'archived' => $mode === 'merge-archived', 'disabled' => false,
				'temp_clone_token' => $fakeToken ] + ( $mode === 'merge-incomplete' ? [] : $mergeMethods ) ];
		}
		if ( $method === 'PATCH' ) {
			$patches++;
			check( $body === $desiredMergeMethods, 'PATCH contains only the three desired merge methods' );
			if ( $mode === 'merge-rejected' ) {
				return [ 422, [ 'message' => $fakeToken ] ];
			}
			if ( $mode !== 'merge-readback-mismatch' ) {
				$mergeMethods = $body;
			}
			if ( $mode === 'merge-ambiguous' ) {
				throw new RuntimeException( 'Synthetic ambiguous response ' . $fakeToken );
			}
			return [ 200, [ 'raw' => $fakeToken ] ];
		}
	}
	if ( $method === 'GET' && $path === '/repos/wikidebates/test-repo' ) {
		return [ 200, [ 'id' => $mode === 'inspect-mismatch' ? 42 : 123, 'full_name' => 'wikidebates/test-repo',
			'default_branch' => 'main', 'private' => true, 'visibility' => 'private', 'archived' => false,
			'temp_clone_token' => $fakeToken ] ];
	}
	if ( $method === 'GET' && in_array( $path, [
		'/repos/wikidebates/test-repo/rules/branches/main?per_page=100&page=1',
		'/repos/wikidebates/test-repo/branches/main/protection',
		'/repos/wikidebates/test-repo/rulesets?includes_parents=true&per_page=100&page=1',
	], true ) ) {
		$failure = match ( $mode ) {
			'protect-plan-pro' => [ 403, 'Upgrade to GitHub Pro or make this repository public to enable this feature.' ],
			'protect-plan-team' => [ 403, 'Upgrade to GitHub Team or make this repository public to enable this feature.' ],
			'protect-integration' => [ 403, 'Resource not accessible by integration' ],
			'protect-forbidden' => [ 403, $fakeToken ],
			'protect-rate-limited' => [ 429, $fakeToken ],
			'protect-hidden' => [ 404, $fakeToken ],
			'protect-malformed' => [ 200, $fakeToken ],
			default => null,
		};
		if ( $failure !== null ) {
			return [ $failure[0], [ 'message' => $failure[1], 'untrusted' => $fakeToken ] ];
		}
	}
	if ( $method === 'GET' && $path === '/repos/wikidebates/test-repo/rules/branches/main?per_page=100&page=1' ) {
		return $mode === 'inspect-rules-denied' ? [ 403, [] ] :
			[ 200, [ [ 'type' => 'pull_request', 'ruleset_id' => 1, 'ruleset_source_type' => 'Organization',
				'raw' => $fakeToken ] ] ];
	}
	if ( $method === 'GET' && $path === '/repos/wikidebates/test-repo/branches/main/protection' ) {
		if ( $mode === 'protect-denied' ) {
			return [ 404, [ 'message' => $fakeToken ] ];
		}
		return [ 200, [ 'enforce_admins' => [ 'enabled' => true ],
			'allow_force_pushes' => [ 'enabled' => false ],
			'required_pull_request_reviews' => [ 'required_approving_review_count' => 2 ],
			'required_status_checks' => [ 'strict' => true, 'contexts' => [ 'Verify' ] ],
			'restrictions' => [ 'users' => [ [ 'login' => $fakeToken ] ] ] ] ];
	}
	if ( $method === 'GET' && $path === '/repos/wikidebates/test-repo/rulesets?includes_parents=true&per_page=100&page=1' ) {
		if ( $mode === 'protect-invalid-ruleset' ) {
			return [ 200, [ [ 'id' => 0, 'name' => 'bad', 'enforcement' => 'active' ] ] ];
		}
		return [ 200, [ [ 'id' => 45, 'name' => 'Review', 'enforcement' => 'active',
			'source_type' => 'Organization', 'target' => 'branch', 'bypass_actors' => [ $fakeToken ] ] ] ];
	}
	if ( $method === 'POST' && $path === '/orgs/wikidebates/repos' ) {
		check( $body['name'] === 'test-repo' && $body['description'] === '' && $body['auto_init'] === false,
			'fixed operation and validated payload' );
		if ( $mode === 'ambiguous' ) {
			throw new RuntimeException( 'Secret diagnostic: ' . $fakeToken );
		}
		if ( $mode === 'duplicate' ) {
			return [ 422, [ 'message' => $fakeToken ] ];
		}
		return [ 201, [ 'id' => 123, 'full_name' => 'wikidebates/test-repo', 'private' => $body['private'] ] ];
	}
	if ( $method === 'DELETE' && $path === '/installation/token' ) {
		return [ $mode === 'revoke-failure' ? 500 : 204, [] ];
	}
	throw new RuntimeException( 'Unexpected request' );
};
$client = new GitHubRepositoryCreation( $pem, $transport );
$report = $client->check();
check( $report['status'] === 'verified' && $report['token_revoked'] === true && count( $calls ) === 3,
	'probe does not create repositories' );
check( !str_contains( json_encode( $report ), $fakeToken ), 'probe does not leak token' );

foreach ( [ '../escape', 'another/repo', 'x.git', 'has space', '' ] as $invalid ) {
	$calls = [];
	reject( static fn () => $client->create( $invalid ), 'invalid names rejected' );
	check( $calls === [], 'invalid input never reaches GitHub' );
}
foreach ( [ 'wrong-org', 'unknown-permission', 'organization-permission', 'invalid-level', 'missing-metadata',
	'missing-permission', 'token-admin', 'token-expanded', 'token-missing' ] as $mode ) {
	$calls = [];
	reject( static fn () => $client->create( 'test-repo' ), 'invalid permissions or account rejected' );
	check( !in_array( '/orgs/wikidebates/repos', array_column( $calls, 1 ), true ), 'no unauthorized creation' );
	if ( str_starts_with( $mode, 'token-' ) ) {
		check( count( $calls ) === 3 && $calls[2][0] === 'DELETE' && $calls[2][1] === '/installation/token',
			'excess or insufficient token revoked before any repository request' );
	} else {
		check( count( $calls ) === 1, 'unexpected installation grant rejected before token mint' );
	}
}
foreach ( [ 'expanded', 'partial', 'token-reversed' ] as $mode ) {
	$calls = [];
	$report = $client->check();
	check( $report['status'] === 'verified' && $report['creation_token_permissions'] === $permissions &&
		$report['token_revoked'] && count( $calls ) === 3, 'approved installation expansion preserves narrow token' );
	check( $mode !== 'expanded' || $report['installation_permissions'] === $expanded,
		'operator probe reports actual approved installation permissions' );
	$calls = [];
	check( $client->create( 'test-repo' )['status'] === 'created' && count( $calls ) === 4,
		'creation succeeds unchanged with approved installation grants or reordered token permissions' );
}
foreach ( [ 'success', 'duplicate', 'ambiguous', 'revoke-failure' ] as $mode ) {
	$calls = [];
	$result = $client->create( 'test-repo' );
	$expected = match ( $mode ) {
		'duplicate' => 'rejected',
		'ambiguous' => 'unknown',
		default => 'created',
	};
	check( $result['status'] === $expected, 'outcome classification' );
	check( count( array_filter( $calls, static fn ( array $call ): bool =>
		$call[1] === '/orgs/wikidebates/repos' ) ) === 1, 'never retry creation' );
	check( $result['token_revoked'] === ( $mode !== 'revoke-failure' ), 'revocation reported accurately' );
	check( !str_contains( json_encode( $result ), $fakeToken ), 'no raw response or token leakage' );
	if ( $expected === 'created' ) {
		check( $result['private'] === true, 'private by default' );
	}
}
$mode = 'success';
check( $client->create( 'test-repo', private: false )['private'] === false, 'explicit public creation' );
reject( static fn () => new GitHubRepositoryCreation( 'not-a-key', $transport ), 'invalid key rejected' );

foreach ( [ 'inspect-success', 'inspect-expanded', 'inspect-excessive', 'inspect-wrong-repo', 'inspect-mismatch', 'inspect-rules-denied' ] as $mode ) {
	$calls = [];
	$result = $client->inspect( 'test-repo', true );
	$expected = match ( $mode ) {
		'inspect-excessive', 'inspect-wrong-repo' => 'scope_unverified',
		'inspect-mismatch' => 'unavailable',
		default => 'observed',
	};
	check( $result['status'] === $expected && $result['token_revoked'] === true, 'inspection classification and revocation' );
	check( count( array_filter( $calls, static fn ( array $call ): bool =>
		$call[0] === 'DELETE' && $call[1] === '/installation/token' ) ) === 1, 'revoke once' );
	check( !in_array( '/orgs/wikidebates/repos', array_column( $calls, 1 ), true ) &&
		!str_contains( json_encode( $result ), $fakeToken ), 'inspection never mutates repository or leaks token' );
	if ( $expected === 'observed' ) {
		check( $result['private'] && $result['active_default_branch_rules']['legacy_branch_protection_verified'] === false &&
			$result['active_default_branch_rules']['status'] === ( $mode === 'inspect-rules-denied' ? 'unavailable' : 'observed' ),
			'active rules distinguished from legacy protection and unavailable data' );
	} elseif ( $expected === 'scope_unverified' ) {
		check( count( $calls ) === 3, 'no metadata request with unverified token scope' );
	}
}
foreach ( [ 'protect-success', 'protect-missing', 'protect-excess', 'protect-denied', 'protect-invalid-ruleset' ] as $mode ) {
	$calls = [];
	$result = $client->inspect( 'test-repo', true, true );
	$expected = match ( $mode ) {
		'protect-missing' => 'permission_unavailable',
		'protect-excess' => 'scope_unverified',
		default => 'observed',
	};
	check( $result['status'] === $expected, 'protection inspection classification' );
	if ( $mode === 'protect-missing' ) {
		check( count( $calls ) === 1, 'no token minted without administration read grant' );
	} else {
		check( $result['token_revoked'] === true && count( array_filter( $calls,
			static fn ( array $call ): bool => $call[0] === 'DELETE' && $call[1] === '/installation/token' ) ) === 1,
			'protection token revoked once' );
	}
	if ( $expected === 'observed' ) {
		check( $result['classic_protection']['status'] === ( $mode === 'protect-denied' ? 'unavailable' : 'observed' ),
			'404 is unavailable rather than proof of absent protections' );
		check( $result['active_default_branch_rules']['legacy_branch_protection_verified'] === ( $mode !== 'protect-denied' ),
			'legacy protection observation accurately classified' );
		check( $result['repository_rulesets']['status'] === ( $mode === 'protect-invalid-ruleset' ? 'unavailable' : 'observed' ),
			'ruleset validation independent of classic protection' );
		if ( $mode === 'protect-success' ) {
			check( $result['classic_protection']['required_approving_review_count'] === 2 &&
				$result['classic_protection']['allow_force_pushes'] === false &&
				$result['classic_protection']['required_status_check_context_count'] === 1 &&
				$result['repository_rulesets']['rulesets'][0]['source_type'] === 'Organization',
				'project protection settings and inherited rulesets' );
		}
	}
	foreach ( $calls as [ $method, $path ] ) {
		check( $method === 'GET' || ( $method === 'POST' && str_ends_with( $path, '/access_tokens' ) ) ||
			( $method === 'DELETE' && $path === '/installation/token' ), 'read-only GitHub routes' );
	}
	check( !str_contains( json_encode( $result ), $fakeToken ), 'no raw errors or actor details' );
	if ( $mode === 'protect-excess' ) {
		check( count( $calls ) === 3, 'excessive admin token revoked before repo requests' );
	}
}
foreach ( [
	'protect-plan-pro' => [ 403, 'plan_required' ],
	'protect-plan-team' => [ 403, 'plan_required' ],
	'protect-integration' => [ 403, 'integration_access_denied' ],
	'protect-forbidden' => [ 403, 'forbidden' ],
	'protect-rate-limited' => [ 429, 'rate_limited' ],
	'protect-hidden' => [ 404, 'not_found_or_hidden' ],
	'protect-malformed' => [ 200, 'unexpected_response' ],
] as $mode => [ $status, $reason ] ) {
	$calls = [];
	$result = $client->inspect( 'test-repo', true, true );
	check( $result['status'] === 'observed' && $result['token_revoked'] === true,
		'metadata remains available when protection requests fail' );
	foreach ( [ 'active_default_branch_rules', 'classic_protection', 'repository_rulesets' ] as $field ) {
		check( $result[$field]['status'] === 'unavailable' &&
			$result[$field]['http_status'] === $status && $result[$field]['reason'] === $reason,
			'only recognized protection failure reason: ' . $mode . ' ' . $field );
	}
	check( !$result['active_default_branch_rules']['legacy_branch_protection_verified'] &&
		$result['active_default_branch_rules']['rules'] === null &&
		!str_contains( json_encode( $result ), $fakeToken ), 'no false unprotected result or remote message leak' );
	check( count( $calls ) === 7 && $calls[1][2]['permissions'] === [
		'metadata' => 'read', 'administration' => 'read' ],
		'no retry, escalation or new route following a refusal' );
}
foreach ( [
	'merge-success' => [ 'updated', true ],
	'merge-noop' => [ 'unchanged', false ],
	'merge-conflict' => [ 'conflict', false ],
	'merge-missing' => [ 'permission_unavailable', false ],
	'merge-excess' => [ 'scope_unverified', false ],
	'merge-wrong-token-id' => [ 'scope_unverified', false ],
	'merge-wrong-repo-id' => [ 'unavailable', false ],
	'merge-archived' => [ 'unavailable', false ],
	'merge-incomplete' => [ 'unavailable', false ],
	'merge-rejected' => [ 'rejected', true ],
	'merge-ambiguous' => [ 'unknown', true ],
	'merge-readback-error' => [ 'unknown', true ],
	'merge-readback-mismatch' => [ 'unknown', true ],
] as $mode => [ $expectedStatus, $attempt ] ) {
	$calls = [];
	$patches = 0;
	$mergeMethods = $mode === 'merge-noop' || $mode === 'merge-conflict' ? $desiredMergeMethods : $initialMergeMethods;
	$expected = $mode === 'merge-noop' ? $desiredMergeMethods : $initialMergeMethods;
	$result = $client->setMergeMethods( 'test-repo', 123, $expected, $desiredMergeMethods );
	check( $result['status'] === $expectedStatus && $result['patch_attempted'] === $attempt &&
		$patches === ( $attempt ? 1 : 0 ), 'expected merge-settings outcome: ' . $mode );
	check( !str_contains( json_encode( $result ), $fakeToken ), 'settings result does not expose raw API response' );
	if ( $mode === 'merge-missing' ) {
		check( count( $calls ) === 1, 'no token minted without the installation permission' );
	} else {
		check( $result['token_revoked'] === true && $calls[count( $calls ) - 1][0] === 'DELETE' &&
			$calls[count( $calls ) - 1][1] === '/installation/token', 'settings token revoked' );
	}
	if ( $mode === 'merge-success' || $mode === 'merge-ambiguous' ) {
		check( $result['before'] === $initialMergeMethods && $result['after'] === $desiredMergeMethods,
			'verified preflight and independent readback' );
	}
	foreach ( $calls as [ $method, $path, $body ] ) {
		if ( $method === 'PATCH' ) {
			check( $path === '/repos/wikidebates/test-repo' && $body === $desiredMergeMethods, 'fixed settings route and payload' );
		}
	}
}
$calls = [];
foreach ( [ [], $desiredMergeMethods + [ 'private' => false ],
	array_fill_keys( array_keys( $desiredMergeMethods ), false ),
	[ 'allow_merge_commit' => 'false', 'allow_squash_merge' => true, 'allow_rebase_merge' => false ],
] as $invalid ) {
	check( $client->setMergeMethods( 'test-repo', 123, $initialMergeMethods, $invalid )['status'] === 'invalid_request',
		'invalid or all-disabled desired settings refused' );
}
check( $client->setMergeMethods( '../escape', 123, $initialMergeMethods, $desiredMergeMethods )['status'] === 'invalid_request' &&
	$client->setMergeMethods( 'test-repo', 0, $initialMergeMethods, $desiredMergeMethods )['status'] === 'invalid_request' &&
	$calls === [], 'invalid target and settings never reach GitHub' );
echo "GitHub repository adapter: all synthetic tests passed.\n";


$workflowTarget = [ 'name' => 'example', 'repository_id' => 123, 'workflow_id' => 456, 'filename' => 'audit.yml',
	'head' => str_repeat( 'a', 40 ), 'workflow_blob' => str_repeat( 'b', 40 ), 'allow_private' => false ];
foreach ( [ 'success' => [ 'dispatched', true, 789 ], 'private' => [ 'private_budget_not_approved', false, null ],
	'wrong_repo' => [ 'target_unverified', false, null ], 'disabled' => [ 'workflow_unverified', false, null ],
	'blob' => [ 'workflow_unverified', false, null ], 'head' => [ 'head_unverified', false, null ],
	'rejected' => [ 'rejected', true, null ], 'ambiguous' => [ 'unknown', true, null ],
	'legacy' => [ 'accepted_untracked', true, null ], 'unverified' => [ 'accepted_unverified', true, 789 ],
	'mismatch' => [ 'accepted_mismatch', true, 789 ], 'readback_error' => [ 'accepted_unverified', true, 789 ],
	'permission' => [ 'permission_unavailable', false, null ], 'excess' => [ 'scope_unverified', false, null ],
	'token_repo' => [ 'scope_unverified', false, null ] ] as $workflowMode => $workflowExpected ) {
	$workflowCalls = [];
	$repoPath = '/repos/wikidebates/example';
	$filePath = '.github/workflows/audit.yml';
	$workflowPath = $repoPath . '/actions/workflows/456';
	$workflowTransport = static function ( string $method, string $path, string $token, ?array $body )
		use ( &$workflowCalls, $workflowMode, $repoPath, $workflowPath, $filePath, $workflowTarget, $installation, $expanded, $fakeToken ): array {
		$workflowCalls[] = [ $method, $path, $body ];
		$installPath = '/app/installations/' . GitHubRepositoryCreation::INSTALLATION_ID;
		if ( $method === 'GET' && $path === $installPath ) {
			return [ 200, array_replace( $installation, [ 'permissions' =>
				$workflowMode === 'permission' ? $installation['permissions'] : $expanded ] ) ];
		}
		if ( $method === 'POST' && $path === $installPath . '/access_tokens' ) {
			$requested = WorkflowDispatchPolicy::PERMISSIONS;
			check( $body === [ 'permissions' => $requested, 'repository_ids' => [ 123 ] ], 'narrow workflow token' );
			return [ 201, [ 'token' => $fakeToken,
				'permissions' => $workflowMode === 'excess' ? $requested + [ 'administration' => 'write' ] : $requested,
				'repositories' => [ [ 'id' => $workflowMode === 'token_repo' ? 42 : 123, 'full_name' => 'wikidebates/example' ] ] ] ];
		}
		check( $token === $fakeToken, 'workflow installation token only' );
		if ( $method === 'DELETE' && $path === '/installation/token' ) {
			return [ 204, [] ];
		}
		if ( $path === $repoPath ) {
			return [ 200, [ 'id' => $workflowMode === 'wrong_repo' ? 42 : 123, 'full_name' => 'wikidebates/example',
				'default_branch' => 'main', 'archived' => false, 'disabled' => false, 'private' => $workflowMode === 'private' ] ];
		}
		if ( $path === $workflowPath ) {
			return [ 200, [ 'id' => 456, 'path' => $filePath, 'state' => $workflowMode === 'disabled' ? 'disabled_manually' : 'active' ] ];
		}
		if ( $path === $repoPath . '/contents/' . $filePath . '?ref=' . $workflowTarget['head'] ) {
			return [ 200, [ 'type' => 'file', 'path' => $filePath,
				'sha' => $workflowMode === 'blob' ? str_repeat( 'c', 40 ) : $workflowTarget['workflow_blob'] ] ];
		}
		if ( $path === $repoPath . '/git/ref/heads/main' ) {
			return [ 200, [ 'ref' => 'refs/heads/main', 'object' => [ 'type' => 'commit',
				'sha' => $workflowMode === 'head' ? str_repeat( 'c', 40 ) : $workflowTarget['head'] ] ] ];
		}
		if ( $path === $workflowPath . '/dispatches' ) {
			check( $method === 'POST' && $body === [ 'ref' => 'main' ], 'fixed dispatch payload' );
			return match ( $workflowMode ) {
				'rejected' => [ 422, [ 'message' => $fakeToken ] ], 'legacy' => [ 204, [] ],
				'ambiguous' => throw new RuntimeException( $fakeToken ),
				default => [ 200, [ 'workflow_run_id' => 789, 'url' => $fakeToken ] ]
			};
		}
		if ( $path === $repoPath . '/actions/runs/789' ) {
			return match ( $workflowMode ) {
				'unverified' => [ 404, [] ], 'readback_error' => throw new RuntimeException( $fakeToken ),
				default => [ 200, [ 'id' => 789, 'repository' => [ 'id' => 123 ],
					'head_repository' => [ 'id' => 123 ], 'workflow_id' => 456,
					'head_sha' => $workflowMode === 'mismatch' ? str_repeat( 'd', 40 ) : $workflowTarget['head'],
					'head_branch' => 'main', 'event' => 'workflow_dispatch' ] ]
			};
		}
		throw new LogicException( 'unexpected workflow route' );
	};
	$workflowClient = new GitHubRepositoryCreation( $pem, $workflowTransport );
	$result = $workflowClient->dispatchWorkflow( $workflowTarget );
	check( [ $result['status'], $result['dispatch_attempted'], $result['run_id'] ] === $workflowExpected,
		'workflow outcome ' . $workflowMode );
	check( count( array_filter( $workflowCalls, static fn ( $c ) => str_ends_with( $c[1], '/dispatches' ) ) ) ===
		( $workflowExpected[1] ? 1 : 0 ), 'never replay a workflow dispatch' );
	check( !str_contains( json_encode( $result ), $fakeToken ), 'workflow result privacy' );
	check( WorkflowDispatchPolicy::project( $result )['outcome'] === $workflowExpected[0], 'workflow projection' );
	if ( $workflowMode === 'permission' ) {
		check( count( $workflowCalls ) === 1, 'no token without Actions write' );
	} else {
		check( $result['token_revoked'] === true && end( $workflowCalls )[1] === '/installation/token', 'workflow token revoked' );
	}
}
foreach ( [ [], $workflowTarget + [ 'ref' => 'arbitrary' ], array_replace( $workflowTarget, [ 'filename' => '../escape.yml' ] ),
	array_replace( $workflowTarget, [ 'head' => 'main' ] ), array_replace( $workflowTarget, [ 'allow_private' => 'true' ] ) ] as $bad ) {
	$workflowClient = new GitHubRepositoryCreation( $pem, static fn () => throw new LogicException( 'unexpected' ) );
	check( $workflowClient->dispatchWorkflow( $bad )['status'] === 'invalid_request', 'invalid workflow target' );
}
check( WorkflowDispatchPolicy::project( [ 'status' => 'dispatched', 'dispatch_attempted' => false ] )['outcome'] === 'unknown',
	'invalid workflow projection' );
echo "GitHub workflow dispatch adapter: synthetic scenarios passed.\n";

require __DIR__ . '/test-github-minerva-protection.php';
