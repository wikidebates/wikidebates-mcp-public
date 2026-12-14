<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use Mcp\Server\Authorization\AccessToken;
use RuntimeException;
use Throwable;

require_once __DIR__ . '/github-repository.php';

const GITHUB_EXECUTE = 'wikidebates_github_execute';
const GITHUB_DISCOVER = 'wikidebates_github_discover';

/** Release-owned allowlist: each operation specifies its arguments and its own required scope. */
function githubOperationCatalog( ?Config $config = null ): array {
	$catalog = [
		'repository.create' => [
			'description' => 'Create a repository in wikidebates, private by default. No existing repository changes.',
			'scope' => GitHubRepositoryCreation::WRITE_SCOPE,
			'github_permissions' => [ 'repository_creation' => 'write', 'metadata' => 'read' ],
			'destructive' => false,
			'parameters' => [
				'type' => 'object',
				'properties' => [
					'name' => [ 'type' => 'string', 'pattern' => '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' ],
					'description' => [ 'type' => 'string', 'maxLength' => 350, 'default' => '' ],
					'private' => [ 'type' => 'boolean', 'default' => true ],
					'auto_init' => [ 'type' => 'boolean', 'default' => false ],
				],
				'required' => [ 'name' ],
				'additionalProperties' => false,
			],
		],
	];
	if ( $config !== null && $config->githubRepositorySettingsTargets !== [] ) {
		$methods = [
			'type' => 'object',
			'properties' => [
				'allow_merge_commit' => [ 'type' => 'boolean' ],
				'allow_squash_merge' => [ 'type' => 'boolean' ],
				'allow_rebase_merge' => [ 'type' => 'boolean' ],
			],
			'required' => [ 'allow_merge_commit', 'allow_squash_merge', 'allow_rebase_merge' ],
			'additionalProperties' => false,
		];
		$catalog['repository.merge_methods.set'] = [
			'description' => 'Set only the three merge-method booleans on an explicitly enabled repository. Requires expected state, verifies readback, never retries a write. No branch protection changes.',
			'scope' => GitHubRepositoryCreation::SETTINGS_SCOPE,
			'github_permissions' => [ 'administration' => 'write', 'metadata' => 'read' ],
			'destructive' => false,
			'parameters' => [
				'type' => 'object',
				'properties' => [
					'name' => [ 'type' => 'string', 'pattern' => '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' ],
					'repository_id' => [ 'type' => 'integer', 'minimum' => 1 ],
					'expected' => $methods,
					'desired' => $methods,
				],
				'required' => [ 'name', 'repository_id', 'expected', 'desired' ],
				'additionalProperties' => false,
			],
		];
	}
	if ( $config !== null && $config->githubMinervaProtectionEnabled &&
		( $config->githubRepositorySettingsTargets[MinervaInitialProtection::REPOSITORY_ID] ?? null ) === 'MinervaNeue'
	) {
		$catalog['repository.minerva_protection.create'] = [
			'description' => 'Create only the fixed initial public Minerva default-branch ruleset; no updates, deletes, bypass or arbitrary policies. Requires an exact current tested main SHA and private activation.',
			'scope' => GitHubRepositoryCreation::SETTINGS_SCOPE,
			'github_permissions' => [ 'administration' => 'write', 'metadata' => 'read', 'contents' => 'read', 'checks' => 'read' ],
			'destructive' => false,
			'parameters' => [ 'type' => 'object', 'properties' => [
				'expected_main' => [ 'type' => 'string', 'pattern' => '^[a-f0-9]{40}$' ],
			], 'required' => [ 'expected_main' ], 'additionalProperties' => false ],
		];
	}
	if ( $config !== null && $config->githubWorkflowDispatchTargets !== [] ) {
		$catalog['workflow.dispatch'] = [
			'description' => 'Launch one explicitly approved diagnostic or test workflow at its configured main commit, without inputs. Reuse the same request ID to inspect a previous attempt; never retry an uncertain dispatch with a new ID.',
			'scope' => WorkflowDispatchPolicy::SCOPE,
			'github_permissions' => WorkflowDispatchPolicy::PERMISSIONS,
			'destructive' => false,
			'parameters' => [
				'type' => 'object',
				'properties' => [
					'target' => [ 'type' => 'string', 'enum' => array_keys( $config->githubWorkflowDispatchTargets ) ],
					'request_id' => [ 'type' => 'string', 'pattern' => '^[a-f0-9]{32}$' ],
				],
				'required' => [ 'target', 'request_id' ], 'additionalProperties' => false,
			],
		];
	}
	return $catalog;
}

function githubScopes( ?Config $config = null ): array {
	return array_values( array_unique( array_column( githubOperationCatalog( $config ), 'scope' ) ) );
}

/** Only server-owned paths, never a path from tool input. */
function appendGithubAudit( string $directory, array $entry ): void {
	if ( !is_dir( $directory ) || is_link( $directory ) ||
		( fileperms( $directory ) & 0777 ) !== 0700
	) {
		throw new RuntimeException( 'GitHub audit directory unavailable.' );
	}
	$path = $directory . '/github-operations.jsonl';
	// Pre-provisioning is deliberate. Do not silently create or overwrite an audit file.
	if ( !is_file( $path ) || is_link( $path ) || ( fileperms( $path ) & 0777 ) !== 0600 ) {
		throw new RuntimeException( 'GitHub audit file unavailable.' );
	}
	$handle = @fopen( $path, 'ab' );
	if ( $handle === false ) {
		throw new RuntimeException( 'GitHub audit unavailable.' );
	}
	try {
		$info = fstat( $handle );
		if ( $info === false || ( $info['mode'] & 0170777 ) !== 0100600 || $info['nlink'] !== 1 ||
			!flock( $handle, LOCK_EX )
		) {
			throw new RuntimeException( 'GitHub audit lock unavailable.' );
		}
		$line = json_encode( $entry, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) . "\n";
		if ( fwrite( $handle, $line ) !== strlen( $line ) || !fflush( $handle ) || !fsync( $handle ) ) {
			throw new RuntimeException( 'GitHub audit write failed.' );
		}
	} finally {
		fclose( $handle );
	}
}

/** Internal dispatcher. The SDK supplies a validated, request-local access token. */
function executeGithubOperation(
	string $operation, array $parameters, ?AccessToken $token, Config $config,
	Closure $create, Closure $audit, ?Closure $setMergeMethods = null, ?Closure $createMinervaProtection = null,
	?Closure $workflowDispatch = null, ?Closure $workflowReceipt = null, ?Closure $workflowLock = null
): array {
	$definition = githubOperationCatalog( $config )[$operation] ?? null;
	if ( !$config->githubRepositoryCreationEnabled || $definition === null ||
		$token === null || !$token->hasScope( SCOPE ) ||
		!$token->hasScope( GitHubRepositoryCreation::WRITE_SCOPE ) || !$token->hasScope( $definition['scope'] ) ||
		$token->getSubject() === null ||
		!hash_equals( $config->subjectSha256, hash( 'sha256', $token->getSubject() ) ) ||
		$token->getClientId() !== $config->client || $token->getClaim( 'iss' ) !== $config->issuer
	) {
		return [ 'status' => 'denied' ];
	}
	if ( $operation === 'workflow.dispatch' ) {
		return $workflowDispatch === null || $workflowReceipt === null || $workflowLock === null ?
			[ 'status' => 'denied', 'dispatch_attempted' => false ] :
			executeGithubWorkflowDispatch( $parameters, $config, $workflowDispatch, $audit, $workflowReceipt, $workflowLock );
	}
	if ( $operation === 'repository.merge_methods.set' ) {
		return $setMergeMethods === null ? [ 'status' => 'denied' ] :
			executeGithubMergeSettings( $parameters, $config, $setMergeMethods, $audit );
	}
	if ( $operation === 'repository.minerva_protection.create' ) {
		return $createMinervaProtection === null ? [ 'status' => 'denied' ] :
			executeGithubMinervaProtection( $parameters, $config, $createMinervaProtection, $audit );
	}
	if ( $operation !== 'repository.create' ) {
		return [ 'status' => 'denied' ];
	}
	// Reject every unknown key, including alternative organizations, endpoints and paths.
	if ( array_diff( array_keys( $parameters ), [ 'name', 'description', 'private', 'auto_init' ] ) ||
		!is_string( $parameters['name'] ?? null ) ||
		( array_key_exists( 'description', $parameters ) && !is_string( $parameters['description'] ) ) ||
		( array_key_exists( 'private', $parameters ) && !is_bool( $parameters['private'] ) ) ||
		( array_key_exists( 'auto_init', $parameters ) && !is_bool( $parameters['auto_init'] ) )
	) {
		return [ 'status' => 'invalid_request' ];
	}
	$name = $parameters['name'];
	$description = $parameters['description'] ?? '';
	$private = $parameters['private'] ?? true;
	$autoInit = $parameters['auto_init'] ?? false;
	if ( !GitHubRepositoryCreation::validInput( $name, $description ) ) {
		return [ 'status' => 'invalid_request' ];
	}
	$record = [
		'id' => bin2hex( random_bytes( 16 ) ),
		'operation' => $operation,
		'principal_sha256' => $config->subjectSha256,
		'repository' => GitHubRepositoryCreation::ORGANIZATION . '/' . $name,
		'private' => $private,
		'auto_init' => $autoInit,
	];
	try {
		$audit( $record + [ 'event' => 'started', 'at' => gmdate( DATE_ATOM ) ] );
	} catch ( Throwable ) {
		return [ 'status' => 'audit_unavailable', 'creation_attempted' => false ];
	}
	try {
		// Only the explicitly reviewed operation is implemented; no dynamic callable or endpoint.
		$result = $create( $name, $description, $private, $autoInit );
	} catch ( Throwable ) {
		$result = [ 'status' => 'unknown', 'repository' => $record['repository'] ];
	}
	$outcome = $result['status'] ?? 'unknown';
	if ( !in_array( $outcome, [ 'created', 'rejected', 'unknown' ], true ) ) {
		$outcome = 'unknown';
	}
	// Project the response: never return arbitrary fields or exception details from the adapter.
	$safe = [ 'status' => $outcome, 'repository' => $record['repository'], 'operation_id' => $record['id'] ];
	if ( $outcome === 'created' && is_int( $result['id'] ?? null ) ) {
		$safe['id'] = $result['id'];
		$safe['private'] = $private;
		$safe['url'] = 'https://github.com/' . $record['repository'];
	} elseif ( $outcome === 'created' ) {
		$safe['status'] = $outcome = 'unknown';
	}
	if ( is_bool( $result['token_revoked'] ?? null ) ) {
		$safe['token_revoked'] = $result['token_revoked'];
	}
	try {
		$audit( $record + [
			'event' => 'finished', 'at' => gmdate( DATE_ATOM ), 'outcome' => $outcome,
			'token_revoked' => $safe['token_revoked'] ?? null,
		] );
		$safe['audit_completed'] = true;
	} catch ( Throwable ) {
		// Preserve the real operation result. Never encourage a retry after a journal failure.
		$safe['audit_completed'] = false;
	}
	return $safe;
}

/** The request ID is a durable local replay key, not a GitHub idempotency guarantee. */
function executeGithubWorkflowDispatch(
	array $parameters, Config $config, Closure $apply, Closure $audit, Closure $receipt, Closure $lock
): array {
	$alias = $parameters['target'] ?? null;
	$id = $parameters['request_id'] ?? null;
	if ( count( $parameters ) !== 2 || array_diff( array_keys( $parameters ), [ 'target', 'request_id' ] ) ||
		!WorkflowDispatchPolicy::validAlias( $alias ) || !is_string( $id ) ||
		!preg_match( '/\A[a-f0-9]{32}\z/D', $id )
	) {
		return [ 'status' => 'invalid_request', 'dispatch_attempted' => false ];
	}
	$target = $config->githubWorkflowDispatchTargets[$alias] ?? null;
	if ( !WorkflowDispatchPolicy::validTarget( $target ) ) {
		return [ 'status' => 'denied', 'dispatch_attempted' => false ];
	}
	try {
		$result = $lock( static function () use ( $config, $alias, $id, $target, $apply, $audit, $receipt ): array {
			$prior = $receipt( $id, $config->subjectSha256, 'workflow.dispatch' );
			if ( in_array( $prior['status'] ?? null, [ 'started_only', 'completed' ], true ) ) {
				return [ 'status' => 'request_already_recorded', 'operation_id' => $id,
					'dispatch_attempted' => false ];
			}
			if ( ( $prior['status'] ?? null ) !== 'not_found' ) {
				return [ 'status' => 'audit_unavailable', 'dispatch_attempted' => false ];
			}
			$record = [
				'id' => $id, 'operation' => 'workflow.dispatch', 'principal_sha256' => $config->subjectSha256,
				'repository' => GitHubRepositoryCreation::ORGANIZATION . '/' . $target['name'], 'target' => $alias,
			] + array_diff_key( $target, [ 'name' => true ] );
			try {
				$audit( $record + [ 'event' => 'started', 'at' => gmdate( DATE_ATOM ) ] );
			} catch ( Throwable ) {
				return [ 'status' => 'audit_unavailable', 'dispatch_attempted' => false ];
			}
			try {
				$response = $apply( $target );
			} catch ( Throwable ) {
				$response = [ 'status' => 'unknown' ];
			}
			$projection = WorkflowDispatchPolicy::project( $response );
			$safe = [ 'status' => $projection['outcome'], 'operation_id' => $id,
				'repository' => $record['repository'], 'target' => $alias, 'head' => $target['head'] ] +
				array_diff_key( $projection, [ 'outcome' => true ] );
			try {
				$audit( $record + [ 'event' => 'finished', 'at' => gmdate( DATE_ATOM ) ] + $projection );
				$safe['audit_completed'] = true;
			} catch ( Throwable ) {
				$safe['audit_completed'] = false;
			}
			return $safe;
		} );
		if ( in_array( $result['status'] ?? null, [ 'operation_busy', 'lock_unavailable' ], true ) ) {
			return [ 'status' => $result['status'], 'dispatch_attempted' => false ];
		}
		return $result;
	} catch ( Throwable ) {
		// If execution state is unclear, inspect the same receipt, never submit a new request ID.
		return [ 'status' => 'unknown', 'operation_id' => $id, 'dispatch_attempted' => null ];
	}
}

/** Internal, called only after verified principal and operation-specific OAuth checks. */
function executeGithubMergeSettings( array $parameters, Config $config, Closure $apply, Closure $audit ): array {
	$name = $parameters['name'] ?? null;
	$id = $parameters['repository_id'] ?? null;
	$expected = GitHubRepositoryCreation::normalizeMergeMethods( $parameters['expected'] ?? null );
	$desired = GitHubRepositoryCreation::normalizeMergeMethods( $parameters['desired'] ?? null );
	if ( count( $parameters ) !== 4 ||
		array_diff( array_keys( $parameters ), [ 'name', 'repository_id', 'expected', 'desired' ] ) ||
		!is_string( $name ) || !GitHubRepositoryCreation::validInput( $name, '' ) ||
		!is_int( $id ) || $id <= 0 || $expected === null || $desired === null || !in_array( true, $desired, true )
	) {
		return [ 'status' => 'invalid_request', 'patch_attempted' => false ];
	}
	if ( ( $config->githubRepositorySettingsTargets[$id] ?? null ) !== $name ) {
		return [ 'status' => 'denied', 'patch_attempted' => false ];
	}
	$record = [
		'id' => bin2hex( random_bytes( 16 ) ),
		'operation' => 'repository.merge_methods.set',
		'principal_sha256' => $config->subjectSha256,
		'repository' => GitHubRepositoryCreation::ORGANIZATION . '/' . $name,
		'repository_id' => $id,
		'expected' => $expected,
		'desired' => $desired,
	];
	try {
		$audit( $record + [ 'event' => 'started', 'at' => gmdate( DATE_ATOM ) ] );
	} catch ( Throwable ) {
		return [ 'status' => 'audit_unavailable', 'patch_attempted' => false ];
	}
	try {
		$result = $apply( $name, $id, $expected, $desired );
	} catch ( Throwable ) {
		$result = [ 'status' => 'unknown' ];
	}
	$before = GitHubRepositoryCreation::normalizeMergeMethods( $result['before'] ?? null );
	$after = GitHubRepositoryCreation::normalizeMergeMethods( $result['after'] ?? null );
	$attempted = is_bool( $result['patch_attempted'] ?? null ) ? $result['patch_attempted'] : null;
	$revoked = is_bool( $result['token_revoked'] ?? null ) ? $result['token_revoked'] : null;
	$outcome = $result['status'] ?? 'unknown';
	if ( !in_array( $outcome, githubSettingsOutcomes(), true ) ||
		( $outcome === 'updated' && ( $attempted !== true || $before !== $expected || $after !== $desired ) ) ||
		( $outcome === 'unchanged' && ( $attempted !== false || $before !== $expected || $after !== $desired || $before !== $after ) ) ||
		( in_array( $outcome, [ 'conflict', 'permission_unavailable', 'scope_unverified', 'unavailable', 'invalid_request' ], true ) &&
			$attempted !== false )
	) {
		$outcome = 'unknown';
	}
	$safe = [
		'status' => $outcome, 'operation_id' => $record['id'],
		'repository' => $record['repository'], 'repository_id' => $id,
		'patch_attempted' => $attempted, 'before' => $before, 'after' => $after,
		'token_revoked' => $revoked,
	];
	try {
		$audit( $record + [
			'event' => 'finished', 'at' => gmdate( DATE_ATOM ), 'outcome' => $outcome,
			'patch_attempted' => $attempted, 'before' => $before, 'after' => $after, 'token_revoked' => $revoked,
		] );
		$safe['audit_completed'] = true;
	} catch ( Throwable ) {
		$safe['audit_completed'] = false;
	}
	return $safe;
}

/** Fixed write target, explicit configuration and durable audit before any adapter call. */
function executeGithubMinervaProtection( array $parameters, Config $config, Closure $apply, Closure $audit ): array {
	$head = $parameters['expected_main'] ?? null;
	if ( array_keys( $parameters ) !== [ 'expected_main' ] || !is_string( $head ) ||
		!preg_match( '/\A[a-f0-9]{40}\z/D', $head )
	) {
		return [ 'status' => 'invalid_request', 'write_attempted' => false ];
	}
	if ( !$config->githubMinervaProtectionEnabled ||
		( $config->githubRepositorySettingsTargets[MinervaInitialProtection::REPOSITORY_ID] ?? null ) !== 'MinervaNeue'
	) {
		return [ 'status' => 'denied', 'write_attempted' => false ];
	}
	$record = [
		'id' => bin2hex( random_bytes( 16 ) ),
		'operation' => 'repository.minerva_protection.create',
		'principal_sha256' => $config->subjectSha256,
		'repository' => MinervaInitialProtection::REPOSITORY,
		'repository_id' => MinervaInitialProtection::REPOSITORY_ID,
		'expected_main' => $head,
	];
	try {
		$audit( $record + [ 'event' => 'started', 'at' => gmdate( DATE_ATOM ) ] );
	} catch ( Throwable ) {
		return [ 'status' => 'audit_unavailable', 'write_attempted' => false ];
	}
	try {
		$result = $apply( $head );
	} catch ( Throwable ) {
		$result = [ 'status' => 'unknown' ];
	}
	$projection = githubMinervaProtectionResult( $result );
	$safe = [ 'status' => $projection['outcome'], 'operation_id' => $record['id'],
		'repository' => $record['repository'], 'repository_id' => $record['repository_id'],
		'expected_main' => $head ] + array_diff_key( $projection, [ 'outcome' => true ] );
	try {
		$audit( $record + [ 'event' => 'finished', 'at' => gmdate( DATE_ATOM ) ] + $projection );
		$safe['audit_completed'] = true;
	} catch ( Throwable ) {
		$safe['audit_completed'] = false;
	}
	return $safe;
}

function githubMinervaProtectionOutcomes(): array {
	return [ 'created', 'unknown', 'unavailable', 'invalid_request', 'permission_unavailable',
		'scope_unverified', 'head_unverified', 'existing_protection',
		'ruleset_inventory_not_empty_or_unavailable', 'checks_unverified', 'preflight_changed',
		'lock_unavailable', 'operation_busy' ];
}

/** No arbitrary API fields in responses or in a readable audit receipt. */
function githubMinervaProtectionResult( array $result ): array {
	$outcome = $result['status'] ?? 'unknown';
	$attempted = is_bool( $result['write_attempted'] ?? null ) ? $result['write_attempted'] : null;
	$id = is_int( $result['ruleset_id'] ?? null ) && $result['ruleset_id'] > 0 ? $result['ruleset_id'] : null;
	if ( !in_array( $outcome, githubMinervaProtectionOutcomes(), true ) ||
		( $outcome === 'created' && ( $attempted !== true || $id === null ) ) ||
		( $outcome !== 'unknown' && $outcome !== 'created' && ( $attempted !== false || $id !== null ) ) ||
		( $id !== null && $attempted !== true )
	) {
		$outcome = 'unknown';
	}
	return [ 'outcome' => $outcome, 'write_attempted' => $attempted, 'ruleset_id' => $id,
		'token_revoked' => is_bool( $result['token_revoked'] ?? null ) ? $result['token_revoked'] : null ];
}

function githubSettingsOutcomes(): array {
	return [ 'updated', 'unchanged', 'conflict', 'permission_unavailable', 'scope_unverified',
		'unavailable', 'invalid_request', 'rejected', 'unknown' ];
}

/** Strict, projected operation-specific audit data. */
function githubAuditDetails( array $row, string $operation ): ?array {
	if ( $operation === 'repository.create' ) {
		return is_bool( $row['private'] ?? null ) && is_bool( $row['auto_init'] ?? null ) ?
			[ 'private' => $row['private'], 'auto_init' => $row['auto_init'] ] : null;
	}
	if ( $operation === 'repository.minerva_protection.create' ) {
		return ( $row['repository'] ?? null ) === MinervaInitialProtection::REPOSITORY &&
			( $row['repository_id'] ?? null ) === MinervaInitialProtection::REPOSITORY_ID &&
			is_string( $row['expected_main'] ?? null ) && preg_match( '/\A[a-f0-9]{40}\z/D', $row['expected_main'] ) ?
			[ 'repository_id' => $row['repository_id'], 'expected_main' => $row['expected_main'] ] : null;
	}
	if ( $operation === 'workflow.dispatch' ) {
		$repo = $row['repository'] ?? null;
		$prefix = GitHubRepositoryCreation::ORGANIZATION . '/';
		if ( !is_string( $repo ) || !str_starts_with( $repo, $prefix ) || !WorkflowDispatchPolicy::validAlias( $row['target'] ?? null ) ) {
			return null;
		}
		$target = [ 'name' => substr( $repo, strlen( $prefix ) ) ];
		foreach ( [ 'repository_id', 'workflow_id', 'filename', 'head', 'workflow_blob', 'allow_private' ] as $key ) {
			$target[$key] = $row[$key] ?? null;
		}
		return WorkflowDispatchPolicy::validTarget( $target ) ?
			[ 'target' => $row['target'] ] + array_diff_key( $target, [ 'name' => true ] ) : null;
	}
	$id = $row['repository_id'] ?? null;
	$expected = GitHubRepositoryCreation::normalizeMergeMethods( $row['expected'] ?? null );
	$desired = GitHubRepositoryCreation::normalizeMergeMethods( $row['desired'] ?? null );
	return is_int( $id ) && $id > 0 && $expected !== null && $desired !== null && in_array( true, $desired, true ) ?
		[ 'repository_id' => $id, 'expected' => $expected, 'desired' => $desired ] : null;
}

const GITHUB_INSPECT = 'wikidebates_github_inspect';

function githubInspectionCatalog(): array {
	return [
		'repository.inspect' => [ 'description' => 'Read repository metadata and active default-branch rules. Does not verify classic branch protection.',
			'scope' => SCOPE, 'github_permissions' => [ 'metadata' => 'read' ],
			'parameters' => [ 'name' => 'Repository name in wikidebates', 'rules' => 'Optional boolean, default false' ] ],
		'repository.protection' => [
			'description' => 'Read classic default-branch protection, active branch rules and a bounded inventory of repository and inherited rulesets.',
			'scope' => SCOPE, 'github_permissions' => [ 'metadata' => 'read', 'administration' => 'read' ],
			'parameters' => [ 'type' => 'object', 'properties' => [
				'name' => [ 'type' => 'string', 'pattern' => '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' ],
			], 'required' => [ 'name' ], 'additionalProperties' => false ],
		],
		'operation.receipt' => [ 'description' => 'Read a bounded private audit receipt for the same authenticated principal. No GitHub request.',
			'scope' => GitHubRepositoryCreation::WRITE_SCOPE, 'github_permissions' => [],
			'parameters' => [ 'operation_id' => '32 lowercase hexadecimal characters' ] ],
		'operation.minerva_protection_receipt' => [
			'description' => 'Read the authenticated principal’s bounded initial Minerva protection receipt; no GitHub request.',
			'scope' => GitHubRepositoryCreation::SETTINGS_SCOPE, 'github_permissions' => [],
			'parameters' => [ 'operation_id' => '32 lowercase hexadecimal characters' ],
		],
		'operation.workflow_dispatch_receipt' => [
			'description' => 'Read the authenticated principal’s bounded workflow dispatch receipt. No GitHub request or retry.',
			'scope' => WorkflowDispatchPolicy::SCOPE, 'github_permissions' => [],
			'parameters' => [ 'operation_id' => '32 lowercase hexadecimal characters' ],
		],
		'operation.settings_receipt' => [
			'description' => 'Read a bounded private merge-method operation receipt for the same authenticated principal. No GitHub request.',
			'scope' => GitHubRepositoryCreation::SETTINGS_SCOPE, 'github_permissions' => [],
			'parameters' => [ 'operation_id' => '32 lowercase hexadecimal characters' ],
		],
	];
}

/** No raw journal contents, paths, or identities cross the tool boundary. */
function readGithubAuditReceipt(
	string $directory, string $id, string $principal, string $operation = 'repository.create'
): array {
	if ( !in_array( $operation, [ 'repository.create', 'repository.merge_methods.set', 'repository.minerva_protection.create', 'workflow.dispatch' ], true ) ||
		!preg_match( '/\A[a-f0-9]{32}\z/D', $id )
	) {
		return [ 'status' => 'invalid_request' ];
	}
	$path = $directory . '/github-operations.jsonl';
	if ( !is_dir( $directory ) || is_link( $directory ) || ( fileperms( $directory ) & 0777 ) !== 0700 ||
		!is_file( $path ) || is_link( $path ) || ( fileperms( $path ) & 0777 ) !== 0600
	) {
		return [ 'status' => 'unavailable' ];
	}
	$handle = @fopen( $path, 'rb' );
	if ( $handle === false ) {
		return [ 'status' => 'unavailable' ];
	}
	try {
		$stat = fstat( $handle );
		if ( $stat === false || ( $stat['mode'] & 0170777 ) !== 0100600 || $stat['nlink'] !== 1 ||
			!flock( $handle, LOCK_SH | LOCK_NB )
		) {
			return [ 'status' => 'unavailable' ];
		}
		$limit = 2097152;
		$stat = fstat( $handle );
		if ( $stat === false || $stat['size'] > $limit ) {
			return [ 'status' => 'unavailable', 'reason' => 'journal_limit' ];
		}
		$events = [];
		while ( ( $line = fgets( $handle, 4097 ) ) !== false ) {
			if ( strlen( $line ) > 4096 || !str_ends_with( $line, "\n" ) ) {
				return [ 'status' => 'unavailable', 'reason' => 'journal_record' ];
			}
			$row = json_decode( $line, true, 16 );
			if ( !is_array( $row ) ) {
				return [ 'status' => 'unavailable', 'reason' => 'journal_record' ];
			}
			if ( ( $row['id'] ?? null ) !== $id || ( $row['principal_sha256'] ?? null ) !== $principal ||
				( $row['operation'] ?? null ) !== $operation
			) {
				continue;
			}
			$event = $row['event'] ?? null;
			$repo = $row['repository'] ?? null;
			$at = $row['at'] ?? null;
			if ( !in_array( $event, [ 'started', 'finished' ], true ) || isset( $events[$event] ) ||
				!is_string( $repo ) ||
				!str_starts_with( $repo, GitHubRepositoryCreation::ORGANIZATION . '/' ) ||
				!GitHubRepositoryCreation::validInput( substr( $repo, strlen( GitHubRepositoryCreation::ORGANIZATION ) + 1 ), '' ) ||
				githubAuditDetails( $row, $operation ) === null ||
				!is_string( $at ) || !preg_match( '/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00\z/D', $at )
			) {
				return [ 'status' => 'unavailable', 'reason' => 'journal_record' ];
			}
			$events[$event] = $row;
		}
		if ( !isset( $events['started'] ) ) {
			return [ 'status' => isset( $events['finished'] ) ? 'unavailable' : 'not_found' ];
		}
		$start = $events['started'];
		$end = $events['finished'] ?? null;
		$result = [
			'status' => $end === null ? 'started_only' : 'completed',
			'operation_id' => $id, 'operation' => $operation,
			'repository' => $start['repository'], 'started_at' => $start['at'],
		] + githubAuditDetails( $start, $operation );
		if ( $end !== null ) {
			if ( $start['repository'] !== $end['repository'] ||
				githubAuditDetails( $start, $operation ) !== githubAuditDetails( $end, $operation )
			) {
				return [ 'status' => 'unavailable', 'reason' => 'journal_mismatch' ];
			}
			$outcomes = match ( $operation ) {
				'repository.create' => [ 'created', 'rejected', 'unknown' ],
				'repository.minerva_protection.create' => githubMinervaProtectionOutcomes(),
				'workflow.dispatch' => WorkflowDispatchPolicy::outcomes(),
				default => githubSettingsOutcomes(),
			};
			if ( !in_array( $end['outcome'] ?? null, $outcomes, true ) ||
				$end['at'] < $start['at'] || array_keys( $events ) !== [ 'started', 'finished' ]
			) {
				return [ 'status' => 'unavailable', 'reason' => 'journal_mismatch' ];
			}
			$result['finished_at'] = $end['at'];
			$result['outcome'] = $end['outcome'];
			$result['token_revoked'] = is_bool( $end['token_revoked'] ?? null ) ? $end['token_revoked'] : null;
			if ( $operation === 'repository.minerva_protection.create' ) {
				$projected = githubMinervaProtectionResult( [ 'status' => $end['outcome'] ] + $end );
				if ( $projected['outcome'] !== $end['outcome'] ||
					$projected['write_attempted'] !== ( $end['write_attempted'] ?? null ) ||
					$projected['ruleset_id'] !== ( $end['ruleset_id'] ?? null )
				) {
					return [ 'status' => 'unavailable', 'reason' => 'journal_mismatch' ];
				}
				$result['write_attempted'] = $projected['write_attempted'];
				$result['ruleset_id'] = $projected['ruleset_id'];
			}
			if ( $operation === 'workflow.dispatch' ) {
				$projected = WorkflowDispatchPolicy::project( [ 'status' => $end['outcome'] ] + $end );
				if ( $projected['outcome'] !== $end['outcome'] ||
					$projected['dispatch_attempted'] !== ( $end['dispatch_attempted'] ?? null ) ||
					$projected['run_id'] !== ( $end['run_id'] ?? null )
				) {
					return [ 'status' => 'unavailable', 'reason' => 'journal_mismatch' ];
				}
				$result['dispatch_attempted'] = $projected['dispatch_attempted'];
				$result['run_id'] = $projected['run_id'];
			}
			if ( $operation === 'repository.merge_methods.set' ) {
				$result['before'] = GitHubRepositoryCreation::normalizeMergeMethods( $end['before'] ?? null );
				$result['after'] = GitHubRepositoryCreation::normalizeMergeMethods( $end['after'] ?? null );
				$result['patch_attempted'] = is_bool( $end['patch_attempted'] ?? null ) ? $end['patch_attempted'] : null;
				if ( ( $result['outcome'] === 'updated' && ( $result['patch_attempted'] !== true ||
					$result['before'] !== $result['expected'] || $result['after'] !== $result['desired'] ) ) ||
					( $result['outcome'] === 'unchanged' && ( $result['patch_attempted'] !== false ||
						$result['before'] !== $result['expected'] || $result['after'] !== $result['desired'] ||
						$result['before'] !== $result['after'] ) )
				) {
					return [ 'status' => 'unavailable', 'reason' => 'journal_mismatch' ];
				}
			}
		}
		return $result;
	} finally {
		fclose( $handle );
	}
}

function executeGithubInspection(
	string $operation, array $parameters, ?AccessToken $token, Config $config,
	Closure $inspect, Closure $receipt
): array {
	$definition = githubInspectionCatalog()[$operation] ?? null;
	if ( !$config->githubRepositoryCreationEnabled || $definition === null ||
		$token === null || !$token->hasScope( SCOPE ) || !$token->hasScope( $definition['scope'] ) ||
		$token->getSubject() === null ||
		!hash_equals( $config->subjectSha256, hash( 'sha256', $token->getSubject() ) ) ||
		$token->getClientId() !== $config->client || $token->getClaim( 'iss' ) !== $config->issuer
	) {
		return [ 'status' => 'denied' ];
	}
	try {
		if ( $operation === 'repository.inspect' ) {
			if ( array_diff( array_keys( $parameters ), [ 'name', 'rules' ] ) ||
				!is_string( $parameters['name'] ?? null ) ||
				!GitHubRepositoryCreation::validInput( $parameters['name'], '' ) ||
				( array_key_exists( 'rules', $parameters ) && !is_bool( $parameters['rules'] ) )
			) {
				return [ 'status' => 'invalid_request' ];
			}
			return $inspect( $parameters['name'], $parameters['rules'] ?? false );
		}
		if ( $operation === 'repository.protection' ) {
			if ( array_keys( $parameters ) !== [ 'name' ] || !is_string( $parameters['name'] ) ||
				!GitHubRepositoryCreation::validInput( $parameters['name'], '' )
			) {
				return [ 'status' => 'invalid_request' ];
			}
			return $inspect( $parameters['name'], true, true );
		}
		if ( array_keys( $parameters ) !== [ 'operation_id' ] || !is_string( $parameters['operation_id'] ) ||
			!preg_match( '/\A[a-f0-9]{32}\z/D', $parameters['operation_id'] )
		) {
			return [ 'status' => 'invalid_request' ];
		}
		return $receipt( $parameters['operation_id'], $config->subjectSha256,
			match ( $operation ) {
				'operation.settings_receipt' => 'repository.merge_methods.set',
				'operation.minerva_protection_receipt' => 'repository.minerva_protection.create',
				'operation.workflow_dispatch_receipt' => 'workflow.dispatch',
				default => 'repository.create',
			} );
	} catch ( Throwable ) {
		return [ 'status' => 'unavailable' ];
	}
}
