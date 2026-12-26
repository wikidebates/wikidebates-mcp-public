<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Closure;
use DirectoryIterator;
use Throwable;

require_once __DIR__ . '/installation.php';

const REPORT_DIRECTORY = InstallationProfile::PRIVATE_ROOT . '/reports';
const REPORT_MAX_AGE = 300;

/** Reviewed catalog: new tasks do not require new MCP tool definitions. */
function taskCatalog(): array {
	return [
		'installation' => [ 'scopes' => [ 'all' ], 'description' => 'Installed PHP, MediaWiki and Git revisions.' ],
		'components' => [ 'scopes' => [ 'all' ], 'description' => 'Declared submodules and their installed revisions; no Git configuration or remote URLs.' ],
		'maintenance_inventory' => [ 'scopes' => [ 'farm', 'core' ], 'description' => 'Names of installed maintenance programs, 50 per page. Listing is NOT authorization to execute a program.', 'paginated' => true ],
		'runtime' => [ 'scopes' => [ 'all' ], 'description' => 'PHP runtime and filesystem capacity, without environment variables or process arguments.' ],
		'deployment_diagnostics' => [ 'scopes' => [ 'all' ], 'description' => 'Observe the pending update pointer, terminal receipt and allowlisted updater markers/error class; never raw logs or paths.' ],
		'cache_status' => [ 'scopes' => [ 'all', 'fr', 'en' ], 'description' => 'Latest bounded cache-queue, last parallel run and sampled failure-code counts; not cache coverage.' ],
		'cache_policy' => [ 'scopes' => [ 'all', 'fr', 'en' ], 'description' => 'Bounded CLI cache configuration inventory, not FPM or cache generation approval.' ],
		'graph_status' => [ 'scopes' => [ 'all', 'fr', 'en' ], 'description' => 'Latest SQL graph reader and checkpoint observation. Not a current authorization or coverage proof.' ],
		'dependency_index_status' => [ 'scopes' => [ 'all', 'fr', 'en' ], 'description' => 'Latest bounded dependency index marker phase, epoch match and stored counters. Not a schema, row-set audit or reader proof.' ],
		'job_queue_status' => [ 'scopes' => [ 'all', 'fr', 'en' ], 'description' => 'Latest MediaWiki queued-job count; no job contents.' ],
		'incident_windows' => [ 'scopes' => [ 'all' ], 'description' => 'Anonymous pressure windows by UTC calendar day: page 1 today, page 2 yesterday, through page 10. Historical observations, not proof of cause. No raw logs.', 'paginated' => true ],
		'request_cpu_windows' => [ 'scopes' => [ 'all' ], 'description' => 'Bounded local Apache and FPM request-ID joins, CPU estimates by wiki, original-route label or script/path family, connection class, API GET/POST and optional positive technical-account markers in nonoverlapping completion windows (UTC start day, pages 1–10). Not authenticated origin or exhaustive coverage.', 'paginated' => true ],
		'cgroup_cpu_intervals' => [ 'scopes' => [ 'all' ], 'description' => 'Cumulative CPU accounting differences across existing collection ticks, by UTC end day (pages 1–10). Fixed nested cgroup roles; not origin or notification decisions.', 'paginated' => true ],
		'internal_workload_observations' => [ 'scopes' => [ 'all' ], 'description' => 'Passive CPU samples by UTC day (page 1 today, through page 10); compact rows with column labels and coverage. Not continuous monitoring or attribution.', 'paginated' => true ],
		'fpm_collector_sources' => [ 'scopes' => [ 'all' ], 'description' => 'Bounded source fingerprints of the FPM monitoring collector and optional workload modules; not proof of execution or activation.' ],
		'incident_requests' => [ 'scopes' => [ 'all' ], 'description' => 'Historical request-family samples and top-URL counts in pressure windows, by UTC day (pages 1–10). Not a census or PHP-cost attribution. No raw URLs or identities.', 'paginated' => true ],
	];
}

function discoverTasks(): array {
	$result = [];
	foreach ( taskCatalog() as $id => $entry ) {
		$result[] = [ 'task' => $id, 'read_only' => true ] + $entry;
	}
	return [ 'catalog_version' => 16, 'tasks' => $result, 'maintenance_tasks' => discoverJobs(),
		'filesystem' => discoverSourceRoots(),
		'report_max_age_seconds' => REPORT_MAX_AGE, 'maintenance_execution' => 'one queued task per collector tick' ];
}

/** No caller-controlled path, command, executable, SQL, URL or dynamic callable. */
function executeTask( string $task, string $scope, int $page, Closure $diagnostics,
	string $farm = FARM, string $reports = REPORT_DIRECTORY, ?int $clock = null
): array {
	$entry = taskCatalog()[$task] ?? null;
	if ( $entry === null || !in_array( $scope, $entry['scopes'], true ) ||
		$page < 1 || $page > 10 || ( $page !== 1 && !( $entry['paginated'] ?? false ) ) ) {
		return [ 'status' => 'invalid_request', 'read_only' => true, 'hint' => 'Call wikidebates_discover for valid tasks, scopes and pagination.' ];
	}
	$now = $clock ?? time();
	try {
		$data = match ( $task ) {
			'installation' => $diagnostics(),
			'components' => componentInventory( $farm ),
			'maintenance_inventory' => maintenanceInventory( $farm, $scope, $page ),
			'runtime' => runtimeInventory( $farm ),
			'deployment_diagnostics' => deploymentDiagnostics(),
			'incident_windows' => incidentWindows( $reports, $page, $now ),
			'incident_requests' => incidentWindows( $reports, $page, $now, true ),
			'fpm_collector_sources' => fpmCollectorSources( $reports, $now ),
			'internal_workload_observations' => internalWorkloadObservations( $reports, $page, $now ),
			'cgroup_cpu_intervals' => cgroupCpuIntervals( $reports, $page, $now ),
			'request_cpu_windows' => requestCpuWindows( $reports, $page, $now ),
			'cache_status', 'cache_policy', 'graph_status', 'dependency_index_status', 'job_queue_status' => snapshotTask( $task, $scope, $farm, $reports, $now ),
		};
		return [ 'task' => $task, 'scope' => $scope, 'read_only' => true, 'observed_at' => $now, 'data' => $data ];
	} catch ( Throwable ) {
		// Never echo an exception, arbitrary path or environment information.
		return [ 'task' => $task, 'scope' => $scope, 'read_only' => true, 'status' => 'unavailable' ];
	}
}


/** Return only known updater markers and a finite error class, never log lines. */
function projectDeploymentLog( string $raw ): array {
	$markers = [];
	foreach ( [
		'check_available' => 'UPDATE=AVAILABLE',
		'check_current' => 'UPDATE=UP_TO_DATE',
		'check_pending' => 'UPDATE=PENDING',
		'preparation_complete' => 'PREPARATION=COMPLETE',
		'deployment_complete' => 'DEPLOYMENT=COMPLETE',
	] as $key => $line ) {
		$markers[$key] = preg_match( '~(?:\A|\n)' . preg_quote( $line, '~' ) . '\r?(?:\n|\z)~D', $raw ) === 1;
	}
	// The updater prints STOP followed by its error. Only reviewed prefixes
	// are projected; an unknown message must not leak private paths or SQL.
	$stop = null;
	$pos = strrpos( "\n" . $raw, "\nSTOP: " );
	if ( $pos !== false ) {
		$line = substr( "\n" . $raw, $pos + 7, 512 );
		$line = rtrim( explode( "\n", $line, 2 )[0], "\r" );
		$stop = 'other';
		foreach ( [
			'Schema, vendor tree, symlink or gitmodule change requires separate release' => 'unsupported_release_delta',
			'Deploy coordinator changes separately:' => 'coordinator_transition',
			'Deploy native launcher changes separately' => 'launcher_transition',
			'Finish recorded target first' => 'pending_target',
			'Frozen updater differs' => 'frozen_runner_drift',
			'Farm must be on main' => 'wrong_branch',
			'Unexpected Farm checkout' => 'checkout_drift',
			'Unexpected submodule checkout:' => 'checkout_drift',
			'Predecessor review differs:' => 'predecessor_review',
			'Predecessor changed during review' => 'predecessor_review',
			'Configuration changed since approval' => 'config_drift',
			'Both certificates must be published' => 'graph_certificate',
			'Exact revocation failed' => 'graph_revocation',
			'HTTP acceptance failed:' => 'http_acceptance',
			'Missing durable acceptance' => 'missing_acceptance',
			'Target handoff incomplete' => 'handoff_incomplete',
			'Finish the pending release before rehearsal' => 'pending_target',
			'Installed target without accepted receipt' => 'missing_acceptance',
			'Predecessor runtime changed before hold' => 'predecessor_review',
			'Target checkout differs' => 'checkout_drift',
			'CalledProcessError' => 'child_process',
			'TimeoutExpired' => 'timeout',
			'[Errno 11] Resource temporarily unavailable' => 'lock_busy',
		] as $prefix => $reason ) {
			if ( $line === $prefix || str_starts_with( $line, $prefix . ' ' ) ) {
				$stop = $reason;
				break;
			}
		}
		// The updater's run(label, ...) uses a fixed suffix on child-process failure.
		if ( $stop === 'other' && str_ends_with( $line, ' failed; inspect private log' ) ) {
			$stop = 'child_process';
		}
	}
	return [ 'markers' => $markers, 'stop_reason' => $stop,
		'farm_lock_busy' => preg_match( '~(?:\A|\n)Farm deployment/maintenance lock busy; no command executed\.\r?(?:\n|\z)~D', $raw ) === 1 ];
}

/** Observe the fixed pending pointer, without trusting it as an approval. */
function projectPendingDeployment( mixed $pointer ): array {
	$invalid = [ 'status' => 'unavailable', 'reason' => 'invalid_pointer' ];
	if ( !is_array( $pointer ) || !in_array( $pointer['kind'] ?? null, [ 'static', 'reviewed' ], true ) ||
		!is_string( $pointer['folder'] ?? null ) ||
		!preg_match( '/\A([a-f0-9]{40})-([a-f0-9]{40})\z/D', $pointer['folder'], $match ) ||
		!is_array( $pointer['runner'] ?? null ) || count( $pointer['runner'] ) < 1 ||
		count( $pointer['runner'] ) > 32
	) {
		return $invalid;
	}
	foreach ( $pointer['runner'] as $name => $digest ) {
		if ( !is_string( $name ) || !preg_match( '/\A[A-Za-z][A-Za-z0-9_-]{0,80}\.(?:py|php)\z/D', $name ) ||
			!jobHex( $digest, 64 )
		) {
			return $invalid;
		}
	}
	$expected = $pointer['kind'] === 'static' ? [ 'kind', 'folder', 'runner', 'from', 'target' ] :
		[ 'kind', 'folder', 'runner', 'approval' ];
	if ( $pointer['kind'] === 'static' && array_key_exists( 'neutral', $pointer ) ) {
		$expected[] = 'neutral';
		if ( !jobHex( $pointer['neutral'], 64 ) ) {
			return $invalid;
		}
	}
	if ( count( $pointer ) !== count( $expected ) || array_diff( array_keys( $pointer ), $expected ) ||
		( $pointer['kind'] === 'static' &&
			( ( $pointer['from'] ?? null ) !== $match[1] || ( $pointer['target'] ?? null ) !== $match[2] ) ) ||
		( $pointer['kind'] === 'reviewed' && !jobHex( $pointer['approval'] ?? null, 64 ) )
	) {
		return $invalid;
	}
	return [ 'status' => 'observed', 'kind' => $pointer['kind'],
		'from_farm' => $match[1], 'target_farm' => $match[2] ];
}

/** No path from MCP input; a missing observation is not permission to deploy. */
function pendingDeploymentState( string $directory = InstallationProfile::UPDATE_DIRECTORY ): array {
	$unavailable = [ 'status' => 'unavailable' ];
	$path = $directory . '/pending.json';
	clearstatcache( true );
	$dir = @lstat( $directory );
	if ( !$dir || ( $dir['mode'] & 0170777 ) !== 0040700 ||
		$dir['uid'] !== installationStateUid( __FILE__ ) || @realpath( $directory ) !== $directory
	) {
		return $unavailable;
	}
	$st = @lstat( $path );
	if ( !$st ) {
		return [ 'status' => 'not_observed' ];
	}
	$limit = 65536;
	if ( ( $st['mode'] & 0170777 ) !== 0100600 || $st['uid'] !== $dir['uid'] ||
		$st['nlink'] !== 1 || $st['size'] < 2 || $st['size'] > $limit
	) {
		return $unavailable;
	}
	$same = static function ( $s ) use ( $st ): bool {
		foreach ( [ 'dev', 'ino', 'mode', 'uid', 'nlink', 'size', 'mtime', 'ctime' ] as $key ) {
			if ( !$s || $s[$key] !== $st[$key] ) {
				return false;
			}
		}
		return true;
	};
	$f = @fopen( $path, 'rb' );
	if ( !$f ) {
		return $unavailable;
	}
	try {
		if ( !$same( fstat( $f ) ) ) {
			return $unavailable;
		}
		$raw = stream_get_contents( $f, $limit + 1 );
		if ( !is_string( $raw ) || strlen( $raw ) !== $st['size'] || !$same( fstat( $f ) ) ) {
			return $unavailable;
		}
	} finally {
		fclose( $f );
	}
	clearstatcache( true );
	if ( !$same( @lstat( $path ) ) ) {
		return [ 'status' => 'unavailable', 'reason' => 'observation_changed' ];
	}
	return projectPendingDeployment( json_decode( $raw, true, 8 ) );
}

/** Bounded, stable, owner-only file observation; never accept a caller path. */
function reconciliationFile( string $directory, string $name, int $limit ): ?string {
	clearstatcache( true );
	$dir = @lstat( $directory );
	$path = $directory . '/' . $name;
	$st = @lstat( $path );
	if ( !$dir || ( $dir['mode'] & 0170777 ) !== 0040700 ||
		$dir['uid'] !== installationStateUid( __FILE__ ) || @realpath( $directory ) !== $directory ||
		!$st || ( $st['mode'] & 0170777 ) !== 0100600 || $st['uid'] !== $dir['uid'] ||
		$st['nlink'] !== 1 || $st['size'] < 2 || $st['size'] > $limit
	) {
		return null;
	}
	$same = static function ( $s ) use ( $st ): bool {
		foreach ( [ 'dev', 'ino', 'mode', 'uid', 'nlink', 'size', 'mtime', 'ctime' ] as $key ) {
			if ( !$s || $s[$key] !== $st[$key] ) { return false; }
		}
		return true;
	};
	$f = @fopen( $path, 'rb' );
	if ( !$f ) { return null; }
	try {
		if ( !$same( fstat( $f ) ) ) { return null; }
		$raw = stream_get_contents( $f, $limit + 1 );
		if ( !is_string( $raw ) || strlen( $raw ) !== $st['size'] || !$same( fstat( $f ) ) ) {
			return null;
		}
	} finally {
		fclose( $f );
	}
	clearstatcache( true );
	$after = @lstat( $directory );
	return $same( @lstat( $path ) ) && $after && $after['dev'] === $dir['dev'] &&
		$after['ino'] === $dir['ino'] && $after['mode'] === $dir['mode'] &&
		$after['uid'] === $dir['uid'] && @realpath( $directory ) === $directory ? $raw : null;
}

/** Historical supersession evidence only, not a worker lock, health check or authorization. */
function deploymentReconciliation( string $directory, array $receipt, string $log, array $pins, int $now ): array {
	$unavailable = [ 'status' => 'unavailable', 'deployment_authorized' => false ];
	$missing = [ 'status' => 'not_observed', 'deployment_authorized' => false ];
	if ( ( $receipt['state'] ?? null ) !== 'blocked' || ( $receipt['reason'] ?? null ) !== 'updater_not_complete' ) {
		return [ 'status' => 'not_applicable', 'deployment_authorized' => false ];
	}
	$id = $receipt['request_sha'] ?? null;
	if ( !jobHex( $id, 40 ) || !jobHex( $receipt['target_farm'] ?? null, 40 ) ||
		!jobHex( $receipt['target_core'] ?? null, 40 ) || !is_int( $receipt['updated_at'] ?? null ) ||
		$receipt['updated_at'] <= 0 || $receipt['updated_at'] > $now ||
		count( $pins ) !== 4
	) {
		return $unavailable;
	}
	foreach ( [ 'farm', 'core', 'vector', 'minerva' ] as $key ) {
		if ( !jobHex( $pins[$key] ?? null, 40 ) ) { return $unavailable; }
	}
	if ( $pins['farm'] === $receipt['target_farm'] ) { return $missing; }
	$archive = $directory . '/receipts';
	clearstatcache( true );
	$root = @lstat( $directory );
	$dir = @lstat( $archive );
	if ( !$root || ( $root['mode'] & 0170777 ) !== 0040700 ||
		$root['uid'] !== installationStateUid( __FILE__ ) || @realpath( $directory ) !== $directory
	) {
		return $unavailable;
	}
	if ( !$dir ) { return $missing; }
	if ( ( $dir['mode'] & 0170777 ) !== 0040700 || $dir['uid'] !== $root['uid'] ||
		@realpath( $archive ) !== $archive
	) {
		return $unavailable;
	}
	$name = $id . '-' . $pins['farm'] . '.reconciled.json';
	if ( !@lstat( $archive . '/' . $name ) ) { return $missing; }
	$raw = reconciliationFile( $archive, $name, 8192 );
	$original = reconciliationFile( $archive, $id . '.json', 8192 );
	$status = reconciliationFile( $directory, 'status.json', 8192 );
	if ( $raw === null || $original === null || $status !== $original ) { return $unavailable; }
	$old = json_decode( $original, true, 8 );
	$record = json_decode( $raw, true, 8 );
	if ( !is_array( $old ) || count( $old ) !== 9 || ( $old['schema'] ?? null ) !== 1 ||
		!array_key_exists( 'farm_head', $old ) || $old['farm_head'] !== null ||
		!array_key_exists( 'core_head', $old ) || $old['core_head'] !== null
	) {
		return $unavailable;
	}
	foreach ( [ 'request_sha', 'state', 'reason', 'updated_at', 'target_farm', 'target_core' ] as $key ) {
		if ( ( $old[$key] ?? null ) !== $receipt[$key] ) { return $unavailable; }
	}
	if ( !is_array( $record ) || count( $record ) !== 7 || ( $record['schema'] ?? null ) !== 1 ||
		( $record['kind'] ?? null ) !== 'superseded' || ( $record['request_sha'] ?? null ) !== $id ||
		( $record['original_receipt_sha256'] ?? null ) !== hash( 'sha256', $original ) ||
		( $record['original_log_sha256'] ?? null ) !== hash( 'sha256', $log ) ||
		!is_int( $record['observed_at'] ?? null ) || $record['observed_at'] < $receipt['updated_at'] ||
		$record['observed_at'] > $now || !is_array( $record['observed'] ?? null ) ||
		count( $record['observed'] ) !== 4
	) {
		return $unavailable;
	}
	foreach ( $pins as $key => $pin ) {
		if ( ( $record['observed'][$key] ?? null ) !== $pin ) { return $unavailable; }
	}
	if ( reconciliationFile( $archive, $name, 8192 ) !== $raw ||
		reconciliationFile( $directory, 'status.json', 8192 ) !== $original
	) {
		return $unavailable;
	}
	return [ 'status' => 'recorded', 'kind' => 'superseded', 'request_sha' => $id,
		'original_state' => 'blocked', 'observed_at' => $record['observed_at'],
		'observed' => $pins, 'deployment_authorized' => false ];
}

/**
 * Relate the last mailbox receipt to the observed updater pointer by target only.
 * The pointer has no mailbox request identity: even equal targets cannot prove
 * that the recorded receipt describes the current attempt.
 */
function deploymentReceiptRelation( ?array $receipt, array $pending ): string {
	if ( $receipt === null ) {
		return 'receipt_unavailable';
	}
	if ( ( $pending['status'] ?? null ) === 'not_observed' ) {
		return 'pending_not_observed';
	}
	if ( ( $pending['status'] ?? null ) !== 'observed' ||
		!jobHex( $pending['target_farm'] ?? null, 40 ) ) {
		return 'pending_unavailable';
	}
	if ( !jobHex( $receipt['target_farm'] ?? null, 40 ) ) {
		return 'receipt_target_unavailable';
	}
	return $pending['target_farm'] === $receipt['target_farm']
		? 'same_target_attempt_unverified' : 'different_target';
}

/** Fixed private worker directory, terminal receipt only, bounded read, no caller-controlled filename. */
function deploymentDiagnostics( string $directory = InstallationProfile::DEPLOY_REQUEST_DIRECTORY,
	string $updateDirectory = InstallationProfile::UPDATE_DIRECTORY
): array {
	$pending = pendingDeploymentState( $updateDirectory );
	$receipt = deploymentReceipt( $directory );
	$relation = deploymentReceiptRelation( $receipt, $pending );
	if ( $receipt === null ) {
		return [ 'status' => 'unavailable', 'pending' => $pending, 'receipt_relation' => $relation ];
	}
	$result = [ 'receipt' => $receipt, 'log_status' => 'unavailable', 'pending' => $pending,
		'receipt_relation' => $relation, 'log_scope' => 'mailbox_receipt_only' ];
	if ( !in_array( $receipt['state'], [ 'blocked', 'succeeded' ], true ) ) {
		return [ 'status' => 'observed' ] + $result;
	}
	// The request SHA has already been validated by deploymentReceipt().
	$path = $directory . '/deployment-' . $receipt['request_sha'] . '.log';
	clearstatcache( true );
	$st = @lstat( $path );
	$dir = @lstat( $directory );
	$limit = 4 * 1024 * 1024;
	if ( !$dir || ( $dir['mode'] & 0170777 ) !== 0040700 ||
		$dir['uid'] !== installationStateUid( __FILE__ ) || @realpath( $directory ) !== $directory ||
		!$st || ( $st['mode'] & 0170777 ) !== 0100600 || $st['uid'] !== $dir['uid'] ||
		$st['nlink'] !== 1 || $st['size'] < 1 || $st['size'] > $limit
	) {
		return [ 'status' => 'observed' ] + $result;
	}
	$f = @fopen( $path, 'rb' );
	if ( !$f ) {
		return [ 'status' => 'observed' ] + $result;
	}
	try {
		$same = static function ( $s ) use ( $st ): bool {
			foreach ( [ 'dev', 'ino', 'mode', 'uid', 'nlink', 'size', 'mtime', 'ctime' ] as $key ) {
				if ( !$s || $s[$key] !== $st[$key] ) {
					return false;
				}
			}
			return true;
		};
		if ( !$same( fstat( $f ) ) ) {
			return [ 'status' => 'observed' ] + $result;
		}
		$raw = stream_get_contents( $f, $limit + 1 );
		if ( !is_string( $raw ) || strlen( $raw ) !== $st['size'] || !$same( fstat( $f ) ) ) {
			return [ 'status' => 'observed' ] + $result;
		}
	} finally {
		fclose( $f );
	}
	clearstatcache( true );
	if ( !$same( @lstat( $path ) ) || deploymentReceipt( $directory ) !== $receipt ) {
		return [ 'status' => 'unavailable', 'reason' => 'observation_changed' ];
	}
	$result['log_status'] = 'observed';
	$result['log'] = projectDeploymentLog( $raw );
	if ( $receipt['state'] === 'blocked' && $receipt['reason'] === 'updater_not_complete' ) {
		$pins = [ 'farm' => revision( FARM ), 'core' => revision( FARM . '/extensions/Wikidebates' ),
			'vector' => revision( FARM . '/skins/Vector' ), 'minerva' => revision( FARM . '/skins/MinervaNeue' ) ];
		$result['reconciliation'] = deploymentReconciliation( $directory, $receipt, $raw, $pins, time() );
	}
	return [ 'status' => 'observed' ] + $result;
}

function componentInventory( string $farm ): array {
	$root = @realpath( $farm );
	if ( $root === false ) {
		return [ 'status' => 'unavailable' ];
	}
	$text = readGitMetadata( $root, $root . '/.gitmodules', 65536 );
	if ( $text === null ) {
		return [ 'status' => 'unavailable' ];
	}
	$components = [];
	foreach ( preg_split( '/\r?\n/', $text ) as $line ) {
		if ( !preg_match( '/^\s*path\s*=\s*(.+?)\s*$/D', $line, $match ) ) {
			continue;
		}
		$path = $match[1];
		if ( !preg_match( '~\A(?:extensions|skins)/[A-Za-z0-9][A-Za-z0-9_-]{0,79}(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,79})?\z~D', $path ) ||
			isset( $components[$path] ) || count( $components ) >= 100 ) {
			return [ 'status' => 'unavailable' ];
		}
		$sha = revision( $root . '/' . $path, $root );
		$components[$path] = [ 'component' => $path, 'installed_head' => $sha, 'head_readable' => $sha !== null ];
	}
	ksort( $components, SORT_STRING );
	return [ 'status' => 'observed', 'count' => count( $components ), 'components' => array_values( $components ),
		'note' => 'Actual installed HEADs, not an expected gitlink or worktree integrity check.' ];
}

function maintenanceInventory( string $farm, string $scope, int $page ): array {
	$root = @realpath( $farm );
	if ( $root === false || !in_array( $scope, [ 'farm', 'core' ], true ) || $page < 1 || $page > 10 ) {
		return [ 'status' => 'unavailable' ];
	}
	$relative = $scope === 'core' ? 'extensions/Wikidebates/maintenance' : 'maintenance';
	$directory = gitPathWithin( $root, $root . '/' . $relative );
	if ( $directory !== $root . '/' . $relative || !@is_dir( $directory ) ) {
		return [ 'status' => 'unavailable' ];
	}
	$programs = [];
	$scanned = 0;
	foreach ( new DirectoryIterator( $directory ) as $file ) {
		if ( ++$scanned > 1000 ) {
			return [ 'status' => 'unavailable' ];
		}
		$name = $file->getFilename();
		if ( !$file->isLink() && $file->isFile() &&
			preg_match( '/\A[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.(?:php|py|sh|cjs)\z/D', $name ) ) {
			$programs[] = $name;
		}
	}
	sort( $programs, SORT_STRING );
	return [ 'status' => 'observed', 'directory' => $relative, 'total' => count( $programs ),
		'page' => $page, 'page_size' => 50, 'more' => $page * 50 < count( $programs ),
		'programs' => array_slice( $programs, ( $page - 1 ) * 50, 50 ), 'execution_authorized' => false ];
}

function runtimeInventory( string $farm ): array {
	$root = @realpath( $farm );
	$free = $root === false ? false : @disk_free_space( $root );
	$total = $root === false ? false : @disk_total_space( $root );
	$load = function_exists( 'sys_getloadavg' ) ? @sys_getloadavg() : false;
	return [ 'php' => PHP_VERSION, 'sapi' => PHP_SAPI,
		'farm_volume_free_bytes' => $free === false ? null : (int)$free,
		'farm_volume_total_bytes' => $total === false ? null : (int)$total,
		'load_average' => is_array( $load ) ? array_map( static fn ( $n ) => round( (float)$n, 2 ), array_slice( $load, 0, 3 ) ) : null,
		'note' => 'Filesystem capacity, not hosting-account quota.' ];
}

/** Fixed public diagnostic vocabulary: never relay a raw ledger reason or page identity. */
function cacheFailureReasonCodes(): array {
	return [
		'REJECTED_SHORT_OUTPUT', 'RETRY_PUBLIC_IDENTITY_CHANGED', 'RETRY_PAGE_CHANGED',
		'WRITE_FAILED', 'RETRY_MISSING_TOC', 'RETRY_LEGACY_SHORTDESC',
		'RETRY_REVIEWED_LEGACY_OPTIONS', 'RETRY_REVIEWED_DISABLED', 'RETRY_REVIEWED_ORIGIN',
		'RETRY_REVIEWED_TRANSPORT', 'RETRY_REVIEWED_RESPONSE', 'RETRY_REVIEWED_COOKIE_CHRONOLOGY',
		'RETRY_REVIEWED_COOKIE_OTHER', 'RETRY_REVIEWED_COOKIE_UNOBSERVED', 'RETRY_REVIEWED_GRAPH_PROOF',
		'RETRY_REVIEWED_PARSER_PROOF', 'RETRY_REVIEWED_PARSER_EXPIRY', 'RETRY_REVIEWED_PARSER_DEADLINE',
		'RETRY_REVIEWED_NOT_STORED',
		'RETRY_REVIEWED_NO_HEADER', 'RETRY_REVIEWED_BYPASS', 'invalid-vector-report',
		'empty-vector-status', 'invalid-reading-report', 'invalid-reading-count',
		'reading-not-prepared', 'deferred-reviewed-html', 'invalid-minerva-report',
		'invalid-minerva-json', 'invalid-minerva-count', 'minerva-not-prepared',
		'NO_HEADER', 'UNKNOWN_HEADER', 'BYPASS-invalid-reason',
		'BYPASS-storage-error', 'BYPASS-busy', 'BYPASS-mobile-profile',
		'BYPASS-not-stored', 'BYPASS-not-public', 'BYPASS-parser-expiry',
		'BYPASS-parser-proof-missing', 'BYPASS-parser-revision', 'BYPASS-parser-deadline-elapsed',
		'BYPASS-header-set-cookie', 'BYPASS-headers-sent', 'BYPASS-http-status',
		'BYPASS-response', 'BYPASS-extension-veto', 'BYPASS-page',
		'BYPASS-redirect', 'BYPASS-query', 'BYPASS-session',
		'BYPASS-cookie', 'BYPASS-request-headers', 'BYPASS-variant',
		'BYPASS-method', 'subprocess-unavailable', 'subprocess-output-too-large',
		'subprocess-time-limit', 'subprocess-exit', 'command-exit',
		'HTTP_1xx', 'HTTP_2xx', 'HTTP_3xx',
		'HTTP_4xx', 'HTTP_5xx', 'retry',
		'retry-page-changed', 'public-identity-changed', 'invalid-outcome',
		'graph-deferred', 'interrupted', 'superseded',
		'BYPASS-html', 'BYPASS-nonce', 'BYPASS-header-connection',
		'BYPASS-cache-control', 'BYPASS-vary', 'BYPASS-csp-nonce',
		'BYPASS-transport', 'BYPASS-content-type', 'BYPASS-unapproved-header',
		'prior-success-state',
	];
}

/** Reuse the existing bounded ledger sample; no second scan, writes or retries. */
function summarizeCacheFailureReasons( array $errors, ?int $now = null ): array {
	$now ??= time();
	$open = $errors['open'] ?? null;
	$recent = $errors['recent'] ?? null;
	if ( !is_int( $open ) || $open < 0 || !is_array( $recent ) ||
		count( $recent ) !== min( $open, 30 ) ) {
		throw new \RuntimeException( 'Incomplete cache failure sample' );
	}
	$allowed = array_fill_keys( cacheFailureReasonCodes(), true );
	$counts = [];
	$ages = [];
	$attempts = [];
	$unknown = 0;
	foreach ( $recent as $record ) {
		$reason = is_array( $record ) ? ( $record['reason'] ?? null ) : null;
		if ( is_string( $reason ) && preg_match( '/\AHTTP_([1-5])[0-9]{2}\z/D', $reason, $m ) ) {
			$reason = 'HTTP_' . $m[1] . 'xx';
		} elseif ( is_string( $reason ) && preg_match( '/\A(subprocess-exit|command-exit)--?[0-9]{1,3}\z/D', $reason, $m ) ) {
			$reason = $m[1];
		}
		// Native response policy can derive a reason from a header name.
		// Expose the rejection class only, never the header itself.
		if ( is_string( $reason ) && !isset( $allowed[$reason] ) &&
			preg_match( '/\ABYPASS-header-[a-z0-9-]{1,50}\z/D', $reason ) ) {
			$reason = 'BYPASS-unapproved-header';
		} elseif ( is_string( $reason ) && in_array( $reason, [
			'CREATED', 'REUSED', 'LOCAL_HIT', 'HTTP_HIT', 'HIT', 'MISS',
			'created', 'already-valid', 'skipped', 'not-cacheable', 'deferred-no-html',
			'not-an-argument', 'skipped-cache-policy',
		], true ) ) {
			// safeFailureReason prefers the last phase, even when it succeeded.
			// Do not mistake this observation for the root cause of a failure.
			$reason = 'prior-success-state';
		}
		if ( !is_string( $reason ) || !isset( $allowed[$reason] ) ) {
			$unknown++;
			continue;
		}
		$counts[$reason] = ( $counts[$reason] ?? 0 ) + 1;
		// Relative, minute-resolution aggregates only. Missing or invalid
		// metadata must not change the reason counts or imply a fresh retry.
		$last = $record['last_at'] ?? null;
		$age = is_int( $last ) && $last > 0 && $last <= $now ? intdiv( $now - $last, 60 ) : null;
		if ( is_int( $age ) && $age <= 5256000 ) {
			$ages[$reason][] = $age;
		}
		$n = $record['attempts'] ?? null;
		if ( is_int( $n ) && $n >= 1 && $n <= 1000000 ) {
			$attempts[$reason][] = $n;
		}
	}
	// Count descending, then fixed lexical tie-break, independent of record order.
	uksort( $counts, static fn ( $a, $b ) => ( $counts[$b] <=> $counts[$a] ) ?: strcmp( $a, $b ) );
	$result = [
		'errors_recent_sampled' => count( $recent ),
		'errors_recent_unknown' => $unknown,
		'errors_recent_unlisted' => array_sum( array_slice( $counts, 5 ) ),
	];
	$i = 0;
	foreach ( array_slice( $counts, 0, 5, true ) as $reason => $count ) {
		$i++;
		$result['errors_reason_' . $i] = $reason;
		$result['errors_reason_' . $i . '_count'] = $count;
		foreach ( [ 'age_minutes' => $ages, 'attempts' => $attempts ] as $suffix => $groups ) {
			$values = $groups[$reason] ?? [];
			// A partial group is unavailable, rather than a misleading range.
			if ( count( $values ) === $count ) {
				$result['errors_reason_' . $i . '_' . $suffix . '_min'] = min( $values );
				$result['errors_reason_' . $i . '_' . $suffix . '_max'] = max( $values );
			}
		}
	}
	return $result;
}

/** Configured store family, never a backend probe or a raw configuration export.
 * CACHE_ANYTHING is resolved by MediaWiki's own factory in the CLI collector.
 */
function describeConfiguredCacheBackend( mixed $selector, mixed $anything, array $stores, array $ids ): array {
	$unknown = [ 'backend' => 'unknown', 'keyspace_override' => null ];
	if ( $selector === $ids['anything'] ) {
		$selector = $anything;
	}
	if ( !( is_int( $selector ) || is_string( $selector ) ) || $selector === $ids['anything'] ) {
		return $unknown;
	}
	if ( !array_key_exists( $selector, $stores ) ) {
		$kind = match ( $selector ) {
			$ids['none'] => 'disabled',
			$ids['hash'] => 'hash',
			$ids['accel'], 'wincache' => 'local-auto',
			default => 'unknown',
		};
		return [ 'backend' => $kind, 'keyspace_override' => $kind === 'unknown' ? null : false ];
	}
	$spec = $stores[$selector];
	if ( !is_array( $spec ) ) {
		return $unknown;
	}
	$class = $spec['class'] ?? null;
	$kind = array_key_exists( 'factory', $spec ) ? 'custom' : match ( $class ) {
		'SqlBagOStuff', 'Wikimedia\ObjectCache\SqlBagOStuff' => 'sql',
		'Wikimedia\ObjectCache\EmptyBagOStuff' => 'disabled',
		'Wikimedia\ObjectCache\HashBagOStuff' => 'hash',
		'Wikimedia\ObjectCache\APCUBagOStuff' => 'apcu',
		'Wikimedia\ObjectCache\MemcachedPeclBagOStuff', 'Wikimedia\ObjectCache\MemcachedPhpBagOStuff' => 'memcached',
		'RedisBagOStuff', 'Wikimedia\ObjectCache\RedisBagOStuff' => 'redis',
		'Wikimedia\ObjectCache\MultiWriteBagOStuff' => 'multi',
		'Wikimedia\ObjectCache\RESTBagOStuff' => 'rest',
		default => is_string( $class ) ? 'custom' : 'unknown',
	};
	// Presence of an override, not its value or a guarantee about the actual key.
	return [ 'backend' => $kind, 'keyspace_override' => array_key_exists( 'keyspace', $spec ) ];
}

/** Only these scalar fields can cross the CLI-to-MCP report boundary. */
function snapshotFields(): array {
	return [
		'cache_status' => [
			'queue_total' => 'count', 'schema_1' => 'count', 'schema_2' => 'count',
			'legacy_ready' => 'count', 'legacy_blocked' => 'count', 'disappeared' => 'count',
			'backfill_state' => [ 'running', 'paused', 'stopped', 'complete', 'failed', 'retired', 'trial-ended', 'no_checkpoint', 'unknown' ],
			'backfill_completed' => 'count', 'backfill_skipped' => 'count', 'backfill_deferred' => 'count',
			'errors_open' => 'count', 'errors_resolved' => 'count',
			'errors_recent_sampled' => 'count', 'errors_recent_unknown' => 'count', 'errors_recent_unlisted' => 'count',
			'errors_reason_1' => cacheFailureReasonCodes(), 'errors_reason_1_count' => 'count',
			'errors_reason_1_age_minutes_min' => 'failure-age', 'errors_reason_1_age_minutes_max' => 'failure-age',
			'errors_reason_1_attempts_min' => 'failure-attempts', 'errors_reason_1_attempts_max' => 'failure-attempts',
			'errors_reason_2' => cacheFailureReasonCodes(), 'errors_reason_2_count' => 'count',
			'errors_reason_2_age_minutes_min' => 'failure-age', 'errors_reason_2_age_minutes_max' => 'failure-age',
			'errors_reason_2_attempts_min' => 'failure-attempts', 'errors_reason_2_attempts_max' => 'failure-attempts',
			'errors_reason_3' => cacheFailureReasonCodes(), 'errors_reason_3_count' => 'count',
			'errors_reason_3_age_minutes_min' => 'failure-age', 'errors_reason_3_age_minutes_max' => 'failure-age',
			'errors_reason_3_attempts_min' => 'failure-attempts', 'errors_reason_3_attempts_max' => 'failure-attempts',
			'errors_reason_4' => cacheFailureReasonCodes(), 'errors_reason_4_count' => 'count',
			'errors_reason_4_age_minutes_min' => 'failure-age', 'errors_reason_4_age_minutes_max' => 'failure-age',
			'errors_reason_4_attempts_min' => 'failure-attempts', 'errors_reason_4_attempts_max' => 'failure-attempts',
			'errors_reason_5' => cacheFailureReasonCodes(), 'errors_reason_5_count' => 'count',
			'errors_reason_5_age_minutes_min' => 'failure-age', 'errors_reason_5_age_minutes_max' => 'failure-age',
			'errors_reason_5_attempts_min' => 'failure-attempts', 'errors_reason_5_attempts_max' => 'failure-attempts',
		],
		'cache_policy' => [
			'main_backend' => [ 'disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown' ], 'main_keyspace_override' => 'bool',
			'parser_backend' => [ 'disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown' ], 'parser_keyspace_override' => 'bool',
			'message_backend' => [ 'disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown' ], 'message_keyspace_override' => 'bool',
			'session_backend' => [ 'disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown' ], 'session_keyspace_override' => 'bool',
			'stash_backend' => [ 'disabled', 'sql', 'memcached', 'redis', 'apcu', 'hash', 'local-auto', 'multi', 'rest', 'custom', 'unknown' ], 'stash_keyspace_override' => 'bool',
			'cache_prefix_explicit' => 'bool',
			'wan_cache_override' => 'bool',
			'wan_options_present' => 'bool',
			'database_messages' => 'bool',
			'local_message_cache' => 'bool',
			'sidebar_cache' => 'bool',
			'site_css' => 'bool',
			'site_js' => 'bool',
			'user_css' => 'bool',
			'user_js' => 'bool',
			'parent_retention' => 'bool',
			'indirect_requested' => 'bool',
			'independent_deadline_requested' => 'bool',
			'standard_mobile' => 'bool',
			'standard_vector' => 'bool',
			'reading_fragments' => 'bool',
			'reading_shared_requested' => 'bool',
			'profile_transition_requested' => 'bool',
			'file_replay_mode' => [ 'disabled', 'scoped', 'global', 'invalid' ], 'file_replay_scope_count' => 'count',
		],
		'graph_status' => [
			'reader_enabled' => 'bool', 'configured_contract_valid' => 'bool', 'epoch' => 'count',
			'checkpoint' => 'count', 'valid_until' => 'count', 'contract_matches' => 'bool',
			'pending' => 'count', 'quarantine' => 'bool', 'fence_matches' => 'bool',
		],
		'dependency_index_status' => [
			'phase' => [ 'unmarked', 'generation', 'build', 'audit', 'discard' ],
			'epoch_matches_observed' => 'bool', 'rows' => 'count', 'checked' => 'count',
		],
		'job_queue_status' => [ 'queued' => 'count' ],
	];
}

/** Validate the same aggregate marker projection at the collector and HTTP boundaries. */
function validDependencyIndexProjection( array $row ): bool {
	foreach ( [ 'phase', 'epoch_matches_observed', 'rows', 'checked' ] as $key ) {
		if ( !array_key_exists( $key, $row ) ) {
			return false;
		}
	}
	$phase = $row['phase'];
	$matches = $row['epoch_matches_observed'];
	$rows = $row['rows'];
	$checked = $row['checked'];
	if ( $phase === 'unmarked' ) {
		return $matches === null && $rows === null && $checked === null;
	}
	if ( !is_bool( $matches ) ) {
		return false;
	}
	if ( $phase === 'discard' ) {
		return $rows === null && $checked === null;
	}
	if ( !is_int( $rows ) || $rows < 0 || $rows > 150000 ) {
		return false;
	}
	return match ( $phase ) {
		'generation' => $checked === null,
		'build' => $checked === 0,
		'audit' => is_int( $checked ) && $checked >= 0 && $checked <= $rows,
		default => false,
	};
}

/** MariaDB may return decimal integer fields as strings. Never coerce malformed values. */
function dependencyMarkerInt( mixed $value, int $min, int $max ): ?int {
	if ( is_string( $value ) && preg_match( '/^(?:0|[1-9][0-9]{0,18})$/D', $value ) &&
		(string)(int)$value === $value ) {
		$value = (int)$value;
	}
	return is_int( $value ) && $value >= $min && $value <= $max ? $value : null;
}

/** Project exactly one observed control row. This is not a schema or row-set audit. */
function projectDependencyIndexMarker( array $row ): array {
	$unavailable = [ 'status' => 'unavailable' ];
	foreach ( [ 'graph_epoch', 'generation_id', 'generation_epoch', 'generation_rows',
		'build_id', 'build_epoch', 'build_phase', 'build_rows', 'build_checked' ] as $key ) {
		if ( !array_key_exists( $key, $row ) ) {
			return $unavailable;
		}
	}
	$epoch = dependencyMarkerInt( $row['graph_epoch'], 1, PHP_INT_MAX - 1 );
	$generation = $row['generation_id'] !== null;
	$build = $row['build_id'] !== null;
	if ( $epoch === null || ( $generation && $build ) ||
		( !$generation && ( $row['generation_epoch'] !== null || $row['generation_rows'] !== null ) ) ||
		( !$build && ( $row['build_epoch'] !== null || $row['build_phase'] !== null ||
			$row['build_rows'] !== null || $row['build_checked'] !== null ) ) ) {
		return $unavailable;
	}
	$values = [ 'phase' => 'unmarked', 'epoch_matches_observed' => null, 'rows' => null, 'checked' => null ];
	if ( $generation || $build ) {
		$prefix = $generation ? 'generation_' : 'build_';
		$id = dependencyMarkerInt( $row[$prefix . 'id'], 1, 1 );
		$markerEpoch = dependencyMarkerInt( $row[$prefix . 'epoch'], 1, $epoch );
		$rows = dependencyMarkerInt( $row[$prefix . 'rows'], 0, 150000 );
		$checked = $build ? dependencyMarkerInt( $row['build_checked'], 0, 150000 ) : null;
		$phase = $generation ? 'generation' : $row['build_phase'];
		if ( $id === null || $markerEpoch === null || $rows === null ||
			( $build && ( $checked === null || !in_array( $phase, [ 'build', 'audit', 'discard' ], true ) ) ) ) {
			return $unavailable;
		}
		// Discard retains historical counters that do not describe the remaining rows.
		$values = [ 'phase' => $phase, 'epoch_matches_observed' => $markerEpoch === $epoch,
			'rows' => $phase === 'discard' ? null : $rows, 'checked' => $phase === 'discard' ? null : $checked ];
	}
	return validDependencyIndexProjection( $values ) ? [ 'status' => 'observed' ] + $values : $unavailable;
}

/** Rebuild the public result from a strict scalar schema. Never relay raw reports. */
function selectSnapshotFields( string $task, array $report ): array {
	$schema = snapshotFields()[$task] ?? [];
	if ( $task === 'dependency_index_status' && !validDependencyIndexProjection( $report ) ) {
		$report = [];
	}
	$result = [];
	foreach ( $schema as $name => $type ) {
		$value = $report[$name] ?? null;
		$result[$name] = match ( $type ) {
			'count' => is_int( $value ) && $value >= 0 ? $value : null,
			'failure-age' => is_int( $value ) && $value >= 0 && $value <= 5256000 ? $value : null,
			'failure-attempts' => is_int( $value ) && $value >= 1 && $value <= 1000000 ? $value : null,
			'bool' => is_bool( $value ) ? $value : null,
			default => is_array( $type ) && is_string( $value ) && in_array( $value, $type, true ) ? $value : null,
		};
	}
	if ( $task === 'cache_status' ) {
		for ( $i = 1; $i <= 5; $i++ ) {
			$prefix = 'errors_reason_' . $i;
			foreach ( [ 'age_minutes', 'attempts' ] as $suffix ) {
				$min = $prefix . '_' . $suffix . '_min';
				$max = $prefix . '_' . $suffix . '_max';
				if ( $result[$prefix] === null || !is_int( $result[$prefix . '_count'] ) ||
					$result[$prefix . '_count'] < 1 || $result[$prefix . '_count'] > 30 ||
					$result[$min] === null || $result[$max] === null || $result[$min] > $result[$max] ) {
					$result[$min] = $result[$max] = null;
				}
			}
		}
	}
	return $result;
}

/** Read one bounded private file, rejecting symlinks, hardlinks and races. */
function loadSnapshot( string $directory, string $lang ): ?array {
	if ( !in_array( $lang, [ 'fr', 'en' ], true ) ) {
		return null;
	}
	$value = readPrivateReport( $directory, $lang . '.json', 8192 );
	return is_array( $value ) && ( $value['schema'] ?? null ) === 1 &&
		( $value['wiki'] ?? null ) === $lang && is_int( $value['observed_at'] ?? null ) ? $value : null;
}

/** Internal filenames and size limits only. */
function readPrivateReport( string $directory, string $filename, int $maximum ): ?array {
	if ( !preg_match( '/^(?:fr|en|incidents-(?:[1-9]|10)|fpm-sources|workload-(?:[0-9]|1[0-3])|cgroup-cpu-(?:[0-9]|1[0-3])|request-cpu-(?:[0-9]|1[0-3]))\.json$/D', $filename ) || @realpath( $directory ) !== $directory ) {
		return null;
	}
	$parent = @lstat( $directory );
	$path = $directory . '/' . $filename;
	$before = @lstat( $path );
	if ( !$parent || ( $parent['mode'] & 0170777 ) !== 0040700 ||
		!$before || ( $before['mode'] & 0170777 ) !== 0100600 ||
		$before['uid'] !== $parent['uid'] || $before['nlink'] !== 1 ||
		$before['size'] < 2 || $before['size'] > $maximum ) {
		return null;
	}
	$handle = @fopen( $path, 'rb' );
	if ( !$handle ) {
		return null;
	}
	try {
		$opened = fstat( $handle );
		if ( !$opened || $opened['dev'] !== $before['dev'] || $opened['ino'] !== $before['ino'] ||
			$opened['mode'] !== $before['mode'] || $opened['uid'] !== $before['uid'] ||
			$opened['nlink'] !== 1 || $opened['size'] !== $before['size'] ) {
			return null;
		}
		$text = stream_get_contents( $handle, $maximum + 1 );
		$value = is_string( $text ) && strlen( $text ) === $opened['size'] ? json_decode( $text, true, 12 ) : null;
		return is_array( $value ) ? $value : null;
	} finally {
		fclose( $handle );
	}
}

/** The web worker reads only the projected private CLI report, never source files. */
function fpmCollectorSources( string $directory, int $now ): array {
	$missing = [ 'status' => 'unavailable', 'execution_verified' => false, 'notification_policy_verified' => false ];
	$row = readPrivateReport( $directory, 'fpm-sources.json', 4096 );
	if ( !is_array( $row ) || count( $row ) !== 5 || ( $row['schema'] ?? null ) !== 1 ||
		!is_int( $row['observed_at'] ?? null ) || $row['observed_at'] <= 0 || $row['observed_at'] > $now ||
		!in_array( $row['directory_status'] ?? null, [ 'observed', 'absent', 'unavailable' ], true ) ||
		!in_array( $row['opt_in'] ?? null, [ 'enabled', 'invalid', 'absent', 'unavailable' ], true ) ||
		!is_array( $row['sources'] ?? null )
	) {
		return $missing;
	}
	$age = $now - $row['observed_at'];
	if ( $age > REPORT_MAX_AGE ) {
		return [ 'status' => 'stale', 'observed_at' => $row['observed_at'], 'age_seconds' => $age ] + $missing;
	}
	$limits = [ 'collector' => 65536, 'health_probe' => 262144, 'incident_agent' => 262144,
		'acl_helper' => 65536, 'workload_collector' => 65536, 'workload_probe' => 131072 ];
	if ( count( $row['sources'] ) !== count( $limits ) ) {
		return $missing;
	}
	$rows = [];
	foreach ( $limits as $role => $limit ) {
		$source = $row['sources'][$role] ?? null;
		$status = is_array( $source ) ? ( $source['status'] ?? null ) : null;
		if ( !in_array( $status, [ 'observed', 'absent', 'unavailable' ], true ) ||
			( $row['directory_status'] !== 'observed' && $status !== 'unavailable' ) ) {
			return $missing;
		}
		if ( $status !== 'observed' ) {
			if ( count( $source ) !== 1 ) {
				return $missing;
			}
			$rows[$role] = [ 'status' => $status ];
			continue;
		}
		if ( count( $source ) !== 5 || !is_int( $source['bytes'] ?? null ) ||
			$source['bytes'] <= 0 || $source['bytes'] > $limit ||
			!in_array( $source['mode'] ?? null, [ '600', '700' ], true ) ||
			!is_string( $source['sha256'] ?? null ) || !preg_match( '/\A[a-f0-9]{64}\z/D', $source['sha256'] ) ||
			!is_string( $source['git_blob'] ?? null ) || !preg_match( '/\A[a-f0-9]{40}\z/D', $source['git_blob'] )
		) {
			return $missing;
		}
		$rows[$role] = [ 'status' => 'observed', 'bytes' => $source['bytes'], 'mode' => $source['mode'],
			'sha256' => $source['sha256'], 'git_blob' => $source['git_blob'] ];
	}
	if ( $row['directory_status'] !== 'observed' && $row['opt_in'] !== 'unavailable' ) {
		return $missing;
	}
	return [ 'status' => $row['directory_status'], 'observed_at' => $row['observed_at'],
		'age_seconds' => $age, 'sources' => $rows, 'opt_in' => $row['opt_in'],
		'note' => 'File identity at collection only. Compare exact GitHub source fingerprints; no proof of running code, cron, causal attribution or notification policy.' ] + $missing;
}

/** Compact fixed-shape passive samples; no process identities, raw JSON or causality. */
function internalWorkloadObservations( string $directory, int $page, int $now ): array {
	if ( $page < 1 || $page > 10 ) {
		return [ 'status' => 'invalid_request' ];
	}
	$day = intdiv( $now, 86400 ) * 86400 - ( $page - 1 ) * 86400;
	$missing = [ 'status' => 'unavailable', 'day_utc' => gmdate( 'Y-m-d', $day ), 'samples' => [],
		'attribution' => 'not_established', 'notification_policy' => 'unchanged' ];
	$record = readPrivateReport( $directory, 'workload-' . ( intdiv( $day, 86400 ) % 14 ) . '.json', 524288 );
	if ( !is_array( $record ) || ( $record['schema'] ?? null ) !== 1 || ( $record['day'] ?? null ) !== $day ||
		!is_bool( $record['limited'] ?? null ) || !is_array( $record['samples'] ?? null ) ||
		!array_is_list( $record['samples'] ) || count( $record['samples'] ) > 300 ) {
		return $missing;
	}
	$groups = [ 'ssh_descendant', 'cron_descendant', 'reviewed_service_candidate', 'apache_shared',
		'php_fpm_shared', 'web_descendant', 'database_shared', 'launcher', 'observer', 'other_or_unknown' ];
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 8192;
	$seconds = static fn ( $v ): bool => ( is_int( $v ) || is_float( $v ) ) && is_finite( (float)$v ) && $v >= 0 && $v <= 1000000;
	$list = static fn ( $v, int $n ): bool => is_array( $v ) && array_is_list( $v ) && count( $v ) === $n;
	$safe = [];
	$lastAt = null;
	foreach ( $record['samples'] as $row ) {
		if ( !$list( $row, 8 ) ) {
			return $missing;
		}
		[ $start, $at, $elapsed, $host, $values, $first, $last, $changes ] = $row;
		if ( !is_int( $start ) || !is_int( $at ) || $at < $day || $at >= $day + 86400 ||
			$at > $now || $start > $at || $start < $at - 10 || ( $lastAt !== null && $at <= $lastAt ) ||
			!$seconds( $elapsed ) || $elapsed < 0.1 || $elapsed > 9 ||
			( $host !== null && ( !$list( $host, 2 ) || !$seconds( $host[0] ) || !$seconds( $host[1] ) ||
				$host[0] <= 0 || $host[1] > $host[0] ) ) ||
			!$list( $values, count( $groups ) ) || !$list( $changes, 4 ) ) {
			return $missing;
		}
		foreach ( [ $first, $last ] as $scan ) {
			if ( !$list( $scan, 6 ) || !$count( $scan[0] ) || !$count( $scan[1] ) ||
				!$count( $scan[2] ) || !$count( $scan[3] ) || !is_bool( $scan[4] ) || !is_bool( $scan[5] ) ||
				$scan[0] !== $scan[1] + $scan[2] || $scan[3] > $scan[1] ) {
				return $missing;
			}
		}
		foreach ( $changes as $value ) {
			if ( !$count( $value ) ) {
				return $missing;
			}
		}
		$processes = 0;
		foreach ( $values as $group ) {
			if ( !$list( $group, 3 ) || !$count( $group[0] ) || !$count( $group[1] ) || $group[1] > $group[0] ||
				( $group[2] === null ) !== ( $group[1] === 0 ) || ( $group[2] !== null && !$seconds( $group[2] ) ) ) {
				return $missing;
			}
			$processes += $group[0];
		}
		if ( $processes !== $last[1] ) {
			return $missing;
		}
		$safe[] = $row;
		$lastAt = $at;
	}
	if ( $lastAt === null ) {
		return $missing;
	}
	$age = $now - $lastAt;
	return [
		'status' => $page === 1 ? ( $age > 420 ? 'stale' : 'observed' ) : 'historical',
		'day_utc' => $missing['day_utc'], 'latest_age_seconds' => $age, 'samples_count' => count( $safe ),
		'limited' => $record['limited'], 'samples' => $safe,
		'columns' => [ 'started_at', 'observed_at', 'elapsed_seconds', 'host', 'groups', 'first_scan', 'last_scan', 'changes' ],
		'host_columns' => [ 'total_cpu_seconds', 'busy_cpu_seconds' ], 'group_order' => $groups,
		'group_columns' => [ 'processes', 'measured', 'cpu_seconds' ],
		'scan_columns' => [ 'listed', 'readable', 'unreadable', 'cgroup_unreadable', 'limited', 'scan_failed' ],
		'change_columns' => [ 'disappeared_or_reused', 'new_or_reused', 'classification_changed', 'counter_regressed' ],
		'note' => 'Discrete samples of visible processes only; short-lived processes between scans and shared-service origins are unobservable. Missing samples and null values are not zero. CPU seconds may exceed wall time. No causal inference or suppression.'
	] + $missing;
}

/** The web worker reads only normalized intervals, never private baseline identifiers. */
function cgroupCpuIntervals( string $directory, int $page, int $now ): array {
	if ( $page < 1 || $page > 10 ) {
		return [ 'status' => 'invalid_request' ];
	}
	$day = intdiv( $now, 86400 ) * 86400 - ( $page - 1 ) * 86400;
	$missing = [ 'status' => 'unavailable', 'day_utc' => gmdate( 'Y-m-d', $day ), 'intervals' => [],
		'attribution' => 'not_established', 'notification_policy' => 'unchanged' ];
	$record = readPrivateReport( $directory, 'cgroup-cpu-' . ( intdiv( $day, 86400 ) % 14 ) . '.json', 524288 );
	$states = [ 'observed', 'baseline', 'reboot', 'gap_or_clock_change', 'unavailable', 'root_changed' ];
	if ( !is_array( $record ) || ( $record['schema'] ?? null ) !== 1 || ( $record['day'] ?? null ) !== $day ||
		!is_int( $record['collected_at'] ?? null ) || $record['collected_at'] < $day ||
		$record['collected_at'] >= $day + 86400 || $record['collected_at'] > $now ||
		!in_array( $record['collection_status'] ?? null, $states, true ) ||
		!is_bool( $record['limited'] ?? null ) || !is_array( $record['intervals'] ?? null ) ||
		!array_is_list( $record['intervals'] ) || count( $record['intervals'] ) > 900 ) {
		return $missing;
	}
	$roles = [ 'root', 'init', 'system', 'users', 'apache', 'php_fpm', 'mariadb', 'mysql', 'cron', 'ssh', 'root_user', 'monitor_user' ];
	$parents = [ null, 'root', 'root', 'root', 'system', 'system', 'system', 'system', 'system', 'system', 'users', 'users' ];
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 9007199254740991;
	$list = static fn ( $v, int $n ): bool => is_array( $v ) && array_is_list( $v ) && count( $v ) === $n;
	$safe = [];
	$last = null;
	foreach ( $record['intervals'] as $row ) {
		if ( !$list( $row, 5 ) ) {
			return $missing;
		}
		[ $start, $end, $elapsed, $scan, $values ] = $row;
		if ( !$count( $start ) || !$count( $end ) || !$count( $elapsed ) || !$count( $scan ) ||
			$end < $day || $end >= $day + 86400 || $end > $record['collected_at'] ||
			$end - $start < 1 || $end - $start > 903 || $elapsed < 1000000 || $elapsed > 900000000 ||
			abs( ( $end - $start ) * 1000000 - $elapsed ) > 3000000 || $scan > 2000000 ||
			( $last !== null && $start < $last ) || !$list( $values, count( $roles ) ) ) {
			return $missing;
		}
		foreach ( $values as $value ) {
			if ( !$list( $value, 2 ) || !in_array( $value[0], [ 'observed', 'unavailable', 'identity_changed', 'counter_regressed' ], true ) ||
				( $value[0] === 'observed' ? !$count( $value[1] ) : $value[1] !== null ) ) {
				return $missing;
			}
		}
		if ( $values[0][0] !== 'observed' ) {
			return $missing;
		}
		$safe[] = $row;
		$last = $end;
	}
	if ( $record['collection_status'] === 'observed' && $last !== $record['collected_at'] ) {
		return $missing;
	}
	$age = $now - $record['collected_at'];
	return [
		'status' => $page === 1 ? ( $age > 420 ? 'stale' : $record['collection_status'] ) : 'historical',
		'day_utc' => $missing['day_utc'], 'collection_status' => $record['collection_status'],
		'collected_at' => $record['collected_at'], 'age_seconds' => $age, 'interval_count' => count( $safe ),
		'limited' => $record['limited'], 'intervals' => $safe,
		'columns' => [ 'start_at', 'end_at', 'elapsed_usec', 'max_scan_usec', 'values' ],
		'group_order' => $roles, 'parent_order' => $parents, 'value_columns' => [ 'status', 'cpu_usage_delta_usec' ],
		'note' => 'CPU accounting of nested cgroup trees, not host utilization or traffic origin. Parent includes descendants; never sum parent and child. SSH service may omit user sessions; cron may include unrelated tasks. Counter reset, gaps and missing groups are not zero. Samples are not perfectly simultaneous. No suppression.'
	] + $missing;
}

/** Independent fixed-shape validation of the partitions of matched request CPU. */
function validRequestCpuDetails( mixed $details, array $groups ): bool {
	$list = static fn ( $v, int $n ): bool => is_array( $v ) && array_is_list( $v ) && count( $v ) === $n;
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 200000;
	$number = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 9007199254740991;
	if ( !$list( $details, 2 ) && !$list( $details, 3 ) ) {
		return false;
	}
	$totals = $apiMinimum = [];
	foreach ( $groups as $g ) {
		$totals[$g[0]] = [ $g[1], $g[2] ];
		$apiMinimum[$g[0]] = [ $g[3] + $g[5], $g[4] + $g[6] ];
	}
	$axes = [ [ $details[0], count( $details ) === 3 ? 18 : 11, 6 ], [ $details[1], 6, 4 ] ];
	if ( count( $details ) === 3 ) {
		$axes[] = [ $details[2], 2, 4 ];
	}
	foreach ( $axes as [ $axis, $categories, $width ] ) {
		if ( !is_array( $axis ) || !array_is_list( $axis ) || count( $axis ) > 9 * $categories ) {
			return false;
		}
		$sums = array_fill_keys( array_keys( $totals ), [ 0, 0 ] );
		$last = -1;
		$api = [];
		foreach ( $axis as $entry ) {
			if ( !$list( $entry, $width ) ) {
				return false;
			}
			[ $wiki, $category, $n, $used ] = $entry;
			if ( !$count( $wiki ) || !isset( $totals[$wiki] ) || !$count( $category ) || $category >= $categories ||
				$wiki * $categories + $category <= $last || !$count( $n ) || $n === 0 || !$number( $used ) ) {
				return false;
			}
			if ( $width === 6 ) {
				[ , , , , $refused, $refusedCpu ] = $entry;
				if ( !$count( $refused ) || $refused > $n || !$number( $refusedCpu ) || $refusedCpu > $used ||
					( $refused === 0 && $refusedCpu !== 0 ) ) {
					return false;
				}
				if ( $category === 0 ) {
					$api[$wiki] = [ $n, $used ];
				}
			}
			$last = $wiki * $categories + $category;
			$sums[$wiki][0] += $n;
			$sums[$wiki][1] += $used;
			if ( $sums[$wiki][0] > $totals[$wiki][0] || $sums[$wiki][1] > $totals[$wiki][1] ) {
				return false;
			}
		}
		if ( $sums !== $totals ) {
			return false;
		}
		if ( $width === 6 ) {
			foreach ( $apiMinimum as $wiki => $min ) {
				$value = $api[$wiki] ?? [ 0, 0 ];
				if ( $value[0] < $min[0] || $value[1] < $min[1] ) {
					return false;
				}
			}
		}
	}
	return true;
}

/** Optional positive subset of the API family, never an origin verdict. */
function validRequestAccountEvidence( mixed $evidence, array $details, int $matched ): bool {
	$list = static fn ( $v, int $n ): bool => is_array( $v ) && array_is_list( $v ) && count( $v ) === $n;
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 200000;
	$number = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 9007199254740991;
	if ( !$list( $evidence, 4 ) || count( $details ) !== 3 ) {
		return false;
	}
	[ $status, $meta, $rejected, $positive ] = $evidence;
	if ( !$count( $rejected ) || !is_array( $positive ) || !array_is_list( $positive ) || count( $positive ) > 8 ) {
		return false;
	}
	if ( in_array( $status, [ 'absent', 'unavailable' ], true ) ) {
		return $meta === null && $rejected === 0 && $positive === [];
	}
	if ( !$list( $meta, 4 ) ) {
		return false;
	}
	foreach ( $meta as $v ) {
		if ( !$number( $v ) ) {
			return false;
		}
	}
	[ $size, $lines, $malformed, $duplicates ] = $meta;
	if ( $size > 16 * 1024 * 1024 || !$count( $lines ) || $malformed + $duplicates > $lines ) {
		return false;
	}
	if ( $status === 'empty' ) {
		return $meta === [ 0, 0, 0, 0 ] && $rejected === 0 && $positive === [];
	}
	if ( $size === 0 || $lines === 0 || $size < $lines ) {
		return false;
	}
	if ( $status === 'invalid' ) {
		return $malformed + $duplicates > 0 && $rejected === 0 && $positive === [];
	}
	if ( $status !== 'observed' || $malformed !== 0 || $duplicates !== 0 ) {
		return false;
	}
	$limits = [];
	foreach ( $details[0] as $family ) {
		if ( $family[1] === 0 ) {
			$limits[$family[0]] = [ $family[2], $family[3] ];
		}
	}
	$last = -1;
	$total = $rejected;
	foreach ( $positive as $entry ) {
		if ( !$list( $entry, 3 ) ) {
			return false;
		}
		[ $wiki, $n, $used ] = $entry;
		if ( !$count( $wiki ) || $wiki <= $last || $wiki >= 8 || !isset( $limits[$wiki] ) ||
			!$count( $n ) || $n === 0 || !$number( $used ) || $n > $limits[$wiki][0] || $used > $limits[$wiki][1] ) {
			return false;
		}
		$last = $wiki;
		$total += $n;
	}
	return $total <= min( $matched, $lines );
}

/** Optional original-route subset of matched FR/EN special requests. */
function validRequestAuthEvidence( mixed $evidence, array $details ): bool {
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 200000;
	$number = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 9007199254740991;
	if ( !is_array( $evidence ) || !array_is_list( $evidence ) || count( $evidence ) < 1 ||
		count( $evidence ) > 48 || count( $details ) !== 3 ) {
		return false;
	}
	$limits = $provenance = $sums = [];
	foreach ( $details[0] as $family ) {
		if ( $family[0] < 2 && in_array( $family[1], [ 3, 11 ], true ) ) {
			$wiki = $family[0];
			$limits[$wiki] ??= [ 0, 0, 0, 0 ];
			for ( $i = 0; $i < 4; $i++ ) {
				$limits[$wiki][$i] += $family[$i + 2];
			}
		}
	}
	foreach ( $details[2] as $source ) {
		if ( $source[1] === 0 ) {
			$provenance[$source[0]] = [ $source[2], $source[3] ];
		}
	}
	$last = -1;
	foreach ( $evidence as $entry ) {
		if ( !is_array( $entry ) || !array_is_list( $entry ) || count( $entry ) !== 8 ) {
			return false;
		}
		[ $wiki, $kind, $verb, $seen, $n, $used, $refused, $refusedCpu ] = $entry;
		if ( !$count( $wiki ) || !isset( $limits[$wiki], $provenance[$wiki] ) ||
			!$count( $kind ) || $kind >= 4 || !$count( $verb ) || $verb >= 3 ||
			!$count( $seen ) || $seen >= 2 || !$count( $n ) || $n === 0 ||
			!$count( $refused ) || $refused > $n || !$number( $used ) || !$number( $refusedCpu ) ||
			$refusedCpu > $used || ( $refused === 0 && $refusedCpu !== 0 ) ) {
			return false;
		}
		$key = ( ( $wiki * 4 + $kind ) * 3 + $verb ) * 2 + $seen;
		if ( $key <= $last ) {
			return false;
		}
		$last = $key;
		$sums[$wiki] ??= [ 0, 0, 0, 0 ];
		for ( $i = 0; $i < 4; $i++ ) {
			$sums[$wiki][$i] += $entry[$i + 4];
			if ( $sums[$wiki][$i] > $limits[$wiki][$i] ) {
				return false;
			}
		}
		if ( $sums[$wiki][0] > $provenance[$wiki][0] || $sums[$wiki][1] > $provenance[$wiki][1] ) {
			return false;
		}
	}
	return true;
}

/** Read normalized aggregates only; raw logs and request identifiers stay in CLI memory. */
function requestCpuWindows( string $directory, int $page, int $now ): array {
	if ( $page < 1 || $page > 10 ) {
		return [ 'status' => 'invalid_request' ];
	}
	$day = intdiv( $now, 86400 ) * 86400 - ( $page - 1 ) * 86400;
	$missing = [ 'status' => 'unavailable', 'day_utc' => gmdate( 'Y-m-d', $day ), 'windows' => [],
		'attribution' => 'not_established', 'notification_policy' => 'unchanged' ];
	$record = readPrivateReport( $directory, 'request-cpu-' . ( intdiv( $day, 86400 ) % 14 ) . '.json', 4 * 1024 * 1024 );
	if ( !is_array( $record ) || ( $record['schema'] ?? null ) !== 1 || ( $record['day'] ?? null ) !== $day ||
		!is_array( $record['windows'] ?? null ) || !array_is_list( $record['windows'] ) || count( $record['windows'] ) > 288 ) {
		return $missing;
	}
	$wikis = [ 'FR', 'EN', 'DE', 'ES', 'IT', 'PT', 'DEV', 'FARM', 'MILITOTHEQUE' ];
	$count = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 200000;
	$number = static fn ( $v ): bool => is_int( $v ) && $v >= 0 && $v <= 9007199254740991;
	$list = static fn ( $v, int $n ): bool => is_array( $v ) && array_is_list( $v ) && count( $v ) === $n;
	$source = static function ( $s, int $captured ) use ( $count, $number, $list ): bool {
		return $list( $s, 6 ) && $number( $s[0] ) && $s[0] <= 8388608 && is_bool( $s[1] ) &&
			$count( $s[4] ) && $count( $s[5] ) && $s[4] <= $s[5] &&
			( ( $s[2] === null && $s[3] === null && $s[4] === $s[5] ) ||
				( $number( $s[2] ) && $number( $s[3] ) && $s[2] <= $s[3] && $s[3] <= $captured + 5 && $s[4] < $s[5] ) );
	};
	$safe = [];
	$last = null;
	foreach ( $record['windows'] as $row ) {
		if ( !$list( $row, 9 ) && !$list( $row, 10 ) && !$list( $row, 11 ) && !$list( $row, 12 ) ) {
			return $missing;
		}
		[ $start, $end, $captured, $coverage, $ap, $fpm, $counts, $cpu, $groups ] = $row;
		if ( !$number( $start ) || !$number( $end ) || !$number( $captured ) || $start < $day || $start >= $day + 86400 ||
			$start % 300 !== 0 || $end !== $start + 300 || $captured < $end + 30 || $captured >= $end + 330 ||
			$captured > $now || ( $last !== null && $start < $last ) || !$source( $ap, $captured ) || !$source( $fpm, $captured ) ||
			!$list( $counts, 8 ) || !$list( $cpu, 4 ) || !is_array( $groups ) || !array_is_list( $groups ) || count( $groups ) > count( $wikis ) ) {
			return $missing;
		}
		$bracket = $ap[2] !== null && $fpm[2] !== null && $ap[2] <= $start - 4 && $ap[3] >= $end + 4 &&
			$fpm[2] <= $start && $fpm[3] >= $end && $ap[4] === 0 && $fpm[4] === 0;
		if ( $coverage !== ( $bracket ? 'bracketed' : 'partial' ) ) {
			return $missing;
		}
		foreach ( $counts as $value ) {
			if ( !$count( $value ) ) {
				return $missing;
			}
		}
		if ( array_sum( $counts ) > $fpm[5] - $fpm[4] || !$count( $cpu[3] ) || $cpu[3] > $counts[7] ) {
			return $missing;
		}
		foreach ( [ array_sum( array_slice( $counts, 2, 5 ) ), $counts[6], $cpu[3] ] as $i => $n ) {
			if ( ( $cpu[$i] === null ) !== ( $n === 0 ) || ( $cpu[$i] !== null && !$number( $cpu[$i] ) ) ) {
				return $missing;
			}
		}
		if ( ( $cpu[1] ?? 0 ) > ( $cpu[0] ?? 0 ) ) {
			return $missing;
		}
		$previous = -1;
		$n = $used = 0;
		foreach ( $groups as $group ) {
			if ( !$list( $group, 7 ) ) {
				return $missing;
			}
			[ $wiki, $total, $value, $get, $getCpu, $post, $postCpu ] = $group;
			if ( !$count( $wiki ) || $wiki <= $previous || $wiki >= count( $wikis ) ||
				!$count( $total ) || $total === 0 || !$count( $get ) || !$count( $post ) ||
				!$number( $value ) || !$number( $getCpu ) || !$number( $postCpu ) ||
				$get + $post > $total || $getCpu + $postCpu > $value ||
				( $get === 0 && $getCpu !== 0 ) || ( $post === 0 && $postCpu !== 0 ) ) {
				return $missing;
			}
			$previous = $wiki;
			$n += $total;
			$used += $value;
		}
		if ( $n !== $counts[6] || $used !== ( $cpu[1] ?? 0 ) ||
			( count( $row ) >= 10 && !validRequestCpuDetails( $row[9], $groups ) ) ||
			( count( $row ) >= 11 && !validRequestAccountEvidence( $row[10], $row[9], $counts[6] ) ) ||
			( count( $row ) === 12 && !validRequestAuthEvidence( $row[11], $row[9] ) ) ) {
			return $missing;
		}
		$safe[] = $row;
		$last = $end;
	}
	if ( $last === null ) {
		return $missing;
	}
	$age = $now - $last;
	return [
		'status' => $page === 1 ? ( $age > 720 ? 'stale' : 'observed' ) : 'historical',
		'day_utc' => $missing['day_utc'], 'latest_end_age_seconds' => $age, 'window_count' => count( $safe ), 'windows' => $safe,
		'columns' => [ 'start_at', 'end_at', 'captured_at', 'coverage', 'apache', 'fpm', 'counts', 'cpu', 'groups', 'details_optional', 'account_evidence_optional', 'auth_evidence_optional' ],
		'source_columns' => [ 'bytes_read', 'tail_truncated', 'first_at', 'last_at', 'unparsed', 'lines' ],
		'count_order' => [ 'old_format', 'invalid_token', 'no_id', 'ambiguous', 'unmatched', 'inconsistent', 'matched', 'other_script' ],
		'cpu_columns' => [ 'scoped_measured_usec', 'matched_usec', 'other_script_measured_usec', 'other_script_measured_count' ],
		'wiki_order' => $wikis,
		'group_columns' => [ 'wiki_index', 'matched', 'cpu_usec', 'api_get', 'api_get_cpu_usec', 'api_post', 'api_post_cpu_usec' ],
		'detail_axes' => [ 'path_families', 'connection_classes', 'route_sources_optional' ],
		'family_order' => [ 'api', 'rest', 'load', 'wiki_special', 'wiki_property', 'wiki_category',
			'wiki_other_title', 'index_uri', 'index_other_uri', 'other_php', 'unknown',
			'index_special_title', 'index_property_title', 'index_category_title',
			'wiki_property_pagination_seen', 'wiki_category_pagination_seen', 'index_property_pagination_seen', 'index_category_pagination_seen' ],
		'family_columns' => [ 'wiki_index', 'family_index', 'matched', 'cpu_usec', 'http_403_418_429_count', 'http_403_418_429_cpu_usec' ],
		'connection_order' => [ 'both_loopback', 'loopback_peer_other_client', 'non_loopback_peer', 'unknown', 'cloudflare_peer_snapshot', 'other_remote_peer_snapshot' ],
		'connection_columns' => [ 'wiki_index', 'connection_index', 'matched', 'cpu_usec' ],
		'route_source_order' => [ 'apache_route_label', 'fpm_script_or_path' ],
		'route_source_columns' => [ 'wiki_index', 'route_source_index', 'matched', 'cpu_usec' ],
		'detail_note' => 'Legacy nine-column rows have no details; older two-axis details have no route-source partition. All axes partition the same matched requests; never sum across axes. Optional Apache labels record recognized original path or title parameter prefixes and positively observed pagination parameter names; no raw values. Labels are observational, not canonical MediaWiki namespace resolution. Missing pagination label does not prove absence; FPM fallback has no query or POST-body evidence. index_uri and wiki_other_title may include special pages or other namespaces/actions. HTTP codes are not proof of a particular extension or fast rejection. Connection classes are not authentication. Legacy non_loopback_peer remains unsplit, including when the dated Cloudflare snapshot is unavailable or expired. Snapshot classes describe actual peer IP membership, not verified visitor origin or proof of a direct attack.',
		'account_evidence_columns' => [ 'source_status', 'source_meta', 'rejected_marker_matches', 'positive_api_subset' ],
		'account_source_columns' => [ 'bytes_read', 'lines', 'malformed', 'duplicate_records' ],
		'account_positive_columns' => [ 'wiki_index', 'marked_api_count', 'cpu_usec' ],
		'auth_columns' => [ 'wiki_index', 'auth_kind_index', 'method_index', 'return_key_seen', 'matched', 'cpu_usec', 'http_403_418_429_count', 'http_403_418_429_cpu_usec' ],
		'auth_kind_order' => [ 'login', 'signup', 'mobile_options', 'unclassified' ],
		'auth_method_order' => [ 'GET', 'POST', 'OTHER' ],
		'auth_evidence_note' => 'Optional FR/EN subset of matched special-page requests with both original Apache route and authentication labels. Not an exhaustive partition: compare its counts with special families 3 and 11. Missing rows or labels are unknown, not zero. Unclassified is not proof of a non-authentication page. Return-key flag 1 means a literal returnto or returntoquery key was positively observed in the original query; 0 means no positive observation, not absence (no POST body or decoded query evidence). No query values, identities or extension attribution. Never add this subset to family totals.',
		'account_evidence_note' => 'Optional positive-only pre-execution account/session markers from the reviewed MediaWiki hook. The fixed owner-private journal outside the web root is read whole within 16 MiB and 200000 lines; any malformed/duplicate record invalidates marker evidence. A positive subset requires unique Apache/FPM join, API script, same farm wiki and marker time inside the request before FPM completion. Source status only describes the file, not active hook or configured accounts. Missing, empty, unavailable, invalid or unmatched markers prove nothing about origin. Even a positive marker does not prove a dedicated account, internal command or exclusive cause. No identities or individual markers exported; no suppression. Older rows lack this field.',
		'note' => 'Bounded active-log tails only. Bracketed means parsed timestamps span the window, not complete coverage. Gaps, rotations, late writes, duplicates outside tails and unmatched requests are possible. CPU estimate is duration times CPU percent; full request CPU assigned to its completion window, not CPU consumed only during that interval. API groups use script path, not actions. No authenticated origin or suppression.'
	] + $missing;
}

/** Fixed UTC calendar day, selected only by the existing page number. */
function incidentWindows( string $directory, int $page, int $now, bool $includeRequests = false ): array {
	if ( $page < 1 || $page > 10 ) {
		return [ 'status' => 'invalid_request' ];
	}
	$dayStart = intdiv( $now, 86400 ) * 86400 - ( $page - 1 ) * 86400;
	$day = gmdate( 'Y-m-d', $dayStart );
	$missing = [ 'status' => 'unavailable', 'day_utc' => $day, 'windows' => [] ];
	$record = readPrivateReport( $directory, 'incidents-' . $page . '.json', 2 * 1024 * 1024 );
	if ( !is_array( $record ) || ( $record['schema'] ?? null ) !== 1 || ( $record['day'] ?? null ) !== $day ||
		!is_int( $record['collected_at'] ?? null ) || $record['collected_at'] < $dayStart || $record['collected_at'] > $now ||
		!in_array( $record['status'] ?? null, [ 'observed', 'partial', 'unavailable' ], true ) ||
		!is_array( $record['windows'] ?? null ) || count( $record['windows'] ) > 300 ) {
		return $missing;
	}
	$wikis = [ 'FR', 'EN', 'DE', 'ES', 'IT', 'PT', 'DEV', 'FARM', 'MILITOTHÈQUE' ];
	$server = [ 'apacheBusyWorkers', 'apacheIdleWorkers', 'https', 'phpFpmActive',
		'phpFpmListenQueue', 'phpFpmMaxChildrenReached' ];
	$traffic = [ 'totalRequests', 'rawTotalRequests', 'uniqueIps', 'dynamicRequests', 'dynamicUniqueIps',
		'ordinaryPageRequests', 'ordinaryPageFileCacheConfirmedRequests', 'fastRejectedRequests', 'http429Requests',
		'apiGetRequests', 'apiPostRequests', 'traffic_special', 'traffic_index', 'traffic_api', 'traffic_load' ];
	$automation = [ 'dynamicTotalRequests', 'apiPostTotalRequests', 'apiGetTotalRequests',
		'externalDynamicRequests', 'externalApiPostRequests', 'externalSuspiciousRequests',
		'confirmedInternalApiPostRequests', 'confirmedInternalApiPostHttp500',
		'confirmedInternalApiPostCpuUsec', 'claimedInternalApiPostRequests',
		'legacyExcludedRequests', 'http500TotalRequests' ];
	$signals = [ 'apache-busy', 'https', 'php-fpm-active', 'php-fpm-queue', 'php-fpm-max-children-increase' ];
	$sites = [ 'Ferme Wikidebates (wikis non distinguables)', 'Militotheque', 'Hyperdebat', 'Autre' ];
	$endpoints = [ '/w/api.php', '/w/index.php', '/w/load.php', 'Autre PHP' ];
	$windows = [];
	$invalid = false;
	$count = static fn ( $value ) => is_int( $value ) && $value >= 0 && $value <= 9007199254740991 ? $value : null;
	$counts = static function ( $row, array $keys ) use ( $count ): array {
		$result = [];
		if ( is_array( $row ) ) {
			foreach ( $keys as $key ) {
				if ( array_key_exists( $key, $row ) ) {
					$result[$key] = $count( $row[$key] );
				}
			}
		}
		return $result;
	};
	foreach ( $record['status'] === 'unavailable' ? [] : $record['windows'] as $row ) {
		if ( !is_array( $row ) || !is_int( $row['at'] ?? null ) || $row['at'] < $dayStart ||
			$row['at'] >= $dayStart + 86400 || $row['at'] > $record['collected_at'] ||
			!is_int( $row['minutes'] ?? null ) || $row['minutes'] < 1 || $row['minutes'] > 1440 ||
			!is_bool( $row['pressure_active'] ?? null ) || !is_bool( $row['recent_saturation'] ?? null ) ||
			( !$row['pressure_active'] && !$row['recent_saturation'] ) ) {
			$invalid = true;
			continue;
		}
		$safe = [ 'at' => $row['at'], 'minutes' => $row['minutes'],
			'pressure_active' => $row['pressure_active'], 'recent_saturation' => $row['recent_saturation'],
			'signals' => array_values( array_filter( $signals, static fn ( $name ) =>
				is_array( $row['signals'] ?? null ) && in_array( $name, $row['signals'], true ) ) ),
			'server' => $counts( $row['server'] ?? null, $server ), 'wikis' => [],
			'apache_active_wikis' => $counts( $row['apache_active_wikis'] ?? null, $wikis ), 'fpm' => null ];
		foreach ( $wikis as $wiki ) {
			$source = is_array( $row['wikis'] ?? null ) ? ( $row['wikis'][$wiki] ?? null ) : null;
			if ( is_array( $source ) ) {
				$legacy = $counts( $source, $traffic );
				$extra = $counts( $source, $automation );
				if ( $extra !== [] ) {
					$d = $extra;
					$raw = $legacy['rawTotalRequests'] ?? null;
					$historical = $legacy['totalRequests'] ?? null;
					if ( count( $d ) !== count( $automation ) || in_array( null, $d, true )
						|| $raw === null || $historical === null
						|| $d['externalDynamicRequests'] > $d['dynamicTotalRequests'] || $d['dynamicTotalRequests'] > $raw
						|| $d['dynamicTotalRequests'] - $d['externalDynamicRequests'] > $d['confirmedInternalApiPostRequests']
						|| $d['apiPostTotalRequests'] + $d['apiGetTotalRequests'] > $raw
						|| $d['externalApiPostRequests'] + $d['confirmedInternalApiPostRequests'] !== $d['apiPostTotalRequests']
						|| $d['externalSuspiciousRequests'] > $raw - $d['confirmedInternalApiPostRequests']
						|| $d['claimedInternalApiPostRequests'] > $d['apiPostTotalRequests']
						|| $d['confirmedInternalApiPostHttp500'] > min( $d['confirmedInternalApiPostRequests'], $d['http500TotalRequests'] )
						|| $d['http500TotalRequests'] > $raw
						|| $d['legacyExcludedRequests'] + $historical !== $raw
						|| ( $d['confirmedInternalApiPostRequests'] === 0 && $d['confirmedInternalApiPostCpuUsec'] !== 0 )
					) {
						$extra = array_fill_keys( $automation, null );
					}
				}
				$safe['wikis'][$wiki] = $legacy + $extra;
			}
		}
		$probe = $row['fpm'] ?? null;
		if ( is_array( $probe ) ) {
			$fpm = $counts( $probe, [ 'completed', 'over_3000ms', 'p95_ms', 'end_at' ] );
			foreach ( [ 'access_source' => [ 'ok', 'truncated', 'unavailable' ],
				'access_state' => [ 'recent', 'no_recent_entries', 'empty', 'partial_format', 'unavailable' ] ] as $key => $valid ) {
				$fpm[$key] = in_array( $probe[$key] ?? null, $valid, true ) ? $probe[$key] : null;
			}
			if ( array_key_exists( 'max_children_events_at', $probe ) ) {
				$events = $probe['max_children_events_at'];
				$end = $fpm['end_at'] ?? null;
				$valid = is_int( $end ) && $end >= $row['at'] - 900 && $end <= $row['at'] + 60
					&& is_array( $events ) && array_is_list( $events ) && count( $events ) <= 5;
				$previous = null;
				if ( $valid ) {
					foreach ( $events as $event ) {
						if ( !is_int( $event ) || $event < $end - 900 || $event > $end
							|| ( $previous !== null && $event <= $previous ) ) {
							$valid = false;
							break;
						}
						$previous = $event;
					}
				}
				$fpm['max_children_events_at'] = $valid ? $events : null;
			}
			$fpm['slow_groups'] = [];
			foreach ( array_slice( is_array( $probe['slow_groups'] ?? null ) ? $probe['slow_groups'] : [], 0, 3 ) as $group ) {
				if ( is_array( $group ) && in_array( $group['site'] ?? null, $sites, true ) &&
					in_array( $group['endpoint'] ?? null, $endpoints, true ) ) {
					$fpm['slow_groups'][] = [ 'site' => $group['site'], 'endpoint' => $group['endpoint'] ] +
						$counts( $group, [ 'count', 'max_ms' ] );
				}
			}
			$safe['fpm'] = $fpm;
		}
		if ( $includeRequests ) {
			$safe['request_details'] = projectIncidentRequestDetails( $row['request_details'] ?? null, $counts );
		}
		$windows[] = $safe;
	}
	usort( $windows, static fn ( $a, $b ) => $a['at'] <=> $b['at'] );
	$age = $now - $record['collected_at'];
	$status = $invalid && $record['status'] === 'observed' ? 'partial' : $record['status'];
	return [ 'status' => $age > 900 ? 'stale' : $status, 'collection_status' => $status,
		'day_utc' => $day, 'collected_at' => $record['collected_at'], 'age_seconds' => $age,
		'snapshots' => $count( $record['snapshots'] ?? null ), 'scan_invalid' => $count( $record['scan_invalid'] ?? null ),
		'scan_limited' => ( $record['scan_limited'] ?? null ) === true, 'windows' => $windows,
		'note' => 'Archived alert/update observations only; missing or omitted wiki data is not zero traffic. No identities, full URLs, raw logs or incident IDs. Windows can overlap; coincidence is not causation. Scan diagnostics cover all ten days. Optional new traffic counters retain total load and separate confirmed internal POSTs from external or undetermined traffic; legacy fields are unchanged. Absent fields are historical/unavailable, null means incomplete or contradictory ventilation. UA claims are not authentication and may overlap confirmed; zero confirmed is not proof of no internal activity. CPU is estimated, not total host CPU.' .
			( $includeRequests ? ' Request details use at most 15 top dynamic URLs and sampled recent lines per wiki, with separate Apache top groups. Top counts exclude 418 but can include other unsuccessful responses; sample IP counts are not full-window counts. Unknown or absent details are not zero. No per-family FPM cost or verified client origin. legacy_excluded_requests (legacy name recognized_internal_excluded) is raw minus historically analysed requests, not confirmed automation. API POST sample claims are solely unverified UA labels; other_or_unknown includes missing or conflicting labels. No exemption or causal inference.' : '' ) ];
}

/** A second strict projection: no raw request, query values, IPs or hostnames. */
function projectIncidentRequestDetails( mixed $detail, Closure $counts ): array {
	$missing = [ 'status' => 'unavailable' ];
	if ( !is_array( $detail ) || !in_array( $detail['status'] ?? null,
		[ 'observed', 'partial', 'unavailable', 'not_collected' ], true ) ) {
		return $missing;
	}
	$status = $detail['status'];
	if ( $status === 'unavailable' || $status === 'not_collected' ) {
		return [ 'status' => $status ];
	}
	$wikis = [ 'FR', 'EN', 'DE', 'ES', 'IT', 'PT', 'DEV', 'FARM', 'MILITOTHÈQUE' ];
	$methods = [ 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE', 'PATCH', 'OTHER' ];
	$familyEnums = [
		'endpoint' => [ 'index', 'wiki', 'api', 'load', 'rest', 'other' ],
		'namespace' => [ 'article-or-other', 'unspecified', 'special', 'property', 'category' ],
		'special' => [ 'none', 'other', 'form-edit', 'run-query', 'form-start', 'browse', 'ask', 'properties', 'search', 'what-links-here', 'recent-changes', 'related-changes', 'random', 'move-page', 'login', 'all-pages', 'categories', 'special-pages', 'export', 'contributions', 'wanted-pages', 'list-users' ],
		'action' => [ 'default', 'other', 'view', 'edit', 'history', 'raw', 'render', 'purge', 'submit', 'info', 'delete', 'rollback', 'protect', 'watch', 'unwatch', 'query', 'parse', 'smwtask', 'ask', 'askargs', 'opensearch', 'visualeditor', 'feedrecentchanges', 'help', 'logout', 'login', 'compare', 'revisiondelete', 'credits', 'markpatrolled' ],
	];
	$family = static function ( $row, bool $withQuery = true ) use ( $familyEnums ): ?array {
		if ( !is_array( $row ) ) {
			return null;
		}
		$safe = [];
		foreach ( $familyEnums as $name => $values ) {
			if ( !$withQuery && $name === 'action' ) {
				continue;
			}
			if ( !in_array( $row[$name] ?? null, $values, true ) ) {
				return null;
			}
			$safe[$name] = $row[$name];
		}
		if ( $withQuery ) {
			foreach ( [ 'pagination', 'revision' ] as $key ) {
				if ( !is_bool( $row[$key] ?? null ) ) {
					return null;
				}
				$safe[$key] = $row[$key];
			}
		}
		return $safe;
	};
	$modes = [ 'S', 'R', 'W', 'K', 'D', 'C', 'L', 'G', 'I', '_', '.' ];
	$result = [ 'status' => $status, 'wikis' => [], 'apache_groups' => [],
		'scoreboard_modes' => $counts( $detail['scoreboard_modes'] ?? null, $modes ) ];
	foreach ( $wikis as $wiki ) {
		$row = is_array( $detail['wikis'] ?? null ) ? ( $detail['wikis'][$wiki] ?? null ) : null;
		if ( !is_array( $row ) ) {
			continue;
		}
		$safe = $counts( $row, [ 'dynamic_requests', 'top_url_requests', 'top_urls_observed',
			'recognized_internal_excluded', 'sample_lines' ] ) + [ 'top_groups' => [], 'sample_groups' => [] ];
		// Compatibility alias: rawTotalRequests minus totalRequests in the
		// archived mail. This historical difference is not authenticated origin.
		$safe['legacy_excluded_requests'] = $safe['recognized_internal_excluded'] ?? null;
		if ( array_key_exists( 'legacy_excluded_requests', $row ) &&
			$row['legacy_excluded_requests'] !== $safe['legacy_excluded_requests'] ) {
			$safe['legacy_excluded_requests'] = null;
			$result['status'] = 'partial';
		}

		// Explicitly observational, never an exemption. Older reports and
		// reports without sampled lines do not have this breakdown.
		$safe['api_post_sample_claims'] = null;
		if ( isset( $row['api_post_sample_claims'] ) ) {
			$claims = $counts( $row['api_post_sample_claims'],
				[ 'wikidebia_claimed', 'pywikibot_claimed', 'other_or_unknown', 'http_500' ] );
			$sampleLines = $safe['sample_lines'] ?? null;
			if ( count( $claims ) !== 4 || in_array( null, $claims, true ) ||
				$sampleLines === null || $sampleLines > 100 ||
				$claims['wikidebia_claimed'] > $sampleLines ||
				$claims['pywikibot_claimed'] > $sampleLines || $claims['other_or_unknown'] > $sampleLines ||
				$claims['wikidebia_claimed'] + $claims['pywikibot_claimed'] + $claims['other_or_unknown'] > $sampleLines ||
				$claims['http_500'] > $claims['wikidebia_claimed'] + $claims['pywikibot_claimed'] + $claims['other_or_unknown'] ) {
				$result['status'] = 'partial';
			} else {
				$safe['api_post_sample_claims'] = $claims;
			}
		}
		foreach ( [ 'top_groups' => 15, 'sample_groups' => 30 ] as $section => $limit ) {
			$groups = $row[$section] ?? [];
			if ( !is_array( $groups ) || count( $groups ) > $limit ) {
				$result['status'] = 'partial';
				continue;
			}
			foreach ( $groups as $group ) {
				$projected = $family( $group );
				if ( $projected === null ) {
					$result['status'] = 'partial';
					continue;
				}
				if ( $section === 'top_groups' ) {
					$projected += $counts( $group, [ 'requests', 'listed_urls', 'max_ips_one_url' ] );
				} else {
					if ( !in_array( $group['method'] ?? null, $methods, true ) ||
						!is_int( $group['http_status'] ?? null ) || $group['http_status'] < 100 || $group['http_status'] > 599 ) {
						$result['status'] = 'partial';
						continue;
					}
					$projected += [ 'method' => $group['method'], 'http_status' => $group['http_status'] ] +
						$counts( $group, [ 'sample_lines', 'sample_distinct_ips' ] );
				}
				$safe[$section][] = $projected;
			}
		}
		// Cross-check against the ordinary sample groups. Groups can be
		// truncated, so an uncovered sample contributes uncertainty, not zero.
		if ( $safe['api_post_sample_claims'] !== null ) {
			$knownLines = 0;
			$knownPosts = 0;
			$known500 = 0;
			foreach ( $safe['sample_groups'] as $group ) {
				$n = $group['sample_lines'] ?? null;
				if ( $n === null || $n > 100 ) {
					$knownLines = 101;
					break;
				}
				$knownLines += $n;
				if ( $group['endpoint'] === 'api' && $group['method'] === 'POST' ) {
					$knownPosts += $n;
					if ( $group['http_status'] === 500 ) {
						$known500 += $n;
					}
				}
			}
			$claims = $safe['api_post_sample_claims'];
			$posts = $claims['wikidebia_claimed'] + $claims['pywikibot_claimed'] + $claims['other_or_unknown'];
			$unknownLines = $safe['sample_lines'] - $knownLines;
			if ( $unknownLines < 0 || $posts < $knownPosts || $posts > $knownPosts + $unknownLines ||
				$claims['http_500'] < $known500 || $claims['http_500'] > $known500 + $unknownLines ) {
				$safe['api_post_sample_claims'] = null;
				$result['status'] = 'partial';
			}
		}
		$result['wikis'][$wiki] = $safe;
	}
	$groups = $detail['apache_groups'] ?? [];
	if ( !is_array( $groups ) || count( $groups ) > 15 ) {
		$result['status'] = 'partial';
		return $result;
	}
	foreach ( $groups as $row ) {
		$projected = $family( $row, false );
		if ( $projected === null || !in_array( $row['wiki'] ?? null, array_merge( $wikis, [ 'unknown' ] ), true ) ||
			!in_array( $row['method'] ?? null, $methods, true ) ) {
			$result['status'] = 'partial';
			continue;
		}
		$result['apache_groups'][] = $projected + [ 'wiki' => $row['wiki'], 'method' => $row['method'],
			'modes' => $counts( $row['modes'] ?? null, $modes ) ] + $counts( $row, [ 'workers', 'clients_in_group' ] );
	}
	return $result;
}

function snapshotTask( string $task, string $scope, string $farm, string $directory, int $now ): array {
	$farmSha = revision( $farm, $farm );
	$coreSha = revision( $farm . '/extensions/Wikidebates', $farm );
	$result = [];
	foreach ( $scope === 'all' ? [ 'fr', 'en' ] : [ $scope ] as $lang ) {
		$record = loadSnapshot( $directory, $lang );
		$section = $record['sections'][$task] ?? null;
		if ( $record === null || !is_array( $section ) || $record['observed_at'] > $now ||
			$farmSha === null || $coreSha === null || ( $record['farm_head'] ?? null ) !== $farmSha ||
			( $record['core_head'] ?? null ) !== $coreSha ) {
			$result[$lang] = [ 'status' => 'unavailable' ];
			continue;
		}
		$age = $now - $record['observed_at'];
		$status = $section['status'] ?? null;
		if ( !in_array( $status, [ 'observed', 'partial', 'unavailable' ], true ) ) {
			$status = 'unavailable';
		}
		if ( $task === 'dependency_index_status' &&
			( $status !== 'observed' || !validDependencyIndexProjection( $section ) ) ) {
			$status = 'unavailable';
		}
		$values = selectSnapshotFields( $task, $section );
		if ( $status === 'unavailable' ) {
			$values = selectSnapshotFields( $task, [] );
		}
		$result[$lang] = [ 'status' => $age > REPORT_MAX_AGE ? 'stale' : $status,
			'collection_status' => $status, 'observed_at' => $record['observed_at'], 'age_seconds' => $age, 'values' => $values ];
		if ( $task === 'graph_status' && $values['valid_until'] !== null ) {
			$result[$lang]['checkpoint_seconds_remaining'] = $values['valid_until'] - $now;
		}
	}
	return [ 'source' => 'private_cli_snapshot', 'wikis' => $result,
		'note' => 'Historical observations, not live queries. An expired or stale observation cannot establish current readiness.' .
			( $task === 'cache_status' ? ' Parallel counters describe the last checkpoint, not unique pages or current cache coverage; trial-ended and retired are not complete sweeps. Failure reasons cover at most the 30 most recent open records, with up to five known codes and separate unknown and unlisted counts. Age ranges are whole minutes at collection, not live timestamps; attempt ranges are cumulative ledger counts, not attempts of the current revision. Null ranges mean unavailable or incomplete metadata.' : '' ) .
			( $task === 'cache_policy' ? ' Configured CLI store families only: no backend access, keyspace values, source provenance, FPM parity, drain or activation proof.' : '' ) .
			( $task === 'dependency_index_status' ? ' Stored control markers and counters only. Epoch equality at collection does not establish a clean fence, exact row set, owned schema, successful independent audit or reader authorization. Unmarked does not mean empty; discard counters are not progress.' : '' ) ];
}
