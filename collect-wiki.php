<?php
declare( strict_types = 1 );

use Wikidebates\Mcp\InstallationProfile;
use MediaWiki\Extension\Wikidebates\ArgumentGraph\GraphChangeJournal;
use MediaWiki\Extension\Wikidebates\ArgumentGraph\GraphReadReview;
use MediaWiki\Extension\Wikidebates\Reading\CachePreparationQueue;
use MediaWiki\Extension\Wikidebates\Reading\ParallelBackfillFailures;
use MediaWiki\Extension\Wikidebates\Reading\ParallelBackfillJournal;
use MediaWiki\Maintenance\Maintenance;
use MediaWiki\WikiMap\WikiMap;
use Wikimedia\Rdbms\IDatabase;
use Wikimedia\Rdbms\ILoadBalancer;

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

require_once __DIR__ . '/tasks.php';
require_once __DIR__ . '/collector-installation.php';
$wdCollectorProfile = \Wikidebates\Mcp\loadCollectorProfile( __DIR__ );
if ( $wdCollectorProfile['farm'] !== InstallationProfile::FARM_ROOT ||
	dirname( __DIR__ ) !== InstallationProfile::PRIVATE_ROOT
) {
	throw new RuntimeException( 'Collector profile mismatch' );
}
unset( $wdCollectorProfile );
require_once InstallationProfile::FARM_ROOT . '/maintenance/Maintenance.php';

/** CLI-only aggregate observer. No page contents, repair, mail, or cache generation. */
final class WdMcpCollectDiagnostics extends Maintenance {
	public function __construct() {
		parent::__construct();
		$this->addDescription( 'Collect bounded Wikidebates MCP observations without repairs.' );
		$this->addOption( 'language', 'Expected language', true, true );
		$this->requireExtension( 'Wikidebates' );
	}

	public function execute() {
		$lang = $this->getOption( 'language' );
		$services = $this->getServiceContainer();
		$config = $services->getMainConfig();
		$profile = \Wikidebates\Mcp\loadCollectorProfile( __DIR__ );
		$expected = is_string( $lang ) ? ( $profile['wikis'][$lang] ?? null ) : null;
		if ( $expected === null ||
			$services->getContentLanguage()->getCode() !== $lang ||
			$config->get( 'DBname' ) !== $expected['database'] ||
			$config->get( 'DBtype' ) !== 'mysql' ||
			$config->get( 'DBprefix' ) !== '' ||
			WikiMap::getCurrentWikiId() !== $expected['wiki_id']
		) {
			throw new RuntimeException( 'Unexpected wiki' );
		}
		$started = time();
		$sections = [];
		foreach ( [
			'cache_status' => fn () => $this->cache(),
			'cache_policy' => fn () => $this->cachePolicy(),
			'graph_status' => fn () => $this->graph( $lang, $expected['database'] ),
			'dependency_index_status' => fn () => $this->dependencyIndex( $expected['database'] ),
			'job_queue_status' => fn () => $this->jobs(),
		] as $name => $collect ) {
			try {
				$sections[$name] = $collect();
			} catch ( Throwable ) {
				$sections[$name] = [ 'status' => 'unavailable' ];
			}
		}
		$this->output( json_encode( [
			'schema' => 1, 'wiki' => $lang, 'observed_at' => $started, 'sections' => $sections,
		], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) . "\n" );
	}

	private function cache(): array {
		$directory = $this->getServiceContainer()->getMainConfig()->get( 'WikidebatesCachePreparationDirectory' );
		if ( !is_string( $directory ) || $directory === '' ) {
			return [ 'status' => 'unavailable' ];
		}
		$wiki = WikiMap::getCurrentWikiId();
		$queue = new CachePreparationQueue( $directory, $wiki );
		$result = [ 'status' => 'observed' ];
		try {
			$counts = $queue->summary();
			$result['queue_total'] = $counts['total'];
			foreach ( [ 'schema_1', 'schema_2', 'legacy_ready', 'legacy_blocked', 'disappeared' ] as $key ) {
				$result[$key] = $counts[$key];
			}
		} catch ( Throwable ) {
			$result['status'] = 'partial';
		}
		try {
			$checkpoint = ( new ParallelBackfillJournal( $queue, $wiki ) )->snapshot();
			$state = $checkpoint['state'] ?? 'no_checkpoint';
			$result['backfill_state'] = in_array( $state,
				[ 'running', 'paused', 'stopped', 'complete', 'failed', 'retired', 'trial-ended', 'no_checkpoint' ], true ) ? $state : 'unknown';
			foreach ( [ 'completed', 'skipped', 'deferred' ] as $key ) {
				$result['backfill_' . $key] = $checkpoint['metrics'][$key] ?? null;
			}
		} catch ( Throwable ) {
			$result['status'] = 'partial';
		}
		try {
			$errors = ( new ParallelBackfillFailures( $queue ) )->summary( 30 );
			$result['errors_open'] = $errors['open'];
			$result['errors_resolved'] = $errors['resolved'];
			$result += \Wikidebates\Mcp\summarizeCacheFailureReasons( $errors );
		} catch ( Throwable ) {
			$result['status'] = 'partial';
		}
		return $result;
	}

	/** Read configured selectors and policy switches only. Never fetch, mutate or rotate a cache. */
	private function cachePolicy(): array {
		$services = $this->getServiceContainer();
		$config = $services->getMainConfig();
		$result = [ 'status' => 'observed' ];
		$stores = $config->get( 'ObjectCaches' );
		$wan = $config->get( 'WANObjectCache' );
		if ( !is_array( $stores ) || !is_array( $wan ) ) {
			return [ 'status' => 'unavailable' ];
		}
		$ids = [ 'anything' => CACHE_ANYTHING, 'none' => CACHE_NONE, 'hash' => CACHE_HASH, 'accel' => CACHE_ACCEL ];
		$anything = $services->getObjectCacheFactory()->getAnythingId();
		foreach ( [
			'main' => 'MainCacheType', 'parser' => 'ParserCacheType', 'message' => 'MessageCacheType',
			'session' => 'SessionCacheType', 'stash' => 'MainStash',
		] as $name => $setting ) {
			$info = \Wikidebates\Mcp\describeConfiguredCacheBackend( $config->get( $setting ), $anything, $stores, $ids );
			$result[$name . '_backend'] = $info['backend'];
			$result[$name . '_keyspace_override'] = $info['keyspace_override'];
		}
		$prefix = $config->get( 'CachePrefix' );
		$result['cache_prefix_explicit'] = $prefix === false ? false : ( is_string( $prefix ) ? $prefix !== '' : null );
		$result['wan_cache_override'] = array_key_exists( 'cache', $wan );
		$result['wan_options_present'] = $wan !== [];
		foreach ( [
			'database_messages' => 'UseDatabaseMessages', 'local_message_cache' => 'UseLocalMessageCache',
			'sidebar_cache' => 'EnableSidebarCache', 'site_css' => 'UseSiteCss', 'site_js' => 'UseSiteJs',
			'user_css' => 'AllowUserCss', 'user_js' => 'AllowUserJs',
			'parent_retention' => 'WikidebatesNativeGraphParentFileRetention',
			'standard_mobile' => 'MinervaFileCacheSharedMobileProfile',
			'standard_vector' => 'WikidebatesNativeGraphStandardVectorProfile',
			'reading_fragments' => 'WikidebatesReadingFragments',
			'reading_shared_requested' => 'WikidebatesReadingSharedFragments',
		] as $name => $setting ) {
			$value = $config->has( $setting ) ? $config->get( $setting ) : null;
			$result[$name] = is_bool( $value ) ? $value : null;
		}
		foreach ( [
			'indirect_requested' => 'WikidebatesNativeGraphIndirectFileRetention',
			'independent_deadline_requested' => 'WikidebatesNativeGraphIndependentFileDeadline',
			'profile_transition_requested' => 'WikidebatesNativeGraphStandardProfileTransition',
		] as $name => $setting ) {
			$result[$name] = $config->has( $setting ) ? $config->get( $setting ) !== false : null;
		}
		// Shape and size only. No digests, subjects or security epochs leave the collector.
		$policy = \MediaWiki\Extension\Wikidebates\Reading\FileReplayPolicy::class;
		$review = $config->has( 'WikidebatesNativeGraphFileReplayReview' ) ?
			$config->get( 'WikidebatesNativeGraphFileReplayReview' ) : null;
		if ( !is_callable( [ $policy, 'epoch' ] ) || !is_callable( [ $policy, 'configured' ] ) ) {
			$result['status'] = 'partial';
			return $result;
		}
		$result['file_replay_mode'] = $review === false ? 'disabled' :
			( $policy::epoch( $review ) !== null ? 'global' :
				( $policy::configured( $review ) ? 'scoped' : 'invalid' ) );
		$result['file_replay_scope_count'] = $result['file_replay_mode'] === 'scoped' ?
			count( $review['scope'] ) : null;
		return $result;
	}

	private function graph( string $lang, string $database ): array {
		$result = [ 'status' => 'partial', 'reader_enabled' => GraphReadReview::enabled() ];
		$contract = GraphReadReview::configuredContract( $lang );
		$result['configured_contract_valid'] = $contract !== null;
		try {
			$db = $this->getServiceContainer()->getDBLoadBalancer()->getConnection(
				ILoadBalancer::DB_PRIMARY, [], false, ILoadBalancer::CONN_TRX_AUTOCOMMIT );
			if ( $db->getType() !== 'mysql' || $db->getReferenceRole() !== ILoadBalancer::DB_PRIMARY ||
				$db->trxLevel() || $db->getFlag( IDatabase::DBO_TRX )
			) {
				return $result;
			}
			$actual = $db->query( 'SELECT DATABASE() AS db', __METHOD__ )->fetchObject();
			if ( !$actual || $actual->db !== $database ) {
				return $result;
			}
			$control = $db->newSelectQueryBuilder()->select( [
				'wagc_generation', 'wagc_checkpoint', 'wagc_valid_until', 'wagc_contract'
			] )->from( GraphChangeJournal::TABLE )->where( [
				'wagc_namespace' => -1, 'wagc_title' => '', 'wagc_page' => 0
			] )->caller( __METHOD__ )->fetchRow();
			if ( !$control ) {
				return $result;
			}
			$result['epoch'] = (int)$control->wagc_generation;
			$result['checkpoint'] = $control->wagc_checkpoint === null ? null : (int)$control->wagc_checkpoint;
			$result['valid_until'] = (int)$control->wagc_valid_until;
			$result['contract_matches'] = $contract !== null && $control->wagc_contract === $contract;
			$result['pending'] = (int)$db->newSelectQueryBuilder()->select( 'COUNT(*)' )
				->from( GraphChangeJournal::TABLE )->where( 'wagc_namespace<>-1' )->caller( __METHOD__ )->fetchField();
			$result['quarantine'] = (bool)$db->newSelectQueryBuilder()->select( 'wagc_namespace' )
				->from( GraphChangeJournal::TABLE )->where( [ 'wagc_namespace' => -2 ] )->caller( __METHOD__ )->fetchRow();
			$result['fence_matches'] = $contract !== null && GraphChangeJournal::matchesFence( $db, $contract, time() );
			$result['status'] = 'observed';
		} catch ( Throwable ) {
			// Partial observations must never be treated as graph readiness.
		}
		return $result;
	}

	/** Optional fixed primary observation: only the two control tables, never dependency rows. */
	private function dependencyIndex( string $database ): array {
		$unavailable = [ 'status' => 'unavailable' ];
		$db = $this->getServiceContainer()->getDBLoadBalancer()->getConnection(
			ILoadBalancer::DB_PRIMARY, [], false, ILoadBalancer::CONN_TRX_AUTOCOMMIT );
		if ( $db->getType() !== 'mysql' || $db->getReferenceRole() !== ILoadBalancer::DB_PRIMARY ||
			$db->trxLevel() || $db->getFlag( IDatabase::DBO_TRX ) ||
			GraphChangeJournal::TABLE !== 'wk_argument_graph_change' ) {
			return $unavailable;
		}
		$actual = $db->query( 'SELECT DATABASE() AS db', __METHOD__ )->fetchObject();
		if ( !$actual || $actual->db !== $database ) {
			return $unavailable;
		}
		foreach ( [ 'wd_lab_graph_dependency_index', 'wd_lab_graph_dependency_generation',
			'wd_lab_graph_dependency_build' ] as $table ) {
			if ( !$db->tableExists( $table, __METHOD__ ) ) {
				return $unavailable;
			}
		}
		// One statement observes both marker tables and the graph epoch. LIMIT 2
		// detects extra control rows, not just the presence of the expected ID.
		// No locking read, full index scan, audit, schema verification or repair.
		$result = $db->query( "SELECT c.wagc_generation AS graph_epoch,
			g.wdg_id AS generation_id, g.wdg_epoch AS generation_epoch, g.wdg_rows AS generation_rows,
			b.wdb_id AS build_id, b.wdb_epoch AS build_epoch, b.wdb_phase AS build_phase,
			b.wdb_rows AS build_rows, b.wdb_checked AS build_checked
			FROM wk_argument_graph_change AS c
			LEFT JOIN ( SELECT wdg_id, wdg_epoch, wdg_rows FROM wd_lab_graph_dependency_generation LIMIT 2 ) AS g ON 1=1
			LEFT JOIN ( SELECT wdb_id, wdb_epoch, wdb_phase, wdb_rows, wdb_checked FROM wd_lab_graph_dependency_build LIMIT 2 ) AS b ON 1=1
			WHERE c.wagc_namespace=-1 AND c.wagc_title='' AND c.wagc_page=0 LIMIT 2", __METHOD__ );
		$row = $result->fetchObject();
		if ( !$row || $result->fetchObject() ) {
			return $unavailable;
		}
		return \Wikidebates\Mcp\projectDependencyIndexMarker( (array)$row );
	}

	private function jobs(): array {
		$group = $this->getServiceContainer()->getJobQueueGroup();
		$types = $group->getQueueTypes();
		if ( count( $types ) > 100 ) {
			return [ 'status' => 'unavailable' ];
		}
		$count = 0;
		foreach ( $types as $type ) {
			$count += $group->get( $type )->getSize();
		}
		return [ 'status' => 'observed', 'queued' => $count ];
	}
}

$maintClass = WdMcpCollectDiagnostics::class;
require_once RUN_MAINTENANCE_IF_MAIN;
