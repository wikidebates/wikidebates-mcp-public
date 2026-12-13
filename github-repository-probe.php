<?php
declare( strict_types = 1 );

use Wikidebates\Mcp\GitHubRepositoryCreation;

if ( PHP_SAPI !== 'cli' ) {
	http_response_code( 404 );
	exit( 1 );
}
try {
	require __DIR__ . '/vendor/autoload.php';
	require __DIR__ . '/github-repository.php';
	$result = GitHubRepositoryCreation::production()->check();
	echo json_encode( $result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES ) . "\n";
	exit( $result['token_revoked'] ? 0 : 1 );
} catch ( Throwable ) {
	// Never print key material, credentials or exception details.
	fwrite( STDERR, "GitHub App verification failed; no repository creation attempted.\n" );
	exit( 1 );
}
