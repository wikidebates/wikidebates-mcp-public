<?php
declare( strict_types = 1 );

namespace Wikidebates\Mcp;

use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Throwable;

require_once __DIR__ . '/service.php';

/** The public shim passes only the fixed private configuration directory. */
function handleWebRequest( array $server, string $privateDirectory ): ResponseInterface {
	try {
		$path = $privateDirectory . '/config.php';
		if ( !is_file( $path ) || is_link( $path ) ||
			( fileperms( $path ) & 0777 ) !== 0600
		) {
			return reject( 503 );
		}
		$settings = require $path;
		$config = is_array( $settings ) ? Config::fromArray( $settings ) : null;
		if ( $config === null ) {
			return reject( 503 );
		}
		if ( ( $server['HTTPS'] ?? '' ) !== 'on' ||
			( $server['HTTP_HOST'] ?? '' ) !== HOST
		) {
			return reject( 403 );
		}
		$target = $server['REQUEST_URI'] ?? '';
		if ( !in_array( $target, [ '/mcp', METADATA_PATH ], true ) ) {
			return reject( 404 );
		}
		$method = $server['REQUEST_METHOD'] ?? '';
		$headers = [ 'Host' => HOST ];
		foreach ( [
			'HTTP_ACCEPT' => 'Accept', 'HTTP_AUTHORIZATION' => 'Authorization',
			'HTTP_ORIGIN' => 'Origin', 'CONTENT_TYPE' => 'Content-Type',
			'HTTP_MCP_PROTOCOL_VERSION' => 'MCP-Protocol-Version',
			'HTTP_MCP_SESSION_ID' => 'Mcp-Session-Id',
			'HTTP_MCP_METHOD' => 'Mcp-Method', 'HTTP_MCP_NAME' => 'Mcp-Name',
		] as $key => $header ) {
			if ( isset( $server[$key] ) ) {
				$value = $server[$key];
				if ( !is_string( $value ) || strlen( $value ) > 8192 ) {
					return reject( 400 );
				}
				$headers[$header] = $value;
			}
		}
		$bodyLimit = requestBodyLimit( $config );
		if ( isset( $server['CONTENT_LENGTH'] ) &&
			( !ctype_digit( (string)$server['CONTENT_LENGTH'] ) ||
				(int)$server['CONTENT_LENGTH'] > $bodyLimit )
		) {
			return reject( 413 );
		}
		$body = file_get_contents( 'php://input', false, null, 0, $bodyLimit + 1 );
		if ( $body === false || strlen( $body ) > $bodyLimit ) {
			return reject( 413 );
		}
		$request = new ServerRequest( $method, 'https://' . HOST . $target, $headers, $body );
		return serve( $request, $config, productionValidator( $config, $privateDirectory . '/cache' ),
			static fn () => installationStatus() );
	} catch ( Throwable ) {
		// Never log tokens, request contents, paths or exception messages.
		error_log( 'Wikidebates MCP: request failed' );
		return reject( 503 );
	}
}

function emit( ResponseInterface $response ): void {
	http_response_code( $response->getStatusCode() );
	foreach ( $response->getHeaders() as $name => $values ) {
		foreach ( $values as $index => $value ) {
			header( $name . ': ' . $value, $index === 0 );
		}
	}
	echo (string)$response->getBody();
}
