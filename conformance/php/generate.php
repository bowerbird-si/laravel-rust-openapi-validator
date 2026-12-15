<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use cebe\openapi\spec\Schema;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use GuzzleHttp\Psr7\UploadedFile;
use GuzzleHttp\Psr7\Utils;
use League\OpenAPIValidation\PSR15\ValidationMiddlewareBuilder;
use League\OpenAPIValidation\PSR7\CallbackAddress;
use League\OpenAPIValidation\PSR7\CallbackResponseAddress;
use League\OpenAPIValidation\PSR7\Exception\MultipleOperationsMismatchForRequest;
use League\OpenAPIValidation\PSR7\Exception\NoCallback;
use League\OpenAPIValidation\PSR7\Exception\NoOperation;
use League\OpenAPIValidation\PSR7\Exception\NoPath;
use League\OpenAPIValidation\PSR7\Exception\NoResponseCode;
use League\OpenAPIValidation\PSR7\Exception\Validation\AddressValidationFailed;
use League\OpenAPIValidation\PSR7\Exception\Validation\InvalidParameter;
use League\OpenAPIValidation\PSR7\Exception\Validation\RequiredParameterMissing;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\PathFinder;
use League\OpenAPIValidation\PSR7\ResponseAddress;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use League\OpenAPIValidation\Schema\Exception\ContentTypeMismatch;
use League\OpenAPIValidation\Schema\Exception\FormatMismatch;
use League\OpenAPIValidation\Schema\Exception\KeywordMismatch;
use League\OpenAPIValidation\Schema\Exception\NotEnoughValidSchemas;
use League\OpenAPIValidation\Schema\Exception\SchemaMismatch;
use League\OpenAPIValidation\Schema\Exception\TooManyValidSchemas;
use League\OpenAPIValidation\Schema\SchemaValidator;
use League\OpenAPIValidation\Schema\TypeFormats\FormatsContainer;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;

$casesDir = dirname(__DIR__) . '/cases';
$fixturesDir = dirname(__DIR__) . '/fixtures';

if (! is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0775, true);
}

$caseFiles = glob($casesDir . '/*.json');
if ($caseFiles === false) {
    fwrite(STDERR, "Failed to read cases directory\n");
    exit(1);
}
sort($caseFiles);

function shortClass(object $obj): string
{
    $name = get_class($obj);
    $pos = strrpos($name, '\\');

    return $pos === false ? $name : substr($name, $pos + 1);
}

/**
 * @return array<string, mixed>
 */
function serializeAddress(OperationAddress $addr): array
{
    $out = [
        'path' => $addr->path(),
        'method' => $addr->method(),
    ];

    if ($addr instanceof ResponseAddress) {
        $out['response_code'] = $addr->responseCode();
    }

    if ($addr instanceof CallbackAddress) {
        $out['callback_name'] = $addr->callbackName();
        $out['callback_method'] = $addr->callbackMethod();
    }

    if ($addr instanceof CallbackResponseAddress) {
        $out['response_code'] = $addr->responseCode();
    }

    return $out;
}

/**
 * @return array<string, mixed>
 */
function serializeThrowable(Throwable $e): array
{
    $out = [
        'class' => shortClass($e),
        'message' => $e->getMessage(),
    ];

    if ($e instanceof AddressValidationFailed) {
        $out['address'] = serializeAddress($e->getAddress());
        $out['verbose_message'] = $e->getVerboseMessage();
    }

    if ($e instanceof NoResponseCode) {
        $out['address'] = [
            'path' => $e->path(),
            'method' => $e->method(),
            'response_code' => $e->responseCode(),
        ];
    } elseif ($e instanceof NoCallback) {
        $out['address'] = [
            'path' => $e->path(),
            'method' => $e->method(),
        ];
    } elseif ($e instanceof NoOperation) {
        $out['address'] = [
            'path' => $e->path(),
            'method' => $e->method(),
        ];
    } elseif ($e instanceof NoPath) {
        $out['address'] = [
            'path' => $e->path(),
        ];
    }

    if ($e instanceof MultipleOperationsMismatchForRequest) {
        $addrs = [];
        foreach ($e->matchedAddrs() as $a) {
            $addrs[] = serializeAddress($a);
        }
        $out['matched_addrs'] = $addrs;
    }

    if ($e instanceof InvalidParameter) {
        $out['parameter'] = $e->name();
    }

    if ($e instanceof RequiredParameterMissing) {
        $out['parameter'] = $e->name();
    }

    if ($e instanceof SchemaMismatch) {
        $bc = $e->dataBreadCrumb();
        if ($bc !== null) {
            $chain = array_values(array_filter(
                $bc->buildChain(),
                static fn ($v): bool => $v !== null
            ));
            $out['breadcrumb'] = $chain;
        } else {
            $out['breadcrumb'] = [];
        }
    }

    if ($e instanceof KeywordMismatch) {
        $out['keyword'] = $e->keyword();
    }

    if ($e instanceof FormatMismatch) {
        $out['format'] = $e->format();
    }

    if ($e instanceof NotEnoughValidSchemas) {
        $out['inner_count'] = count($e->innerExceptions());
    }

    if ($e instanceof TooManyValidSchemas) {
        $out['valid_count'] = count($e->validSchemas());
    }

    $prev = $e->getPrevious();
    if ($prev !== null) {
        $out['cause'] = serializeThrowable($prev);
    }

    return $out;
}

/**
 * @param array<string, mixed> $specConfig
 * @return array{0: ValidatorBuilder, 1: ?string}
 */
function buildValidatorBuilder(array $specConfig, bool $middleware = false): array
{
    $builder = $middleware ? new ValidationMiddlewareBuilder() : new ValidatorBuilder();
    $tempDir = null;

    if (isset($specConfig['yaml'])) {
        $builder->fromYaml((string) $specConfig['yaml']);
    } elseif (isset($specConfig['json'])) {
        $json = is_string($specConfig['json'])
            ? $specConfig['json']
            : json_encode($specConfig['json'], JSON_THROW_ON_ERROR);
        $builder->fromJson($json);
    } elseif (isset($specConfig['files']) && isset($specConfig['entry'])) {
        $tempDir = sys_get_temp_dir() . '/openapi-validator-fixture-' . bin2hex(random_bytes(8));
        mkdir($tempDir, 0775, true);
        foreach ($specConfig['files'] as $relPath => $content) {
            $full = $tempDir . '/' . $relPath;
            $parent = dirname($full);
            if (! is_dir($parent)) {
                mkdir($parent, 0775, true);
            }
            $text = is_string($content)
                ? $content
                : json_encode($content, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
            file_put_contents($full, $text);
        }
        $entry = $tempDir . '/' . $specConfig['entry'];
        if (($specConfig['format'] ?? 'yaml') === 'json') {
            $builder->fromJsonFile($entry);
        } else {
            $builder->fromYamlFile($entry);
        }
    } else {
        throw new RuntimeException('Invalid spec configuration in conformance case');
    }

    return [$builder, $tempDir];
}

function cleanupTempDir(?string $dir): void
{
    if ($dir === null || ! is_dir($dir)) {
        return;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        if ($file->isDir()) {
            rmdir($file->getPathname());
        } else {
            unlink($file->getPathname());
        }
    }
    rmdir($dir);
}

/**
 * @param array<string, mixed> $reqData
 */
function buildServerRequest(array $reqData): ServerRequest
{
    $method = (string) ($reqData['method'] ?? 'GET');
    $uri = (string) ($reqData['uri'] ?? '/');
    $headers = $reqData['headers'] ?? [];
    $body = isset($reqData['body']) ? (string) $reqData['body'] : '';

    $req = new ServerRequest($method, $uri, $headers, $body);

    if (array_key_exists('query_params', $reqData)) {
        $req = $req->withQueryParams($reqData['query_params']);
    } elseif (strpos($uri, '?') !== false) {
        $query = parse_url($uri, PHP_URL_QUERY);
        if (is_string($query)) {
            $parsed = [];
            parse_str($query, $parsed);
            $req = $req->withQueryParams($parsed);
        }
    }

    if (array_key_exists('cookie_params', $reqData)) {
        $req = $req->withCookieParams($reqData['cookie_params']);
    }

    if (array_key_exists('parsed_body', $reqData)) {
        $req = $req->withParsedBody($reqData['parsed_body']);
    }

    if (isset($reqData['uploaded_files']) && is_array($reqData['uploaded_files'])) {
        $files = buildUploadedFiles($reqData['uploaded_files']);
        $req = $req->withUploadedFiles($files);
    }

    return $req;
}

/**
 * @param array<string, mixed> $tree
 * @return array<string, mixed>
 */
function buildUploadedFiles(array $tree): array
{
    $out = [];
    foreach ($tree as $key => $val) {
        if (is_array($val) && isset($val['content'])) {
            $content = (string) $val['content'];
            $out[$key] = new UploadedFile(
                Utils::streamFor($content),
                strlen($content),
                UPLOAD_ERR_OK,
                $val['filename'] ?? 'upload.bin',
                $val['media_type'] ?? 'application/octet-stream'
            );
        } elseif (is_array($val)) {
            $out[$key] = buildUploadedFiles($val);
        }
    }

    return $out;
}

/**
 * @param array<string, mixed> $reqData
 */
function buildRequest(array $reqData): Request
{
    $method = (string) ($reqData['method'] ?? 'GET');
    $uri = (string) ($reqData['uri'] ?? '/');
    $headers = $reqData['headers'] ?? [];
    $body = isset($reqData['body']) ? (string) $reqData['body'] : '';

    return new Request($method, $uri, $headers, $body);
}

/**
 * @param array<string, mixed> $resData
 */
function buildResponse(array $resData): Response
{
    $status = (int) ($resData['status'] ?? 200);
    $headers = $resData['headers'] ?? [];
    $body = isset($resData['body']) ? (string) $resData['body'] : '';

    return new Response($status, $headers, $body);
}

/**
 * @param array<string, mixed> $case
 * @return array<string, mixed>
 */
function runCase(array $case): array
{
    $kind = (string) $case['kind'];
    $input = $case['input'];
    $tempDir = null;

    FormatsContainer::flush();
    FormatsContainer::addDefaults();

    if (isset($input['custom_formats']) && is_array($input['custom_formats'])) {
        foreach ($input['custom_formats'] as $cf) {
            $type = (string) $cf['type'];
            $format = (string) $cf['format'];
            $prefix = (string) ($cf['prefix'] ?? '');
            FormatsContainer::registerFormat(
                $type,
                $format,
                static fn ($value): bool => is_string($value) && str_starts_with($value, $prefix)
            );
        }
    }

    try {
        switch ($kind) {
            case 'server_request':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getServerRequestValidator();
                $req = buildServerRequest($input['request']);
                $matched = $validator->validate($req);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($matched),
                    'error' => null,
                ];

            case 'request':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getRequestValidator();
                $req = buildRequest($input['request']);
                $matched = $validator->validate($req);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($matched),
                    'error' => null,
                ];

            case 'routed_server_request':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getRoutedRequestValidator();
                $addr = new OperationAddress($input['address']['path'], $input['address']['method']);
                $req = buildServerRequest($input['request']);
                $validator->validate($addr, $req);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($addr),
                    'error' => null,
                ];

            case 'response':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getResponseValidator();
                $addr = new OperationAddress($input['address']['path'], $input['address']['method']);
                $res = buildResponse($input['response']);
                $validator->validate($addr, $res);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($addr),
                    'error' => null,
                ];

            case 'callback_request':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getCallbackRequestValidator();
                $addr = new CallbackAddress(
                    $input['address']['path'],
                    $input['address']['method'],
                    $input['address']['callback_name'],
                    $input['address']['callback_method']
                );
                $req = buildRequest($input['request']);
                $validator->validate($addr, $req);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($addr),
                    'error' => null,
                ];

            case 'callback_response':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $validator = $builder->getCallbackResponseValidator();
                $addr = new CallbackAddress(
                    $input['address']['path'],
                    $input['address']['method'],
                    $input['address']['callback_name'],
                    $input['address']['callback_method']
                );
                $res = buildResponse($input['response']);
                $validator->validate($addr, $res);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($addr),
                    'error' => null,
                ];

            case 'middleware':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec'], true);
                /** @var ValidationMiddlewareBuilder $builder */
                $middleware = $builder->getValidationMiddleware();
                $req = buildServerRequest($input['request']);
                $res = buildResponse($input['response']);
                $handler = new class($res) implements RequestHandlerInterface {
                    private ResponseInterface $response;

                    public function __construct(ResponseInterface $response)
                    {
                        $this->response = $response;
                    }

                    public function handle(ServerRequestInterface $request): ResponseInterface
                    {
                        return $this->response;
                    }
                };
                $outRes = $middleware->process($req, $handler);

                return [
                    'valid' => true,
                    'matched_operation' => null,
                    'result' => ['status' => $outRes->getStatusCode()],
                    'error' => null,
                ];

            case 'path_finder':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $spec = $builder->getServerRequestValidator()->getSchema();
                $finder = new PathFinder($spec, $input['uri'], $input['method']);
                $matches = array_map(
                    static fn (OperationAddress $a): array => serializeAddress($a),
                    $finder->search()
                );

                return [
                    'valid' => true,
                    'matched_operation' => null,
                    'result' => ['matches' => $matches],
                    'error' => null,
                ];

            case 'parse_params':
                $addr = new OperationAddress($input['spec_path'], $input['method'] ?? 'get');
                $params = $addr->parseParams($input['url']);

                return [
                    'valid' => true,
                    'matched_operation' => null,
                    'result' => ['params' => $params],
                    'error' => null,
                ];

            case 'cache':
                [$builder, $tempDir] = buildValidatorBuilder($input['spec']);
                $cache = new ArrayAdapter();
                $builder->setCache($cache, $input['ttl'] ?? null);
                if (isset($input['cache_key'])) {
                    $builder->overrideCacheKey((string) $input['cache_key']);
                }
                $v1 = $builder->getServerRequestValidator();
                $v2 = $builder->getServerRequestValidator();
                $req = buildServerRequest($input['request']);
                $matched = $v2->validate($req);

                return [
                    'valid' => true,
                    'matched_operation' => serializeAddress($matched),
                    'result' => [
                        'cached_items' => count($cache->getValues()),
                        'same_paths' => count($v1->getSchema()->paths->getPaths()) === count($v2->getSchema()->paths->getPaths()),
                    ],
                    'error' => null,
                ];

            case 'schema':
                $strategy = ($input['strategy'] ?? 'response') === 'request'
                    ? SchemaValidator::VALIDATE_AS_REQUEST
                    : SchemaValidator::VALIDATE_AS_RESPONSE;
                $schema = new Schema($input['schema']);
                $validator = new SchemaValidator($strategy);
                $validator->validate($input['data'], $schema);

                return [
                    'valid' => true,
                    'matched_operation' => null,
                    'error' => null,
                ];

            default:
                throw new RuntimeException("Unknown conformance case kind: {$kind}");
        }
    } catch (Throwable $e) {
        return [
            'valid' => false,
            'matched_operation' => null,
            'error' => serializeThrowable($e),
        ];
    } finally {
        FormatsContainer::flush();
        FormatsContainer::addDefaults();
        cleanupTempDir($tempDir);
    }
}

$totalCases = 0;

foreach ($caseFiles as $caseFile) {
    $raw = file_get_contents($caseFile);
    if ($raw === false) {
        fwrite(STDERR, "Failed to read {$caseFile}\n");
        exit(1);
    }
    $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    $decodedRaw = json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
    $group = (string) $decoded['group'];
    $cases = $decoded['cases'];
    $rawCases = $decodedRaw->cases;

    $fixtureCases = [];
    foreach ($cases as $idx => $case) {
        $expected = runCase($case);
        $fixtureCases[] = [
            'id' => $case['id'],
            'kind' => $case['kind'],
            'input' => $rawCases[$idx]->input,
            'expected' => $expected,
        ];
        $totalCases++;
    }

    $fixture = [
        'generator' => 'conformance/php/generate.php',
        'group' => $group,
        'php_version' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
        'upstream' => [
            'package' => 'league/openapi-psr7-validator',
            'version' => '0.24',
        ],
        'cases' => $fixtureCases,
    ];

    $outPath = $fixturesDir . '/' . basename($caseFile);
    file_put_contents(
        $outPath,
        json_encode($fixture, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}

echo "Generated {$totalCases} fixtures across " . count($caseFiles) . " groups.\n";
