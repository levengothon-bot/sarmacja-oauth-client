<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient\Tests;

use InvalidArgumentException;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;
use Psr\Http\Message\RequestInterface;
use GuzzleHttp\Psr7\Response;
use Sarmacja\OAuthClient\AuthenticationRequiredException;
use Sarmacja\OAuthClient\CsrfValidationException;
use Sarmacja\OAuthClient\OAuthClient;
use Sarmacja\OAuthClient\OAuthSession;
use Sarmacja\OAuthClient\TokenSet;

final class OAuthClientTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (session_status() !== PHP_SESSION_ACTIVE && !session_start()) {
            throw new \RuntimeException('Unable to start a PHP session for the test.');
        }
        $_SESSION = [];
    }

    protected function tearDown(): void
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        parent::tearDown();
    }

    public function testAuthorizationRequestUsesStateAndPkceS256(): void
    {
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
        );

        $authorization = $client->createAuthorizationRequest(['openid', 'profile']);
        $query = [];
        parse_str((string) parse_url($authorization->url, PHP_URL_QUERY), $query);
        $scope = $query['scope'] ?? null;
        $challenge = $query['code_challenge'] ?? null;
        if (!is_string($scope) || !is_string($challenge)) {
            throw new \LogicException('The authorization URL omitted required OAuth parameters.');
        }

        self::assertNotSame('', $authorization->state);
        self::assertNotSame('', $authorization->codeVerifier);
        self::assertSame($authorization->state, $query['state'] ?? null);
        self::assertSame('S256', $query['code_challenge_method'] ?? null);
        self::assertSame(['openid', 'profile'], explode(' ', $scope));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', $challenge);
    }

    public function testAuthorizationRequestRequiresAtLeastOneScope(): void
    {
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
        );

        $this->expectException(InvalidArgumentException::class);
        $client->createAuthorizationRequest([]);
    }

    public function testAuthorizationCodeFlowRequiresRedirectUri(): void
    {
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
        );

        $this->expectException(InvalidArgumentException::class);
        $client->createAuthorizationRequest(['openid']);
    }

    public function testClientCredentialsTokenRequestNeedsNoRedirectUri(): void
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([
            new Response(
                200,
                ['Content-Type' => 'application/json'],
                '{"token_type":"Bearer","expires_in":300,"access_token":"service-access-token"}',
            ),
        ]));
        $stack->push(Middleware::history($history));
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            httpClient: new Client(['handler' => $stack]),
        );

        $tokens = $client->clientCredentialsToken();

        self::assertSame('service-access-token', $tokens->accessToken);
        self::assertNull($tokens->refreshToken);
        self::assertNull($tokens->idToken);
        self::assertCount(1, $history);
        self::assertSame('POST', $history[0]['request']->getMethod());
        self::assertSame(
            'https://www.sarmacja.org/oauth/token',
            (string) $history[0]['request']->getUri(),
        );
        $formFields = [];
        parse_str((string) $history[0]['request']->getBody(), $formFields);
        self::assertSame([
            'client_id' => 'client-id',
            'client_secret' => 'client-secret',
            'grant_type' => 'client_credentials',
        ], $formFields);
    }

    public function testApiRequestRejectsAbsoluteUrlBeforeSendingBearerToken(): void
    {
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
        );

        $this->expectException(InvalidArgumentException::class);
        $client->getJson('https://attacker.example/collect', 'access-token');
    }

    public function testApiRequestRejectsEncodedPathTraversal(): void
    {
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
        );

        $this->expectException(InvalidArgumentException::class);
        $client->getJson('users/%2e%2e/notifications', 'access-token');
    }

    public function testGetJsonSendsBearerTokenToTheConfiguredApiOrigin(): void
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], '{"data":["province"]}'),
        ]));
        $stack->push(Middleware::history($history));
        $httpClient = new Client(['handler' => $stack]);
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
            $httpClient,
        );

        $result = $client->getJson('/geo/provinces', 'access-token');

        if (!is_array($history)) {
            throw new \LogicException('The HTTP history was not captured as an array.');
        }
        self::assertSame(['data' => ['province']], $result);
        self::assertCount(1, $history);
        self::assertSame(
            'https://www.sarmacja.org/api/v2/integracja/geo/provinces',
            (string) $history[0]['request']->getUri(),
        );
        self::assertSame('Bearer access-token', $history[0]['request']->getHeaderLine('Authorization'));
    }

    public function testPostFormSendsFormDataAndIdempotencyKey(): void
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], '{"data":""}'),
        ]));
        $stack->push(Middleware::history($history));
        $httpClient = new Client(['handler' => $stack]);
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
            $httpClient,
        );

        $client->postForm(
            'notifications',
            'access-token',
            ['recipient' => 'AB123', 'message' => 'Hello'],
            '0123456789abcdef0123456789abcdef',
        );

        if (!is_array($history)) {
            throw new \LogicException('The HTTP history was not captured as an array.');
        }
        self::assertCount(1, $history);
        $request = $history[0]['request'];
        self::assertInstanceOf(RequestInterface::class, $request);
        self::assertSame('POST', $request->getMethod());
        self::assertSame('/api/v2/integracja/notifications', $request->getUri()->getPath());
        self::assertSame('Bearer access-token', $request->getHeaderLine('Authorization'));
        self::assertSame('0123456789abcdef0123456789abcdef', $request->getHeaderLine('Idempotency-Key'));
        $formFields = [];
        parse_str((string) $request->getBody(), $formFields);
        self::assertSame(['recipient' => 'AB123', 'message' => 'Hello'], $formFields);
    }

    public function testIdTokenValidationVerifiesClaimsAndCachesJwks(): void
    {
        $configPath = tempnam(sys_get_temp_dir(), 'sarmacja-openssl-');
        if ($configPath === false) {
            throw new \LogicException('Unable to create a temporary OpenSSL configuration.');
        }
        try {
            if (
                file_put_contents(
                    $configPath,
                    "[req]\ndistinguished_name = req_distinguished_name\n[req_distinguished_name]\n",
                ) === false
            ) {
                throw new \LogicException('Unable to write the temporary OpenSSL configuration.');
            }
            $keyPair = openssl_pkey_new([
                'config' => $configPath,
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);
            if ($keyPair === false) {
                throw new \LogicException('Unable to generate an RSA key pair for the test.');
            }
            $privateKey = '';
            if (!openssl_pkey_export($keyPair, $privateKey, null, ['config' => $configPath])) {
                throw new \LogicException('Unable to export the private test key.');
            }
            $keyDetails = openssl_pkey_get_details($keyPair);
            if ($keyDetails === false || !isset($keyDetails['rsa']['n'], $keyDetails['rsa']['e'])) {
                throw new \LogicException('Unable to read the public test key.');
            }
        } finally {
            unlink($configPath);
        }

        $base64UrlEncode = static fn(string $value): string => rtrim(
            strtr(base64_encode($value), '+/', '-_'),
            '=',
        );
        $jwks = [
            'keys' => [[
                'alg' => 'RS256',
                'e' => $base64UrlEncode($keyDetails['rsa']['e']),
                'kid' => 'test-key',
                'kty' => 'RSA',
                'n' => $base64UrlEncode($keyDetails['rsa']['n']),
                'use' => 'sig',
            ]],
        ];
        $now = time();
        $idToken = JWT::encode([
            'iss' => 'https://www.sarmacja.org',
            'sub' => 'AB123',
            'aud' => 'client-id',
            'iat' => $now,
            'exp' => $now + 60,
            'name' => 'Test User',
        ], $privateKey, 'RS256', 'test-key');

        $httpClient = new Client([
            'handler' => HandlerStack::create(new MockHandler([
                new Response(
                    200,
                    ['Content-Type' => 'application/json', 'Cache-Control' => 'public, max-age=120'],
                    json_encode($jwks, JSON_THROW_ON_ERROR),
                ),
            ])),
        ]);
        $jwksCache = $this->createMock(CacheInterface::class);
        $jwksCache->expects(self::exactly(2))
            ->method('get')
            ->willReturnOnConsecutiveCalls(null, $jwks);
        $jwksCache->expects(self::once())
            ->method('set')
            ->with(
                'sarmacja.oauth.jwks.' . hash('sha256', 'https://www.sarmacja.org'),
                $jwks,
                120,
            )
            ->willReturn(true);
        $client = new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
            $httpClient,
            $jwksCache,
        );

        $identity = $client->verifyIdToken($idToken);
        $cachedIdentity = $client->verifyIdToken($idToken);

        self::assertSame('AB123', $identity->subject);
        self::assertSame('Test User', $identity->name);
        self::assertSame($identity->subject, $cachedIdentity->subject);
    }

    public function testSessionHelperValidatesCsrfTokens(): void
    {
        $session = new OAuthSession($this->createOAuthClient());
        $token = $session->csrfToken();

        self::assertSame(64, strlen($token));
        self::assertSame($token, $session->csrfToken());
        $session->validateCsrfToken($token);

        $this->expectException(CsrfValidationException::class);
        $session->validateCsrfToken('forged-token');
    }

    public function testSessionHelperAutomaticallyRotatesRefreshTokens(): void
    {
        $stack = HandlerStack::create(new MockHandler([
            new Response(
                200,
                ['Content-Type' => 'application/json'],
                json_encode([
                    'access_token' => 'new-access',
                    'refresh_token' => 'rotated-refresh',
                    'expires_in' => 300,
                    'token_type' => 'Bearer',
                    'scope' => 'openid',
                ], JSON_THROW_ON_ERROR),
            ),
        ]));
        $httpClient = new Client(['handler' => $stack]);
        $session = new OAuthSession($this->createOAuthClient($httpClient));
        $_SESSION['_sarmacja_oauth_client'] = [
            'tokens' => (new TokenSet('old-access', 'old-refresh', time() - 1))->toArray(),
        ];

        self::assertSame('new-access', $session->accessToken());
        self::assertSame(
            'rotated-refresh',
            $_SESSION['_sarmacja_oauth_client']['tokens']['refresh_token'] ?? null,
        );
    }

    public function testSessionHelperConsumesStateOnlyForTheMatchingAuthorizationResponse(): void
    {
        $session = new OAuthSession($this->createOAuthClient());
        $authorizationUrl = $session->beginLogin(['openid', 'profile']);
        $query = [];
        parse_str((string) parse_url($authorizationUrl, PHP_URL_QUERY), $query);
        $state = $query['state'] ?? null;
        if (!is_string($state)) {
            throw new \LogicException('The authorization URL omitted state.');
        }

        try {
            $session->cancelLogin('incorrect-state');
            self::fail('The session accepted an OAuth response with incorrect state.');
        } catch (\UnexpectedValueException) {
            self::assertArrayHasKey(
                'pending_authorization',
                $_SESSION['_sarmacja_oauth_client'] ?? [],
            );
        }

        $session->cancelLogin($state);
        self::assertArrayNotHasKey(
            'pending_authorization',
            $_SESSION['_sarmacja_oauth_client'] ?? [],
        );
    }

    private function createOAuthClient(?Client $httpClient = null): OAuthClient
    {
        return new OAuthClient(
            'https://www.sarmacja.org',
            'client-id',
            'client-secret',
            'https://client.example/callback',
            $httpClient,
        );
    }
}
