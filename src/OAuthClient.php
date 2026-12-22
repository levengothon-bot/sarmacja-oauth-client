<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use JsonException;
use League\OAuth2\Client\Provider\GenericProvider;
use stdClass;
use UnexpectedValueException;

final class OAuthClient
{
    private readonly string $issuer;
    private readonly string $clientId;
    private readonly string $clientSecret;
    private readonly string $redirectUri;
    private readonly ClientInterface $httpClient;
    private readonly GenericProvider $provider;

    public function __construct(
        string $issuer,
        string $clientId,
        string $clientSecret,
        string $redirectUri,
        ?ClientInterface $httpClient = null,
    ) {
        $this->issuer = self::validateHttpsUrl($issuer, 'issuer', true);
        $this->redirectUri = self::validateHttpsUrl($redirectUri, 'redirect URI', false);
        if (trim($clientId) === '' || trim($clientSecret) === '') {
            throw new \InvalidArgumentException('OAuth client ID and secret are required.');
        }

        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->httpClient = $httpClient ?? new Client([
            'timeout' => 10,
            'connect_timeout' => 5,
            'verify' => true,
        ]);
        $this->provider = new GenericProvider(
            [
                'clientId' => $this->clientId,
                'clientSecret' => $this->clientSecret,
                'redirectUri' => $this->redirectUri,
                'urlAuthorize' => $this->issuer . '/oauth/authorize',
                'urlAccessToken' => $this->issuer . '/oauth/token',
                'urlResourceOwnerDetails' => $this->issuer . '/oauth/userinfo',
                'pkceMethod' => GenericProvider::PKCE_METHOD_S256,
                'scopeSeparator' => ' ',
            ],
            ['httpClient' => $this->httpClient],
        );
    }

    /**
     * @param list<string> $scopes
     */
    public function createAuthorizationRequest(array $scopes): AuthorizationRequest
    {
        if ($scopes === [] || !array_is_list($scopes)) {
            throw new \InvalidArgumentException('At least one OAuth scope is required.');
        }
        foreach ($scopes as $scope) {
            if (!is_string($scope) || $scope === '' || preg_match('/\s/', $scope) === 1) {
                throw new \InvalidArgumentException('Scopes must be non-empty single values.');
            }
        }

        $url = $this->provider->getAuthorizationUrl(['scope' => $scopes]);
        $state = $this->provider->getState();
        $codeVerifier = $this->provider->getPkceCode();
        if (!is_string($state) || $state === '' || !is_string($codeVerifier) || $codeVerifier === '') {
            throw new UnexpectedValueException('The OAuth provider did not create state and a PKCE verifier.');
        }

        return new AuthorizationRequest($url, $state, $codeVerifier);
    }

    public function exchangeAuthorizationCode(string $code, string $codeVerifier): TokenSet
    {
        if (trim($code) === '' || trim($codeVerifier) === '') {
            throw new \InvalidArgumentException('Authorization code and PKCE verifier are required.');
        }

        $this->provider->setPkceCode($codeVerifier);

        return TokenSet::fromAccessToken(
            $this->provider->getAccessToken('authorization_code', ['code' => $code]),
        );
    }

    public function refreshAccessToken(string $refreshToken): TokenSet
    {
        if (trim($refreshToken) === '') {
            throw new \InvalidArgumentException('A refresh token is required.');
        }

        return TokenSet::fromAccessToken(
            $this->provider->getAccessToken('refresh_token', ['refresh_token' => $refreshToken]),
            true,
        );
    }

    /**
     * @throws ApiException
     * @throws JsonException
     * @throws UnexpectedValueException
     */
    public function verifyIdToken(string $idToken): Identity
    {
        if (trim($idToken) === '') {
            throw new \InvalidArgumentException('An ID Token is required.');
        }

        $response = $this->httpClient->request('GET', $this->issuer . '/.well-known/jwks.json', [
            'headers' => ['Accept' => 'application/json'],
            'http_errors' => false,
        ]);
        $body = (string) $response->getBody();
        if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
            throw new ApiException($response->getStatusCode(), $body);
        }

        $jwks = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($jwks) || !is_array($jwks['keys'] ?? null) || $jwks['keys'] === []) {
            throw new UnexpectedValueException('The issuer returned an invalid JWKS.');
        }
        foreach ($jwks['keys'] as $key) {
            if (
                !is_array($key)
                || ($key['kty'] ?? null) !== 'RSA'
                || ($key['alg'] ?? null) !== 'RS256'
                || ($key['use'] ?? null) !== 'sig'
            ) {
                throw new UnexpectedValueException('The JWKS contains an unsupported signing key.');
            }
        }

        $keys = JWK::parseKeySet($jwks, 'RS256');
        if ($keys === []) {
            throw new UnexpectedValueException('The JWKS contains no trusted RS256 key.');
        }

        $headers = new stdClass();
        $claims = JWT::decode($idToken, $keys, $headers);
        if (($headers->alg ?? null) !== 'RS256' || !is_string($headers->kid ?? null)) {
            throw new UnexpectedValueException('The ID Token does not use a trusted signing key.');
        }

        $now = time();
        $issuedAt = $claims->iat ?? null;
        $expiresAt = $claims->exp ?? null;
        $notBefore = $claims->nbf ?? null;
        if (
            !is_string($claims->iss ?? null)
            || !hash_equals($this->issuer, $claims->iss)
            || !is_string($claims->sub ?? null)
            || $claims->sub === ''
            || !is_int($issuedAt)
            || $issuedAt > $now
            || !is_int($expiresAt)
            || $expiresAt <= $now
            || ($notBefore !== null && (!is_int($notBefore) || $notBefore > $now))
        ) {
            throw new UnexpectedValueException('The ID Token contains invalid claims.');
        }

        $audience = $claims->aud ?? null;
        if (is_string($audience)) {
            $audiences = [$audience];
        } elseif (
            is_array($audience)
            && $audience !== []
            && array_filter($audience, static fn(mixed $value): bool => !is_string($value)) === []
        ) {
            $audiences = $audience;
        } else {
            throw new UnexpectedValueException('The ID Token has no valid audience.');
        }

        $authorizedParty = $claims->azp ?? null;
        if (
            !in_array($this->clientId, $audiences, true)
            || (
                $authorizedParty !== null
                && (!is_string($authorizedParty) || !hash_equals($this->clientId, $authorizedParty))
            )
            || (count($audiences) > 1 && $authorizedParty !== $this->clientId)
        ) {
            throw new UnexpectedValueException('The ID Token was issued for a different OAuth client.');
        }

        $name = $claims->name ?? $claims->nickname ?? $claims->preferred_username ?? $claims->sub;

        return new Identity(
            $claims->sub,
            is_string($name) && $name !== '' ? $name : $claims->sub,
        );
    }

    /**
     * @return array<string|int, mixed>
     *
     * @throws ApiException
     * @throws JsonException
     * @throws UnexpectedValueException
     */
    public function getUserInfo(string $accessToken): array
    {
        $data = $this->requestJson('GET', $this->issuer . '/oauth/userinfo', $accessToken);
        if (!is_string($data['sub'] ?? null) || $data['sub'] === '') {
            throw new UnexpectedValueException('The UserInfo response has no valid subject.');
        }

        return $data;
    }

    /**
     * The endpoint still requires a valid access token when it has no extra scope requirement.
     *
     * @return array<string|int, mixed>
     *
     * @throws ApiException
     * @throws JsonException
     * @throws UnexpectedValueException
     */
    public function getJson(string $apiPath, string $accessToken): array
    {
        return $this->requestJson('GET', $this->apiUrl($apiPath), $accessToken);
    }

    /**
     * @param array<string, string> $fields
     * @return array<string|int, mixed>
     *
     * @throws ApiException
     * @throws JsonException
     * @throws UnexpectedValueException
     */
    public function postForm(
        string $apiPath,
        string $accessToken,
        array $fields,
        string $idempotencyKey,
    ): array {
        if (
            strlen($idempotencyKey) < 16
            || strlen($idempotencyKey) > 128
            || preg_match('/^[A-Za-z0-9._~-]+$/D', $idempotencyKey) !== 1
        ) {
            throw new \InvalidArgumentException('Idempotency-Key must be 16-128 safe characters.');
        }

        return $this->requestJson('POST', $this->apiUrl($apiPath), $accessToken, [
            'Idempotency-Key' => $idempotencyKey,
        ], $fields);
    }

    /**
     * @param array<string, string> $extraHeaders
     * @param array<string, string>|null $formFields
     * @return array<string|int, mixed>
     *
     * @throws ApiException
     * @throws JsonException
     * @throws UnexpectedValueException
     */
    private function requestJson(
        string $method,
        string $url,
        string $accessToken,
        array $extraHeaders = [],
        ?array $formFields = null,
    ): array {
        if (trim($accessToken) === '') {
            throw new \InvalidArgumentException('A non-empty access token is required.');
        }

        $options = [
            'headers' => [
                'Accept' => 'application/json',
                'Authorization' => 'Bearer ' . $accessToken,
            ] + $extraHeaders,
            'http_errors' => false,
        ];
        if ($formFields !== null) {
            $options['form_params'] = $formFields;
        }

        $response = $this->httpClient->request($method, $url, $options);
        $body = (string) $response->getBody();
        if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
            throw new ApiException($response->getStatusCode(), $body);
        }

        $data = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($data)) {
            throw new UnexpectedValueException('The API response is not a JSON object or array.');
        }

        return $data;
    }

    private function apiUrl(string $path): string
    {
        if (
            trim($path) === ''
            || str_starts_with($path, '//')
            || str_contains($path, '\\')
            || preg_match('/[\x00-\x20#]/', $path) === 1
        ) {
            throw new \InvalidArgumentException('The API path must be a relative endpoint path.');
        }

        $parts = parse_url($path);
        if (
            !is_array($parts)
            || isset($parts['scheme'])
            || isset($parts['host'])
            || isset($parts['fragment'])
            || !isset($parts['path'])
        ) {
            throw new \InvalidArgumentException('The API path must be a relative endpoint path.');
        }
        foreach (explode('/', trim(rawurldecode($parts['path']), '/')) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new \InvalidArgumentException('The API path cannot traverse directories.');
            }
        }

        return $this->issuer . '/api/v2/integracja/' . ltrim($path, '/');
    }

    private static function validateHttpsUrl(string $url, string $label, bool $baseUrl): string
    {
        $parts = parse_url($url);
        if (
            !is_array($parts)
            || ($parts['scheme'] ?? null) !== 'https'
            || !isset($parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])
            || ($baseUrl && (isset($parts['query']) || (isset($parts['path']) && trim($parts['path'], '/') !== '')))
        ) {
            throw new \InvalidArgumentException(sprintf('The %s must be a valid HTTPS URL.', $label));
        }

        return rtrim($url, '/');
    }
}
