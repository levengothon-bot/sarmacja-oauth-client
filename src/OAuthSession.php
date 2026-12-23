<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient;

use InvalidArgumentException;
use LogicException;
use RuntimeException;
use UnexpectedValueException;

final class OAuthSession
{
    private const DEFAULT_SESSION_KEY = '_sarmacja_oauth_client';
    private const AUTHORIZATION_TTL = 600;

    public function __construct(
        private readonly OAuthClient $client,
        private readonly string $sessionKey = self::DEFAULT_SESSION_KEY,
    ) {
        if (preg_match('/^[A-Za-z0-9_.-]{1,64}$/D', $sessionKey) !== 1) {
            throw new InvalidArgumentException('The OAuth session key has an invalid format.');
        }
        $this->assertSessionIsActive();
    }

    /**
     * @param list<string> $scopes
     */
    public function beginLogin(array $scopes): string
    {
        $authorization = $this->client->createAuthorizationRequest($scopes);
        $state = $this->sessionState();
        $state['pending_authorization'] = [
            'state' => $authorization->state,
            'code_verifier' => $authorization->codeVerifier,
            'expires_at' => time() + self::AUTHORIZATION_TTL,
        ];
        $this->saveSessionState($state);

        return $authorization->url;
    }

    public function cancelLogin(string $state): void
    {
        $this->consumeAuthorizationRequest($state);
    }

    public function completeLogin(string $code, string $state): Identity
    {
        $pending = $this->consumeAuthorizationRequest($state);
        $tokens = $this->client->exchangeAuthorizationCode($code, $pending['code_verifier']);
        if ($tokens->idToken === null) {
            throw new UnexpectedValueException('The OAuth response does not contain an ID Token.');
        }

        $identity = $this->client->verifyIdToken($tokens->idToken);
        $userInfo = $this->client->getUserInfo($tokens->accessToken);
        if (!hash_equals($identity->subject, $userInfo['sub'])) {
            throw new UnexpectedValueException('UserInfo subject does not match the ID Token.');
        }
        if (!session_regenerate_id(true)) {
            throw new RuntimeException('Unable to regenerate the PHP session ID after login.');
        }

        $sessionState = $this->sessionState();
        unset($sessionState['csrf_token']);
        $sessionState['tokens'] = $tokens->toArray();
        $sessionState['identity'] = [
            'subject' => $identity->subject,
            'name' => $identity->name,
        ];
        $this->saveSessionState($sessionState);

        return $identity;
    }

    public function accessToken(): string
    {
        $state = $this->sessionState();
        try {
            $tokens = TokenSet::fromArray($state['tokens'] ?? null);
        } catch (InvalidArgumentException $exception) {
            $this->clearAuthentication($state);
            throw new AuthenticationRequiredException('A valid OAuth login is required.', 0, $exception);
        }

        if ($tokens->isExpired(time() + 30)) {
            if ($tokens->refreshToken === null) {
                $this->clearAuthentication($state);
                throw new AuthenticationRequiredException('The OAuth session has expired; log in again.');
            }

            $tokens = $this->client->refreshAccessToken($tokens->refreshToken);
            $state['tokens'] = $tokens->toArray();
            $this->saveSessionState($state);
        }

        return $tokens->accessToken;
    }

    public function identity(): Identity
    {
        $state = $this->sessionState();
        $identity = $state['identity'] ?? null;
        if (
            !is_array($identity)
            || !is_string($identity['subject'] ?? null)
            || $identity['subject'] === ''
            || !is_string($identity['name'] ?? null)
            || $identity['name'] === ''
        ) {
            $this->clearAuthentication($state);
            throw new AuthenticationRequiredException('A valid OAuth login is required.');
        }

        return new Identity($identity['subject'], $identity['name']);
    }

    public function csrfToken(): string
    {
        $state = $this->sessionState();
        $token = $state['csrf_token'] ?? null;
        if (!is_string($token) || preg_match('/^[a-f0-9]{64}$/D', $token) !== 1) {
            $token = bin2hex(random_bytes(32));
            $state['csrf_token'] = $token;
            $this->saveSessionState($state);
        }

        return $token;
    }

    public function validateCsrfToken(mixed $submittedToken): void
    {
        $expectedToken = $this->sessionState()['csrf_token'] ?? null;
        if (
            !is_string($expectedToken)
            || !is_string($submittedToken)
            || !hash_equals($expectedToken, $submittedToken)
        ) {
            throw new CsrfValidationException('The submitted CSRF token is invalid.');
        }
    }

    public function logout(): void
    {
        $this->assertSessionIsActive();
        unset($_SESSION[$this->sessionKey]);
    }

    /**
     * @return array{state: string, code_verifier: string}
     */
    private function consumeAuthorizationRequest(string $state): array
    {
        $sessionState = $this->sessionState();
        $pending = $sessionState['pending_authorization'] ?? null;
        if (
            !is_array($pending)
            || !is_string($pending['state'] ?? null)
            || !is_string($pending['code_verifier'] ?? null)
            || !is_int($pending['expires_at'] ?? null)
            || !hash_equals($pending['state'], $state)
        ) {
            throw new UnexpectedValueException('The OAuth authorization response does not match this session.');
        }

        unset($sessionState['pending_authorization']);
        $this->saveSessionState($sessionState);
        if ($pending['expires_at'] <= time()) {
            throw new UnexpectedValueException('The OAuth authorization response has expired.');
        }

        return [
            'state' => $pending['state'],
            'code_verifier' => $pending['code_verifier'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function sessionState(): array
    {
        $this->assertSessionIsActive();
        $state = $_SESSION[$this->sessionKey] ?? [];
        if (!is_array($state)) {
            throw new UnexpectedValueException('Stored OAuth session data has an invalid format.');
        }

        return $state;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function saveSessionState(array $state): void
    {
        $this->assertSessionIsActive();
        $_SESSION[$this->sessionKey] = $state;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function clearAuthentication(array $state): void
    {
        unset($state['tokens'], $state['identity'], $state['csrf_token']);
        $this->saveSessionState($state);
    }

    private function assertSessionIsActive(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new LogicException('Start a securely configured PHP session before using OAuthSession.');
        }
    }
}
