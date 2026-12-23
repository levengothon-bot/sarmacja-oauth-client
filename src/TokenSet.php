<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient;

use InvalidArgumentException;
use League\OAuth2\Client\Token\AccessTokenInterface;
use UnexpectedValueException;

final readonly class TokenSet
{
    public function __construct(
        public string $accessToken,
        public ?string $refreshToken,
        public int $expiresAt,
        public ?string $idToken = null,
    ) {
        if (
            $accessToken === ''
            || $expiresAt <= 0
            || $refreshToken === ''
            || $idToken === ''
        ) {
            throw new InvalidArgumentException('Token values cannot be empty and expiry must be positive.');
        }
    }

    public static function fromAccessToken(
        AccessTokenInterface $token,
        bool $requireRotatedRefreshToken = false,
    ): self {
        $refreshToken = $token->getRefreshToken();
        if ($requireRotatedRefreshToken && (!is_string($refreshToken) || $refreshToken === '')) {
            throw new UnexpectedValueException('The OAuth server did not return a rotated refresh token.');
        }

        $expiresAt = $token->getExpires();
        if (!is_int($expiresAt)) {
            throw new UnexpectedValueException('The OAuth server did not return a valid token expiry.');
        }

        $idToken = $token->getValues()['id_token'] ?? null;
        if ($idToken !== null && !is_string($idToken)) {
            throw new UnexpectedValueException('The OAuth server returned an invalid ID Token.');
        }

        return new self(
            $token->getToken(),
            is_string($refreshToken) && $refreshToken !== '' ? $refreshToken : null,
            $expiresAt,
            $idToken,
        );
    }

    public static function fromArray(mixed $value): self
    {
        if (
            !is_array($value)
            || !is_string($value['access_token'] ?? null)
            || !is_int($value['expires_at'] ?? null)
            || (isset($value['refresh_token']) && !is_string($value['refresh_token']))
            || (isset($value['id_token']) && !is_string($value['id_token']))
        ) {
            throw new InvalidArgumentException('Stored OAuth tokens have an invalid format.');
        }

        return new self(
            $value['access_token'],
            $value['refresh_token'] ?? null,
            $value['expires_at'],
            $value['id_token'] ?? null,
        );
    }

    /**
     * @return array{access_token: string, refresh_token: ?string, expires_at: int, id_token: ?string}
     */
    public function toArray(): array
    {
        return [
            'access_token' => $this->accessToken,
            'refresh_token' => $this->refreshToken,
            'expires_at' => $this->expiresAt,
            'id_token' => $this->idToken,
        ];
    }

    public function isExpired(?int $now = null): bool
    {
        return $this->expiresAt <= ($now ?? time());
    }
}
