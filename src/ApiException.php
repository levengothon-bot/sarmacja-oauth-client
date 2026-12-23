<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient;

use RuntimeException;

final class ApiException extends RuntimeException
{
    public function __construct(
        public readonly int $statusCode,
        public readonly string $responseBody,
    ) {
        parent::__construct(sprintf('The Sarmacja API returned HTTP %d.', $statusCode));
    }
}
