<?php

declare(strict_types=1);

namespace Sarmacja\OAuthClient;

final readonly class Identity
{
    public function __construct(
        public string $subject,
        public string $name,
    ) {
    }
}
