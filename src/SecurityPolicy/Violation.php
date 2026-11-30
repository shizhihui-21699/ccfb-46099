<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * One rejected tenant value. The whole tenant submission is rejected when it
 * produces one or more violations, but every violation is still recorded for
 * audit, and the effective policy is always computed safely from the baseline.
 */
final class Violation
{
    public const EMPTY_VALUE = 'EMPTY_VALUE';
    public const INVALID_TYPE = 'INVALID_TYPE';
    public const BOOL_LOOSENING = 'BOOL_LOOSENING';
    public const INT_TOO_SMALL = 'INT_TOO_SMALL';
    public const INT_TOO_LARGE = 'INT_TOO_LARGE';
    public const WHITELIST_ADDITION = 'WHITELIST_ADDITION';
    public const UNKNOWN_VALUE = 'UNKNOWN_VALUE';
    public const REQUIRE_SET_MISSING = 'REQUIRE_SET_MISSING';
    public const UNKNOWN_KEY = 'UNKNOWN_KEY';

    public function __construct(
        public readonly string $path,
        public readonly string $code,
        public readonly string $message,
        public readonly mixed $tenantValue = null,
    ) {
    }

    public static function invalidType(string $path, string $expected, mixed $actual): self
    {
        return new self(
            $path,
            self::INVALID_TYPE,
            "expected {$expected}, got " . get_debug_type($actual),
            $actual,
        );
    }

    /**
     * @return array{path: string, code: string, message: string, tenant_value: mixed}
     */
    public function toArray(): array
    {
        return [
            'path' => $this->path,
            'code' => $this->code,
            'message' => $this->message,
            'tenant_value' => $this->tenantValue,
        ];
    }
}
