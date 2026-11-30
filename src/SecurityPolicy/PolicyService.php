<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Application-facing facade: parse tenant JSON, merge it onto the baseline,
 * and expose both the strict outcome and the audit/dry-run outcome.
 *
 * Tenant JSON is decoded with JSON_THROW_ON_ERROR and no flags that would
 * coerce scalar types - what arrives as a string stays a string and is
 * rejected by the strict type checks in Rule.
 */
final class PolicyService
{
    public function __construct(
        private readonly Baseline $baseline,
    ) {
    }

    public static function fromBaselineFile(string $baselinePath): self
    {
        return new self((new BaselineLoader())->loadFromFile($baselinePath));
    }

    /**
     * Strict evaluation: returns the effective policy, or throws with the
     * full violation list. Use this for tenant configuration writes.
     *
     * @throws PolicyMergeException
     */
    public function evaluate(string $tenantId, array $tenantPolicy): EffectivePolicy
    {
        return (new Merger($this->baseline))->merge($tenantId, $tenantPolicy);
    }

    /**
     * Parse raw tenant JSON then evaluate strictly.
     *
     * @throws PolicyMergeException
     * @throws \InvalidArgumentException on malformed JSON or non-object roots
     */
    public function evaluateJson(string $tenantId, string $rawJson): EffectivePolicy
    {
        $decoded = $this->decodeTenantJson($rawJson);
        return $this->evaluate($tenantId, $decoded);
    }

    /**
     * Dry-run: never throws. Returns the safe effective policy plus the
     * violations the submission would produce. Use for preview UIs and audits.
     *
     * @return array{0: EffectivePolicy, 1: list<Violation>}
     */
    public function dryRun(string $tenantId, array $tenantPolicy): array
    {
        return (new Merger($this->baseline))->computeSafely($tenantId, $tenantPolicy);
    }

    public function baselineVersion(): string
    {
        return $this->baseline->version;
    }

    private function decodeTenantJson(string $rawJson): array
    {
        try {
            $decoded = json_decode($rawJson, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \InvalidArgumentException('tenant policy is not valid JSON: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new \InvalidArgumentException('tenant policy must be a JSON object');
        }

        return $decoded;
    }
}
