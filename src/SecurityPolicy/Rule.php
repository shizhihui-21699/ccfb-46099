<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * A baseline rule with an explicit tightening direction.
 *
 * Each rule owns its own monotone merge function: given a tenant value it
 * returns [effectiveValue, violations], where the effective value is ALWAYS
 * at least as strong as the baseline, even when violations are recorded.
 *
 * No generic array merging happens anywhere in this module.
 *
 * Supported rule types:
 *
 *   bool        baseline true  -> only true  accepted (a hard requirement)
 *               baseline false -> false (keep) or true (the tenant turns the
 *                                 restriction on)
 *   int_min     baseline N     -> tenant must be >= N (larger minimum = stricter)
 *   int_max     baseline N     -> tenant must be <= N (smaller maximum = stricter)
 *   whitelist   baseline subset of an allowed universe; tenant may only remove
 *               entries. An empty whitelist is a VALID tightening (feature off)
 *   require_set baseline values that must always remain; tenant may only add
 */
final class Rule
{
    public const TYPE_BOOL = 'bool';
    public const TYPE_INT_MIN = 'int_min';
    public const TYPE_INT_MAX = 'int_max';
    public const TYPE_WHITELIST = 'whitelist';
    public const TYPE_REQUIRE_SET = 'require_set';

    private const TYPES = [
        self::TYPE_BOOL,
        self::TYPE_INT_MIN,
        self::TYPE_INT_MAX,
        self::TYPE_WHITELIST,
        self::TYPE_REQUIRE_SET,
    ];

    /** @var list<string> present on whitelist rules only */
    public readonly array $universe;

    private function __construct(
        public readonly string $type,
        public readonly mixed $baselineValue,
        ?array $universe = null,
        private readonly bool $trueMeansRestriction = true,
    ) {
        $this->universe = $universe ?? [];
    }

    /**
     * @param bool $trueMeansRestriction Direction of the flag. true (the
     *        default) means "true is the secure state", e.g. password_required.
     *        false means "true is a permission", e.g. anonymous_upload_allowed,
     *        where flipping to true would loosen the baseline.
     */
    public static function bool(bool $required, bool $trueMeansRestriction = true): self
    {
        return new self(self::TYPE_BOOL, $required, null, $trueMeansRestriction);
    }

    public static function intMin(int $baselineMinimum): self
    {
        return new self(self::TYPE_INT_MIN, $baselineMinimum);
    }

    public static function intMax(int $baselineMaximum): self
    {
        return new self(self::TYPE_INT_MAX, $baselineMaximum);
    }

    /**
     * @param list<string> $baselineValues  values enabled by the baseline
     * @param list<string> $allowedUniverse every value that may ever appear
     */
    public static function whitelist(array $baselineValues, array $allowedUniverse): self
    {
        return new self(
            self::TYPE_WHITELIST,
            self::stringList($baselineValues, 'baseline whitelist'),
            self::stringList($allowedUniverse, 'whitelist universe'),
        );
    }

    /**
     * @param list<string> $requiredValues values the tenant can never remove
     */
    public static function requireSet(array $requiredValues): self
    {
        return new self(self::TYPE_REQUIRE_SET, self::stringList($requiredValues, 'baseline require_set'));
    }

    /**
     * Apply the tenant's override for this rule.
     *
     * @return array{0: mixed, 1: list<Violation>} [effectiveValue, violations]
     *         The effective value is never weaker than the baseline, regardless
     *         of what the tenant sent or how many violations were recorded.
     */
    public function apply(string $path, mixed $tenantValue): array
    {
        // An omitted key is handled by the caller (baseline stands). An
        // explicit null/empty value at a leaf is an attack-shaped input and
        // must never silently erase the baseline.
        if ($this->isEmpty($tenantValue)) {
            return [
                $this->baselineValue,
                [new Violation(
                    $path,
                    Violation::EMPTY_VALUE,
                    "empty value (null or empty string) is not accepted; baseline restriction kept",
                    $tenantValue,
                )],
            ];
        }

        return match ($this->type) {
            self::TYPE_BOOL => $this->applyBool($path, $tenantValue),
            self::TYPE_INT_MIN => $this->applyIntMin($path, $tenantValue),
            self::TYPE_INT_MAX => $this->applyIntMax($path, $tenantValue),
            self::TYPE_WHITELIST => $this->applyWhitelist($path, $tenantValue),
            self::TYPE_REQUIRE_SET => $this->applyRequireSet($path, $tenantValue),
        };
    }

    private function isEmpty(mixed $value): bool
    {
        // Deliberately narrow: null and "". Note that "0", 0, false and [] are
        // NOT treated as empty here - they are real values validated by their
        // own type rules (0 is a legal int_max, false is a legal bool).
        return $value === null || $value === '';
    }

    /**
     * @return array{0: bool, 1: list<Violation>}
     */
    private function applyBool(string $path, mixed $tenantValue): array
    {
        if (!is_bool($tenantValue)) {
            // "0", 1, "true", [] etc. never coerce into booleans.
            return [$this->baselineValue, [Violation::invalidType($path, 'bool', $tenantValue)]];
        }

        // Restriction strength of a flag value in its declared direction:
        // a value equal to the secure sense is stronger than the opposite.
        $tenantStrength = ($tenantValue === $this->trueMeansRestriction) ? 1 : 0;
        $baselineStrength = ($this->baselineValue === $this->trueMeansRestriction) ? 1 : 0;

        if ($tenantStrength < $baselineStrength) {
            return [
                $this->baselineValue,
                [new Violation(
                    $path,
                    Violation::BOOL_LOOSENING,
                    'tenant value weakens the baseline boolean restriction',
                    $tenantValue,
                )],
            ];
        }

        // Equal strength (match) or higher strength (tightening) are accepted.
        return [$tenantValue, []];
    }

    /**
     * @return array{0: int, 1: list<Violation>}
     */
    private function applyIntMin(string $path, mixed $tenantValue): array
    {
        if (!is_int($tenantValue)) {
            // Numeric strings (including "0") never silently become integers.
            return [$this->baselineValue, [Violation::invalidType($path, 'int', $tenantValue)]];
        }

        if ($tenantValue < $this->baselineValue) {
            return [
                $this->baselineValue,
                [new Violation(
                    $path,
                    Violation::INT_TOO_SMALL,
                    "value {$tenantValue} is below the baseline minimum {$this->baselineValue}",
                    $tenantValue,
                )],
            ];
        }

        return [$tenantValue, []];
    }

    /**
     * @return array{0: int, 1: list<Violation>}
     */
    private function applyIntMax(string $path, mixed $tenantValue): array
    {
        if (!is_int($tenantValue)) {
            return [$this->baselineValue, [Violation::invalidType($path, 'int', $tenantValue)]];
        }

        if ($tenantValue > $this->baselineValue) {
            return [
                $this->baselineValue,
                [new Violation(
                    $path,
                    Violation::INT_TOO_LARGE,
                    "value {$tenantValue} exceeds the baseline maximum {$this->baselineValue}",
                    $tenantValue,
                )],
            ];
        }

        // A smaller maximum (including 0) is a legitimate tightening.
        return [$tenantValue, []];
    }

    /**
     * @return array{0: list<string>, 1: list<Violation>}
     */
    private function applyWhitelist(string $path, mixed $tenantValue): array
    {
        if (!is_array($tenantValue) || array_is_list($tenantValue) === false) {
            return [$this->baselineValue, [Violation::invalidType($path, 'list', $tenantValue)]];
        }

        $violations = [];
        foreach ($tenantValue as $entry) {
            if (!is_string($entry)) {
                $violations[] = Violation::invalidType($path . '[]', 'string', $entry);
                continue;
            }
            if (!in_array($entry, $this->universe, true)) {
                $violations[] = new Violation(
                    $path,
                    Violation::UNKNOWN_VALUE,
                    "value '{$entry}' is outside the allowed universe",
                    $entry,
                );
                continue;
            }
            if (!in_array($entry, $this->baselineValue, true)) {
                // Adding an entry the baseline disabled is a loosening.
                $violations[] = new Violation(
                    $path,
                    Violation::WHITELIST_ADDITION,
                    "value '{$entry}' is not enabled by the baseline and cannot be added",
                    $entry,
                );
            }
        }

        if ($violations !== []) {
            return [$this->baselineValue, $violations];
        }

        // Intersection, written by hand: the tenant may only keep a subset.
        // An empty result means "feature disabled", which is a valid tightening.
        $kept = [];
        foreach ($this->baselineValue as $baselineEntry) {
            if (in_array($baselineEntry, $tenantValue, true)) {
                $kept[] = $baselineEntry;
            }
        }

        return [$kept, []];
    }

    /**
     * @return array{0: list<string>, 1: list<Violation>}
     */
    private function applyRequireSet(string $path, mixed $tenantValue): array
    {
        if (!is_array($tenantValue) || array_is_list($tenantValue) === false) {
            return [$this->baselineValue, [Violation::invalidType($path, 'list', $tenantValue)]];
        }

        $violations = [];
        foreach ($tenantValue as $entry) {
            if (!is_string($entry)) {
                $violations[] = Violation::invalidType($path . '[]', 'string', $entry);
            }
        }

        if ($violations !== []) {
            return [$this->baselineValue, $violations];
        }

        // Union by hand: every baseline-required value survives unconditionally.
        $effective = [];
        foreach ($this->baselineValue as $required) {
            if (!in_array($required, $effective, true)) {
                $effective[] = $required;
            }
        }
        foreach ($tenantValue as $added) {
            if (!in_array($added, $effective, true)) {
                $effective[] = $added;
            }
        }

        // A tenant that omits required values simply gets them back - that is
        // the baseline doing its job, not a violation. Only genuinely malformed
        // lists reach the violation branch above.
        return [$effective, []];
    }

    /**
     * @return list<string>
     */
    private static function stringList(array $values, string $what): array
    {
        if (array_is_list($values) === false) {
            throw new \InvalidArgumentException("{$what} must be a list");
        }
        $deduplicated = [];
        foreach ($values as $value) {
            if (!is_string($value)) {
                throw new \InvalidArgumentException("{$what} entries must be strings");
            }
            if (!in_array($value, $deduplicated, true)) {
                $deduplicated[] = $value;
            }
        }
        return $deduplicated;
    }

    public static function isValidType(string $type): bool
    {
        return in_array($type, self::TYPES, true);
    }
}
