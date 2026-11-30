<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Loads and validates a baseline definition file (JSON -> Baseline).
 *
 * A malformed baseline is a deployment-time error and aborts startup. The
 * tenant-facing input path never trusts a document the way this loader trusts
 * the baseline file: the baseline is platform-controlled, tenant JSON is not.
 */
final class BaselineLoader
{
    public function loadFromFile(string $path): Baseline
    {
        if (!is_file($path)) {
            throw new \InvalidArgumentException("baseline file not found: {$path}");
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new \RuntimeException("cannot read baseline file: {$path}");
        }

        try {
            $document = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \InvalidArgumentException("baseline file is not valid JSON: " . $e->getMessage(), 0, $e);
        }

        if (!is_array($document) || array_is_list($document)) {
            throw new \InvalidArgumentException('baseline document must be a JSON object');
        }

        $version = $document['version'] ?? null;
        if (!is_string($version) || $version === '') {
            throw new \InvalidArgumentException("baseline 'version' must be a non-empty string");
        }

        $schemaDefinition = $document['schema'] ?? null;
        if (!is_array($schemaDefinition) || array_is_list($schemaDefinition)) {
            throw new \InvalidArgumentException("baseline 'schema' must be a JSON object");
        }

        return new Baseline($version, $this->parseGroup($schemaDefinition));
    }

    /**
     * @param array<string, mixed> $definition
     * @return array<string, Rule|array<string, mixed>>
     */
    private function parseGroup(array $definition): array
    {
        $schema = [];
        foreach ($definition as $key => $node) {
            if (!is_string($key) || $key === '') {
                throw new \InvalidArgumentException('baseline schema keys must be non-empty strings');
            }
            $schema[$key] = $this->parseNode($node, $key);
        }
        return $schema;
    }

    private function parseNode(mixed $node, string $path): Rule|array
    {
        if (!is_array($node) || array_is_list($node)) {
            throw new \InvalidArgumentException("baseline node '{$path}' must be an object");
        }

        if (isset($node['rules']) && is_array($node['rules']) && !array_is_list($node['rules'])) {
            // Nested group.
            return $this->parseGroup($node['rules']);
        }

        return $this->parseRule($node, $path);
    }

    private function parseRule(array $node, string $path): Rule
    {
        $type = $node['type'] ?? null;
        if (!is_string($type) || !Rule::isValidType($type)) {
            throw new \InvalidArgumentException("rule '{$path}' has an invalid or missing type");
        }

        if (!array_key_exists('baseline', $node)) {
            throw new \InvalidArgumentException("rule '{$path}' is missing its baseline value");
        }
        $baselineValue = $node['baseline'];

        return match ($type) {
            Rule::TYPE_BOOL => $this->buildBool($path, $baselineValue, $node),
            Rule::TYPE_INT_MIN => $this->buildIntMin($path, $baselineValue),
            Rule::TYPE_INT_MAX => $this->buildIntMax($path, $baselineValue),
            Rule::TYPE_WHITELIST => $this->buildWhitelist($path, $baselineValue, $node),
            Rule::TYPE_REQUIRE_SET => $this->buildRequireSet($path, $baselineValue),
        };
    }

    private function buildBool(string $path, mixed $baseline, array $node): Rule
    {
        if (!is_bool($baseline)) {
            throw new \InvalidArgumentException("bool rule '{$path}' baseline must be true or false");
        }
        // "restriction" (default): true is the secure state.
        // "permission": true grants something, so false is the secure state.
        $sense = $node['sense'] ?? 'restriction';
        if ($sense !== 'restriction' && $sense !== 'permission') {
            throw new \InvalidArgumentException(
                "bool rule '{$path}' sense must be 'restriction' or 'permission'",
            );
        }
        return Rule::bool($baseline, $sense === 'restriction');
    }

    private function buildIntMin(string $path, mixed $baseline): Rule
    {
        if (!is_int($baseline)) {
            throw new \InvalidArgumentException("int_min rule '{$path}' baseline must be an integer");
        }
        return Rule::intMin($baseline);
    }

    private function buildIntMax(string $path, mixed $baseline): Rule
    {
        if (!is_int($baseline)) {
            throw new \InvalidArgumentException("int_max rule '{$path}' baseline must be an integer");
        }
        return Rule::intMax($baseline);
    }

    private function buildWhitelist(string $path, mixed $baseline, array $node): Rule
    {
        $universe = $node['universe'] ?? null;
        if (!is_array($universe) || !array_is_list($universe)) {
            throw new \InvalidArgumentException("whitelist rule '{$path}' needs a list 'universe'");
        }
        if (!is_array($baseline) || !array_is_list($baseline)) {
            throw new \InvalidArgumentException("whitelist rule '{$path}' baseline must be a list");
        }

        try {
            $rule = Rule::whitelist($baseline, $universe);
        } catch (\InvalidArgumentException $e) {
            throw new \InvalidArgumentException("whitelist rule '{$path}': " . $e->getMessage(), 0, $e);
        }

        // Baseline itself must be a subset of the universe.
        foreach ($rule->baselineValue as $value) {
            if (!in_array($value, $rule->universe, true)) {
                throw new \InvalidArgumentException(
                    "whitelist rule '{$path}' baseline value '{$value}' is outside its universe",
                );
            }
        }
        return $rule;
    }

    private function buildRequireSet(string $path, mixed $baseline): Rule
    {
        if (!is_array($baseline) || !array_is_list($baseline)) {
            throw new \InvalidArgumentException("require_set rule '{$path}' baseline must be a list");
        }
        try {
            return Rule::requireSet($baseline);
        } catch (\InvalidArgumentException $e) {
            throw new \InvalidArgumentException("require_set rule '{$path}': " . $e->getMessage(), 0, $e);
        }
    }
}
