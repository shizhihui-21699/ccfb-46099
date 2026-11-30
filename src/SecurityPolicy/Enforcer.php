<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Runtime enforcement against an EffectivePolicy.
 *
 * Every check reads mustGet(): a rule missing from the effective policy throws
 * MissingRuleException instead of defaulting to "allowed". The effective
 * policy is always complete (the merger fills every schema path), so this
 * exception can only fire on a programming/deployment bug - and it fails shut.
 */
final class Enforcer
{
    public function __construct(
        private readonly EffectivePolicy $policy,
    ) {
    }

    /**
     * Can this tenant create an external link with the given properties?
     */
    public function canCreateExternalLink(
        ?bool $withPassword,
        ?int $expiryDays,
        ?string $scope,
    ): Decision {
        if ($this->policy->mustGet('external_link.password_required') === true && $withPassword !== true) {
            return Decision::deny('external links must be protected by a password');
        }

        $maxDays = $this->policy->mustGet('external_link.max_expiry_days');
        if (is_int($expiryDays) && $expiryDays > $maxDays) {
            return Decision::deny("link expiry {$expiryDays}d exceeds maximum {$maxDays}d");
        }

        if ($scope !== null) {
            $allowedScopes = $this->policy->mustGet('external_link.allowed_scopes');
            if (!in_array($scope, $allowedScopes, true)) {
                return Decision::deny("link scope '{$scope}' is not in the effective whitelist");
            }
        }

        return Decision::allow();
    }

    public function canUploadAnonymously(): Decision
    {
        if ($this->policy->mustGet('upload.anonymous_upload_allowed') === true) {
            return Decision::allow('tenant explicitly permits anonymous upload');
        }
        return Decision::deny('anonymous upload is disabled');
    }

    public function canUploadFileType(string $extension): Decision
    {
        $allowed = $this->policy->mustGet('upload.allowed_file_types');
        if (in_array($extension, $allowed, true)) {
            return Decision::allow();
        }
        return Decision::deny("file type '{$extension}' is not in the effective whitelist");
    }

    public function passwordCompliant(string $password): Decision
    {
        $minLength = $this->policy->mustGet('password_policy.min_length');
        $length = function_exists('mb_strlen') ? mb_strlen($password, '8bit') : strlen($password);
        if ($length < $minLength) {
            return Decision::deny("password length {$length} is below minimum {$minLength}");
        }

        $required = $this->policy->mustGet('password_policy.required_character_classes');
        $checks = [
            'lower' => preg_match('/[a-z]/', $password) === 1,
            'upper' => preg_match('/[A-Z]/', $password) === 1,
            'digit' => preg_match('/[0-9]/', $password) === 1,
            'symbol' => preg_match('/[^a-zA-Z0-9]/', $password) === 1,
        ];
        foreach ($required as $class) {
            if (!($checks[$class] ?? false)) {
                return Decision::deny("password is missing required character class '{$class}'");
            }
        }

        return Decision::allow();
    }

    public function sessionIdleAllowed(int $idleMinutes): Decision
    {
        $max = $this->policy->mustGet('session.max_idle_minutes');
        if ($idleMinutes > $max) {
            return Decision::deny("idle time {$idleMinutes}m exceeds maximum {$max}m");
        }
        return Decision::allow();
    }

    public function deviceCountAllowed(int $registeredDevices): Decision
    {
        $max = $this->policy->mustGet('device.max_registered_devices');
        if ($registeredDevices > $max) {
            return Decision::deny("device count {$registeredDevices} exceeds maximum {$max}");
        }
        return Decision::allow();
    }
}
