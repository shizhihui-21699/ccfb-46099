<?php

declare(strict_types=1);

/**
 * Minimal PSR-4 style autoloader so the module runs without Composer.
 * Maps SecurityPolicy\* to src/SecurityPolicy/*.php relative to this file.
 */

spl_autoload_register(static function (string $class): void {
    $prefix = 'SecurityPolicy\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . '/src/SecurityPolicy/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require $path;
    }
});
