<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Support;

use Gumslone\Vulns\Data\PackageData;

/**
 * Resolves Common Platform Enumeration (CPE) identifiers for packages.
 * Supports both CPE 2.2 and CPE 2.3 (structured binding) formats.
 *
 * CPE 2.3 FS: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
 * CPE 2.2 URI: cpe:/a:vendor:product:version
 */
class CpeResolver
{
    /**
     * Attempt to build a CPE 2.3 string for a package.
     * Returns null if not enough information is available.
     */
    public function resolveCpe23(PackageData $pkg): ?string
    {
        $vendor = $this->normaliseVendor($pkg);
        $product = $this->normaliseProduct($pkg->name);
        // A constraint ("^1.6.0") is not a version a CPE can carry: any
        // version. "0" is a version (a bare truthiness test made it "*").
        $version = $this->hasVersion($pkg) ? self::escape23($this->normaliseVersion($pkg->version)) : '*';

        if (! $vendor || ! $product) {
            return null;
        }

        return implode(':', [
            'cpe', '2.3', 'a',
            $vendor, $product, $version,
            '*', '*', '*', '*', '*', '*', '*',
        ]);
    }

    /**
     * Build the legacy CPE 2.2 URI format.
     */
    public function resolveCpe22(PackageData $pkg): ?string
    {
        $vendor = $this->normaliseVendor($pkg);
        $product = $this->normaliseProduct($pkg->name);
        $version = $this->hasVersion($pkg) ? self::encode22($this->normaliseVersion($pkg->version)) : '';

        if (! $vendor || ! $product) {
            return null;
        }

        return "cpe:/a:{$vendor}:{$product}".($version !== '' ? ":{$version}" : '');
    }

    /** @phpstan-assert-if-true !null $pkg->version */
    private function hasVersion(PackageData $pkg): bool
    {
        return $pkg->version !== null
            && trim($pkg->version) !== ''
            && ! VersionSet::isRange($pkg->version)
            && $this->normaliseVersion($pkg->version) !== '';
    }

    /**
     * A value for a CPE 2.3 formatted string (NISTIR 7695 §6.2): letters,
     * digits, "_", "." and "-" stand as they are; every other printable
     * character is quoted with a backslash — "1:2.0" (a Debian epoch) is
     * "1\:2.0", whose ":" would otherwise open a new field and shift every
     * later one; "1.0+build" is "1.0\+build". A literal "*" or "?" is quoted
     * too, so it is not read as a wildcard. Whitespace and non-ASCII, which
     * a CPE value cannot hold at all, become "_".
     */
    public static function escape23(string $value): string
    {
        return (string) preg_replace_callback(
            '/[^A-Za-z0-9._\-]/',
            fn (array $m): string => preg_match('/^[\x21-\x7e]$/', $m[0]) ? '\\'.$m[0] : '_',
            $value,
        );
    }

    /**
     * A value for a CPE 2.2 URI (NISTIR 7695 §6.1): letters, digits, "_",
     * "." and "-" stand as they are, every other character is
     * percent-encoded — "1:2.0" is "1%3a2.0".
     */
    private static function encode22(string $value): string
    {
        return (string) preg_replace_callback(
            '/[^A-Za-z0-9._\-]/',
            fn (array $m): string => '%'.bin2hex($m[0]),
            $value,
        );
    }

    /**
     * Determine vendor from package namespace or known mappings.
     */
    private function normaliseVendor(PackageData $pkg): string
    {
        // Namespace is the best source of vendor info
        if ($pkg->namespace) {
            return $this->sanitise($this->vendorFromNamespace($pkg->namespace));
        }

        // For composer, the vendor is the first part of name
        if ($pkg->ecosystem === 'composer' && str_contains($pkg->name, '/')) {
            return $this->sanitise(explode('/', $pkg->name)[0]);
        }

        // For npm scoped packages @scope/name
        if ($pkg->ecosystem === 'npm' && str_starts_with($pkg->name, '@')) {
            $scope = explode('/', ltrim($pkg->name, '@'))[0];

            return $this->sanitise($scope);
        }

        // Fallback: use the short product name as vendor
        return $this->sanitise(explode('/', $pkg->name)[0] ?? $pkg->name);
    }

    /**
     * Turn a package namespace into a plausible CPE vendor.
     *
     * For VCS-host-style namespaces (Go modules, e.g. "github.com/gin-gonic"),
     * the NVD vendor is the repo OWNER after the host — "gin-gonic", not the
     * host string "github.com_gin-gonic" which matches no NVD record. Other
     * namespaces (composer vendor, npm scope, Maven groupId) pass through.
     */
    private function vendorFromNamespace(string $namespace): string
    {
        $segments = explode('/', $namespace);

        // First segment is a hostname (contains a dot) with an owner after it.
        if (count($segments) > 1 && str_contains($segments[0], '.')) {
            return $segments[1];
        }

        return $namespace;
    }

    private function normaliseProduct(string $name): string
    {
        // Strip namespace/scope prefix
        $parts = explode('/', $name);
        $name = end($parts);
        // Maven "group:artifact" → artifact
        if (str_contains($name, ':')) {
            $name = substr($name, strrpos($name, ':') + 1);
        }
        // Strip npm @ scope
        $name = ltrim($name, '@');

        return $this->sanitise($name);
    }

    private function normaliseVersion(string $version): string
    {
        return Version::normalize($version);
    }

    /**
     * Sanitise a CPE component: lowercase and replace non-alphanumeric with
     * underscore. Leading/trailing underscores are trimmed so an npm scope
     * like "@alloc" yields "alloc", not "_alloc" (internal underscores such
     * as in "linux_kernel" are preserved).
     */
    private function sanitise(string $value): string
    {
        return trim((string) preg_replace('/[^a-z0-9._\-]/', '_', strtolower($value)), '_');
    }

    /**
     * Validate a CPE 2.3 string.
     */
    public function isValidCpe23(string $cpe): bool
    {
        // A field is unquoted characters and backslash-quoted ones ("1\:2.0").
        return (bool) preg_match(
            '/^cpe:2\.3:[aho\*\-](?::(?:[a-z0-9\-\.\_\*\+?]|\\\\[\x21-\x7e])+){10}$/i',
            $cpe
        );
    }

    /**
     * Parse a CPE 2.3 string into components.
     *
     * @return array{part:string, vendor:string, product:string, version:string, ...}
     */
    public function parse23(string $cpe): array
    {
        $keys = ['cpe', 'spec', 'part', 'vendor', 'product', 'version', 'update', 'edition', 'language', 'sw_edition', 'target_sw', 'target_hw', 'other'];
        $parts = self::split23($cpe);
        $result = [];
        foreach ($keys as $i => $key) {
            $result[$key] = $parts[$i] ?? '*';
        }

        return $result;
    }

    /**
     * The fields of a CPE 2.3 formatted string, split at the UNQUOTED colons
     * only — "1\:2.0" stays one version field. Values keep their quoting.
     *
     * @return string[]
     */
    public static function split23(string $cpe): array
    {
        $fields = [];
        $field = '';
        $length = strlen($cpe);
        for ($i = 0; $i < $length; $i++) {
            $char = $cpe[$i];
            if ($char === '\\' && $i + 1 < $length) {
                $field .= $char.$cpe[++$i];
            } elseif ($char === ':') {
                $fields[] = $field;
                $field = '';
            } else {
                $field .= $char;
            }
        }
        $fields[] = $field;

        return $fields;
    }
}
