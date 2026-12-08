<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Export;

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Support\VersionRange;

/**
 * A record as an OSV-schema document (https://ossf.github.io/osv-schema/) —
 * the interchange format osv-scanner, deps.dev and most SCA tools read.
 */
final class OsvExporter
{
    /** OSV range types (schema: GIT needs a repo). */
    private const RANGE_TYPES = ['SEMVER', 'ECOSYSTEM', 'GIT'];

    /** OSV event kinds. */
    private const EVENT_KINDS = ['introduced', 'fixed', 'last_affected', 'limit'];

    /** Library / purl ecosystem spellings => OSV ecosystem names (and OSV's own names, lower-cased). */
    private const ECOSYSTEMS = [
        'composer' => 'Packagist', 'packagist' => 'Packagist', 'npm' => 'npm',
        'pip' => 'PyPI', 'pypi' => 'PyPI', 'maven' => 'Maven', 'gradle' => 'Maven',
        'nuget' => 'NuGet', 'go' => 'Go', 'golang' => 'Go', 'cargo' => 'crates.io',
        'crates.io' => 'crates.io', 'gem' => 'RubyGems', 'rubygems' => 'RubyGems',
        'pub' => 'Pub', 'hex' => 'Hex', 'swift' => 'SwiftURL', 'swifturl' => 'SwiftURL',
        'conan' => 'ConanCenter', 'conancenter' => 'ConanCenter',
    ];

    /**
     * @param  PackageData|null  $package  the package the record was found for: its
     *                                     ranges get `package: {ecosystem, name}`
     * @return array<string, mixed>
     */
    public static function export(VulnerabilityData $vuln, ?PackageData $package = null): array
    {
        $severity = [];
        foreach ([4 => 'CVSS_V4', 3 => 'CVSS_V3', 2 => 'CVSS_V2'] as $version => $type) {
            // OSV's severity score IS the vector; a representative one inferred
            // for a bare score is not the source's statement and stays out.
            $vector = $vuln->reported("cvss_v{$version}_vector");
            if (is_string($vector) && $vector !== '') {
                $severity[] = ['type' => $type, 'score' => $vector];
            }
        }

        // Only OSV-shaped ranges ({type, events}) survive as ranges;
        // constraint strings have no lossless OSV form and travel in
        // database_specific.
        $constraints = array_values(array_filter(array_map(
            fn ($r) => is_array($r) ? ($r['range'] ?? null) : (is_string($r) ? $r : null),
            $vuln->affectedRanges,
        ), fn ($c) => is_string($c) && $c !== ''));

        return array_filter([
            'schema_version' => '1.6.0',
            'id' => $vuln->vulnId,
            'aliases' => $vuln->aliases,
            'modified' => ($vuln->sourceModifiedAt ?? $vuln->sourcePublishedAt)?->format('Y-m-d\TH:i:s\Z') ?? gmdate('Y-m-d\TH:i:s\Z'),
            'published' => $vuln->sourcePublishedAt?->format('Y-m-d\TH:i:s\Z'),
            'withdrawn' => $vuln->isWithdrawn ? ($vuln->sourceModifiedAt?->format('Y-m-d\TH:i:s\Z') ?? gmdate('Y-m-d\TH:i:s\Z')) : null,
            'summary' => $vuln->summary,
            'details' => $vuln->details,
            'severity' => $severity,
            'affected' => self::affected($vuln, $package),
            'references' => array_values(array_filter(array_map(function ($ref) {
                $url = is_array($ref) ? ($ref['url'] ?? '') : (string) $ref;
                $type = strtoupper((string) (is_array($ref) ? ($ref['type'] ?? '') : ''));

                return $url === '' ? null : [
                    'type' => in_array($type, ['ADVISORY', 'ARTICLE', 'DETECTION', 'DISCUSSION', 'REPORT', 'FIX', 'INTRODUCED', 'PACKAGE', 'EVIDENCE', 'WEB'], true) ? $type : 'WEB',
                    'url' => $url,
                ];
            }, $vuln->references))),
            'database_specific' => array_filter([
                'source' => $vuln->source,
                'severity' => $vuln->severity->value,
                'cwe_ids' => $vuln->cwes,
                'fixed_versions' => $vuln->fixedVersions,
                'version_constraints' => $constraints,
                'epss' => $vuln->epssScore,
                'known_exploited' => $vuln->isKnownExploited ?: null,
            ], fn ($v) => $v !== null && $v !== []),
        ], fn ($v) => $v !== null && $v !== []);
    }

    /**
     * One `affected` entry per package: a multi-package advisory's timelines
     * must not blend (pkg-a is not vulnerable up to pkg-b's fix). Ranges are
     * grouped by their product tag; an entry gets `package` when both its
     * name and ecosystem are known — from $package for the package's own
     * (or untagged) ranges, else from the record's single ecosystem for OSV
     * timelines. A product whose ecosystem is unknown keeps its own entry
     * with the name in database_specific, still apart from the others.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function affected(VulnerabilityData $vuln, ?PackageData $package): array
    {
        /** @var array<string, array{product: ?string, ranges: array<int, array<string, mixed>>, constraints: string[], unreadable: array<int, mixed>}> $groups */
        $groups = [];
        foreach ($vuln->affectedRanges as $range) {
            $product = is_array($range) && is_string($range['product'] ?? null) && trim($range['product']) !== ''
                ? trim($range['product'])
                : null;
            $key = $product === null ? '' : 'p:'.strtolower($product);
            $groups[$key] ??= ['product' => $product, 'ranges' => [], 'constraints' => [], 'unreadable' => []];

            if (is_array($range) && ! isset($range['range']) && isset($range['events'])) {
                $osv = self::osvRange($range);
                if ($osv !== null) {
                    $groups[$key]['ranges'][] = $osv;
                } else {
                    // Kept, not dropped: an unreadable timeline is still a
                    // statement that the package is affected.
                    $groups[$key]['unreadable'][] = array_diff_key($range, ['product' => true, 'source' => true]);
                }
            } else {
                $constraint = is_array($range) ? ($range['range'] ?? null) : $range;
                if (is_string($constraint) && trim($constraint) !== '') {
                    $groups[$key]['constraints'][] = $constraint;
                }
            }
        }

        $own = $package === null ? [] : VersionRange::relevantTo(
            array_values(array_filter($vuln->affectedRanges, fn ($r) => is_array($r) && isset($r['product']))),
            $package->name,
            $package->ecosystem,
        );
        $ownProducts = [];
        foreach ($own as $range) {
            if (is_array($range) && is_string($range['product'] ?? null)) {
                $ownProducts[strtolower(trim($range['product']))] = true;
            }
        }
        $packageEcosystem = $package === null ? null : self::osvEcosystem($package->ecosystem, false);

        $ecosystems = array_values(array_unique(array_filter(array_map(
            fn ($e) => is_string($e) ? self::osvEcosystem($e, $vuln->source === 'osv') : null,
            $vuln->affectedEcosystems,
        ))));
        $recordEcosystem = count($ecosystems) === 1 ? $ecosystems[0] : null;

        $affected = [];
        foreach ($groups as $group) {
            $product = $group['product'];
            $pkg = null;
            if ($package !== null && $packageEcosystem !== null
                && ($product === null || isset($ownProducts[strtolower($product)]))) {
                $pkg = ['ecosystem' => $packageEcosystem, 'name' => $package->name];
            } elseif ($product !== null && $recordEcosystem !== null && $group['ranges'] !== []) {
                // An OSV timeline's tag is the feed's own package name.
                $pkg = ['ecosystem' => $recordEcosystem, 'name' => $product];
            }

            $databaseSpecific = array_filter([
                'product' => $pkg === null ? $product : null,
                'version_constraints' => $group['constraints'],
                'ranges' => $group['unreadable'],
            ], fn ($v) => $v !== null && $v !== []);

            // Nothing to say about an unnamed package beyond constraint
            // strings: those stay in the top-level database_specific only.
            if ($pkg === null && $product === null && $group['ranges'] === [] && $group['unreadable'] === []) {
                continue;
            }

            $affected[] = array_filter([
                'package' => $pkg,
                'ranges' => $group['ranges'],
                'database_specific' => $databaseSpecific,
            ], fn ($v) => $v !== null && $v !== []);
        }

        return $affected;
    }

    /**
     * A range in the OSV schema's shape — `type`, `events` (and `repo` for
     * GIT) only — or null when it has none.
     *
     * @param  array<string, mixed>  $range
     * @return array<string, mixed>|null
     */
    private static function osvRange(array $range): ?array
    {
        $type = strtoupper((string) ($range['type'] ?? ''));
        if (! in_array($type, self::RANGE_TYPES, true) || ! is_array($range['events'])) {
            return null;
        }
        if ($type === 'GIT' && (! is_string($range['repo'] ?? null) || $range['repo'] === '')) {
            return null;
        }

        $events = [];
        foreach ($range['events'] as $event) {
            if (! is_array($event)) {
                continue;
            }
            foreach (self::EVENT_KINDS as $kind) {
                if (isset($event[$kind]) && is_scalar($event[$kind]) && (string) $event[$kind] !== '') {
                    $events[] = [$kind => (string) $event[$kind]];
                }
            }
        }
        // A timeline that never opens affects nothing in OSV's reading.
        if (! in_array('introduced', array_map(fn (array $e) => array_key_first($e), $events), true)) {
            return null;
        }

        return array_filter([
            'type' => $type,
            'repo' => $type === 'GIT' ? $range['repo'] : null,
            'events' => $events,
            'database_specific' => is_array($range['database_specific'] ?? null) && $range['database_specific'] !== [] ? $range['database_specific'] : null,
        ], fn ($v) => $v !== null);
    }

    /** OSV's name for an ecosystem; an unknown one only when $trusted (the OSV feed's own name). */
    private static function osvEcosystem(string $ecosystem, bool $trusted): ?string
    {
        $ecosystem = trim($ecosystem);
        if ($ecosystem === '') {
            return null;
        }

        return self::ECOSYSTEMS[strtolower($ecosystem)] ?? ($trusted ? $ecosystem : null);
    }
}
