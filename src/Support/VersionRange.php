<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Support;

/**
 * Decides whether a concrete package version falls inside a vulnerability's
 * affected range(s).
 *
 * Several sources (GitHub Security Advisories, EUVD, CVE-Search) return every
 * advisory for a package name without checking the installed version, leaving
 * the version filtering to us. This parses the constraint strings they attach
 * (npm/composer style: ">= 4.0.0, < 4.17.21", "< 1.2.3", "= 1.0.0") so a
 * fully-patched package is not flagged for a fixed CVE.
 *
 * It is deliberately conservative: when the version is unknown or a constraint
 * can't be parsed, it returns null ("can't tell") so the caller keeps the
 * advisory rather than risk a false negative.
 */
final class VersionRange
{
    /**
     * The version to upgrade to: the lowest published fix at or above the
     * current version, preferring one on the same major line (a patch
     * release over a major bump). The lowest fix when the current version
     * can't be compared; null when none is comparable or the current
     * version is already past every fix.
     *
     * @param  string[]  $fixedVersions
     */
    public static function recommendedFix(?string $version, array $fixedVersions): ?string
    {
        // A list, not a map: PHP would turn a key like '5' into an int.
        $candidates = [];
        foreach ($fixedVersions as $fixed) {
            $bare = self::stripEcosystem((string) $fixed); // "Packagist:1.8.0" → "1.8.0"
            $comparable = Version::comparable($bare);
            if ($comparable !== null) {
                $candidates[] = [$comparable, $bare];
            }
        }
        if ($candidates === []) {
            return null;
        }
        usort($candidates, fn (array $a, array $b) => self::compare($a[0], $b[0]));

        $current = $version === null ? null : Version::comparable($version);
        if ($current === null) {
            return $candidates[0][1];
        }

        $major = explode('.', $current)[0];
        foreach ($candidates as [$comparable, $original]) {
            if (self::compare($comparable, $current) >= 0 && explode('.', $comparable)[0] === $major) {
                return $original;
            }
        }
        foreach ($candidates as [$comparable, $original]) {
            if (self::compare($comparable, $current) >= 0) {
                return $original;
            }
        }

        return null;
    }

    private static function compare(string $a, string $b): int
    {
        return Version::compare($a, $b);
    }

    /**
     * The ranges that speak about ONE package, out of an advisory's whole
     * list. Multi-product advisories (NVD configurations, EUVD product
     * lists) tag each range with a `product`; another product's "< 9.0.0"
     * says nothing about this package, and must neither flag nor clear it.
     *
     * Untagged ranges always count. When ranges are tagged but none names
     * this package, the result is [] — "can't tell", which isVulnerable()
     * answers with null.
     *
     * When a tagged range names this package EXACTLY (exactProduct()), the
     * fuzzy sameProduct() matches OF THE SAME VENDOR no longer count: a
     * sibling product of the same record — NVD lists boost:boost 1.33 /
     * 1.34 next to boost:boost_regex_library "*" for CVE-2008-0171 — would
     * otherwise decide about "boost" and flag every Boost version. Fuzzy
     * matches of other vendors stay ("vercel:next.js" is not displaced by
     * an unrelated "other:next").
     *
     * @param  array<int, array<string, mixed>|string>  $ranges
     * @return array<int, array<string, mixed>|string>
     */
    public static function relevantTo(array $ranges, string $packageName, ?string $ecosystem = null): array
    {
        $keys = self::relevantKeys($ranges, $packageName, $ecosystem);
        if ($keys === null) {
            return $ranges;
        }

        return array_values(array_intersect_key($ranges, $keys));
    }

    /**
     * The keys of relevantTo()'s ranges (null: nothing is tagged, all count)
     * — key sets, not in_array() on arrays, which is quadratic over the
     * thousands of ranges a kernel CVE carries.
     *
     * @param  array<int|string, array<string, mixed>|string>  $ranges
     * @return array<int|string, true>|null
     */
    private static function relevantKeys(array $ranges, string $packageName, ?string $ecosystem): ?array
    {
        $tagged = array_filter($ranges, fn ($r) => is_array($r) && is_string($r['product'] ?? null) && trim($r['product']) !== '');
        if ($tagged === []) {
            return null;
        }

        $own = array_filter($tagged, fn (array $r) => self::sameProduct($r['product'], $packageName));
        // A range bound to another language runtime (CPE target_sw "ruby"
        // for a PyPI package) is another product that shares the name.
        $own = array_filter($own, fn (array $r) => ! self::forOtherPlatform($r, $ecosystem));

        $exactVendors = [];
        foreach ($own as $r) {
            if (self::exactProduct($r['product'], $packageName)) {
                $exactVendors[self::productVendor($r['product'])] = true;
            }
        }
        if ($exactVendors !== []) {
            $own = array_filter($own, fn (array $r) => self::exactProduct($r['product'], $packageName)
                || ! isset($exactVendors[self::productVendor($r['product'])]));
        }

        $keys = array_fill_keys(array_keys(array_diff_key($ranges, $tagged)), true);

        return $keys + array_fill_keys(array_keys($own), true);
    }

    /** Everything before the last name segment, lower-case ("Boost:Boost_Regex" → "boost"; "next" → ""). */
    private static function productVendor(string $product): string
    {
        return preg_match('#^(.*)[/:]#', strtolower(trim($product)), $m) ? trim($m[1]) : '';
    }

    /**
     * Language runtimes a CPE `target_sw` may name, per package ecosystem.
     * Only these platforms are judged: "wordpress" or "jenkins" say where a
     * plugin runs, not which language registry the package lives in.
     */
    private const PLATFORM_LANGUAGES = [
        'npm' => ['node.js', 'nodejs', 'node'],
        'pip' => ['python'], 'pypi' => ['python'],
        'gem' => ['ruby'], 'rubygems' => ['ruby'],
        'composer' => ['php'], 'packagist' => ['php'],
        'maven' => ['java'],
        'nuget' => ['.net', '.net_framework', '.net_core', 'dotnet', 'asp.net'],
        'cargo' => ['rust'], 'crates.io' => ['rust'],
        'go' => ['go', 'golang'], 'golang' => ['go', 'golang'],
        'hex' => ['elixir', 'erlang'],
        'pub' => ['dart', 'flutter'],
        'cran' => ['r'],
        'cpan' => ['perl'],
    ];

    /** Whether a range is bound (CPE target_sw) to a language other than the ecosystem's. */
    private static function forOtherPlatform(mixed $range, ?string $ecosystem): bool
    {
        $platform = is_array($range) && is_string($range['platform'] ?? null) ? strtolower(trim($range['platform'])) : '';
        $own = self::PLATFORM_LANGUAGES[strtolower(trim((string) $ecosystem))] ?? null;
        if ($platform === '' || $own === null) {
            return false;
        }

        return in_array($platform, array_merge(...array_values(self::PLATFORM_LANGUAGES)), true)
            && ! in_array($platform, $own, true);
    }

    /**
     * Whether every range that names this package is bound to another
     * language's runtime — the record is about a same-named library of
     * another ecosystem (Ruby msgpack, not PyPI msgpack), so the package is
     * provably not affected. False whenever anything speaks for the package
     * itself: an untagged range, or a tagged one with no foreign platform.
     *
     * @param  array<int, array<string, mixed>|string>  $ranges
     */
    public static function onlyOtherPlatforms(array $ranges, string $packageName, ?string $ecosystem): bool
    {
        if ((self::PLATFORM_LANGUAGES[strtolower(trim((string) $ecosystem))] ?? null) === null) {
            return false;
        }

        $own = [];
        foreach ($ranges as $range) {
            if (! is_array($range) || ! is_string($range['product'] ?? null) || trim($range['product']) === '') {
                return false; // untagged: a package-scoped statement about this package
            }
            if (self::sameProduct($range['product'], $packageName)) {
                $own[] = $range;
            }
        }

        return $own !== [] && array_filter($own, fn (array $r) => ! self::forOtherPlatform($r, $ecosystem)) === [];
    }

    /**
     * This package's own fix versions out of an advisory's pooled list. OSV
     * lists every package of an advisory with its own timeline; the fixes
     * of a sibling ("vite-plus" 2.14.0 next to "vite" 5.4.21) must not be
     * offered as this package's upgrade. A fix is dropped only when the
     * record itself attributes it to another package and not to this one;
     * fixes no range mentions (another source's) are kept.
     *
     * @param  array<int, string>  $fixedVersions
     * @param  array<int, array<string, mixed>|string>  $ranges
     * @return array<int, string>
     */
    public static function fixedVersionsFor(array $fixedVersions, array $ranges, string $packageName, ?string $ecosystem = null): array
    {
        $keys = self::relevantKeys($ranges, $packageName, $ecosystem);
        $own = $keys === null ? $ranges : array_intersect_key($ranges, $keys);
        $fixesIn = function (array $list): array {
            $fixes = [];
            foreach ($list as $range) {
                if (! is_array($range)) {
                    continue;
                }
                if (is_scalar($range['fixed'] ?? null)) {
                    $fixes[] = (string) $range['fixed'];
                }
                foreach ((array) ($range['events'] ?? []) as $event) {
                    if (is_array($event) && is_scalar($event['fixed'] ?? null)) {
                        $fixes[] = (string) $event['fixed'];
                    }
                }
            }

            return $fixes;
        };

        $ownFixes = $fixesIn($own);
        $otherFixes = $fixesIn(array_diff_key($ranges, $own));
        if ($otherFixes === []) {
            return array_values($fixedVersions);
        }

        return array_values(array_filter($fixedVersions, function ($entry) use ($ownFixes, $otherFixes): bool {
            $bare = self::stripEcosystem((string) $entry);

            return ! in_array($bare, $otherFixes, true) || in_array($bare, $ownFixes, true);
        }));
    }

    /**
     * Whether an advisory's product label names exactly this package: the
     * same last name segment, case- and separator-insensitive
     * ("boost:boost" = "boost", "tiny_file_manager" = "tinyfilemanager",
     * but "boost:boost_regex_library" ≠ "boost").
     */
    public static function exactProduct(string $product, string $packageName): bool
    {
        $a = self::productToken($product);
        $b = self::productToken($packageName);
        $squashed = fn (string $value): string => str_replace(['-', '.'], '', $value);

        return $a !== '' && $b !== '' && $squashed($a) === $squashed($b);
    }

    /**
     * Last name segment, lower-case, separators unified to "-"
     * ("Boost:Boost_Regex" → "boost-regex"). A "+" stays: "vite+" and
     * "c++" are other names than "vite" and "c".
     */
    private static function productToken(string $value): string
    {
        $value = strtolower(trim($value));
        $value = preg_replace('#^.*[/:]#', '', $value) ?? $value;

        return trim((string) preg_replace('/[^a-z0-9.+]+/', '-', $value), '-');
    }

    /**
     * Whether an advisory's product label and a package name denote the same
     * thing: compared on the last name segment ("vendor:product", "group:
     * artifact", "vendor/name" → the tail), case- and separator-insensitive,
     * one containing the other on a word boundary ("log4j" ~ "log4j-core",
     * but "express" ≁ "expressvpn", "vite" ≁ "vite+"), or equal once separators are dropped
     * ("tiny_file_manager" ~ "tinyfilemanager").
     */
    public static function sameProduct(string $product, string $packageName): bool
    {
        $a = self::productToken($product);
        $b = self::productToken($packageName);
        if ($a === '' || $b === '') {
            return false;
        }

        $within = fn (string $needle, string $haystack): bool => (bool) preg_match(
            '/(?<![a-z0-9+])'.preg_quote($needle, '/').'(?![a-z0-9+])/', $haystack,
        );
        // The same name spelled with and without separators: the CPE
        // "tiny_file_manager" and the package "tinyfilemanager".
        $squashed = fn (string $value): string => str_replace(['-', '.'], '', $value);

        return $within($a, $b) || $within($b, $a) || $squashed($a) === $squashed($b);
    }

    /**
     * The version may itself be a constraint — "^1.6.0" from a manifest
     * without a lock file, "1.x" typed into a search (see VersionSet). Then
     * the question is whether ANY version it allows is affected: true as soon
     * as it overlaps an affected range, false only when every range is
     * readable and none of them shares a version with it.
     *
     * @param  array<int, array<string, mixed>|string>  $ranges  affectedRanges entries
     * @return bool|null true = in an affected range; false = provably outside EVERY range; null = undeterminable (any range unreadable and none matched)
     */
    public static function isVulnerable(?string $version, array $ranges): ?bool
    {
        if ($version === null || trim($version) === '' || $ranges === []) {
            return null;
        }

        $version = self::normalise($version);
        if (! Version::isOrderable($version) && ($installed = VersionSet::parse($version)) !== null) {
            return self::overlapsAny($installed, $ranges);
        }

        $sawParseable = false;
        $sawUndeterminable = false;

        foreach ($ranges as $range) {
            // OSV-shaped entry: {type, events: [{introduced}, {fixed}, …]}.
            if (is_array($range) && ! isset($range['range']) && is_array($range['events'] ?? null)) {
                if (strtoupper((string) ($range['type'] ?? '')) === 'GIT') {
                    continue; // commits, not versions — says nothing in version space
                }
                $result = self::withinEvents($version, $range['events']);
                if ($result === true) {
                    return true;
                }
                $result === null ? $sawUndeterminable = true : $sawParseable = true;

                continue;
            }
            $constraint = is_array($range)
                ? (is_string($range['range'] ?? null) ? $range['range'] : null)
                : (is_string($range) ? $range : null);

            if ($constraint === null || trim($constraint) === '') {
                // An entry we can't read (OSV event lists, a constraint that
                // didn't parse upstream) may be the one that covers this
                // version — it must not be outvoted by the ranges that don't.
                $sawUndeterminable = true;

                continue;
            }

            $result = self::satisfies($version, $constraint);
            if ($result === null) {
                // Not the plain comparator grammar — but perhaps one of the
                // others ranges are written in: "5.5.*", "^5.5", "~5.5.0",
                // "5.5.0 - 5.5.20", "5.4.x || 5.5.x", "[5.5,5.6)".
                $set = VersionSet::parse($constraint, allowBare: false);
                $result = $set !== null ? VersionSet::contains($set, $version) : null;
            }
            if ($result === null) {
                $sawUndeterminable = true;

                continue;
            }

            $sawParseable = true;
            if ($result === true) {
                return true; // inside an affected range
            }
        }

        // "Not affected" only when EVERY range was readable and none matched.
        return $sawParseable && ! $sawUndeterminable ? false : null;
    }

    /**
     * isVulnerable() for an installed version that is a set of versions:
     * does it share a version with any affected range?
     *
     * @param  array<int, array{0: string|null, 1: bool, 2: string|null, 3: bool}>  $installed
     * @param  array<int, array<string, mixed>|string>  $ranges
     */
    private static function overlapsAny(array $installed, array $ranges): ?bool
    {
        $sawParseable = false;
        $sawUndeterminable = false;

        foreach ($ranges as $range) {
            if (is_array($range) && ! isset($range['range']) && is_array($range['events'] ?? null)) {
                if (strtoupper((string) ($range['type'] ?? '')) === 'GIT') {
                    continue;
                }
                $affected = VersionSet::fromEvents($range['events']);
            } else {
                $constraint = is_array($range)
                    ? (is_string($range['range'] ?? null) ? $range['range'] : null)
                    : (is_string($range) ? $range : null);
                // A bare "5.5" in an advisory is the source's to define — the
                // exact path refuses it too (isVulnerable()).
                $affected = $constraint === null || trim($constraint) === '' ? null : VersionSet::parse($constraint, allowBare: false);
            }

            $result = $affected === null ? null : VersionSet::overlaps($installed, $affected);
            if ($result === true) {
                return true;
            }
            $result === null ? $sawUndeterminable = true : $sawParseable = true;
        }

        return $sawParseable && ! $sawUndeterminable ? false : null;
    }

    /**
     * OSV event timeline: affected from each `introduced` until the next
     * `fixed` / `limit` (exclusive) or `last_affected` (inclusive) — read by
     * VersionSet::fromEvents(), so the exact and the constraint path agree.
     * Null when any event's version can't be ordered against ours.
     *
     * @param  array<int, mixed>  $events
     */
    private static function withinEvents(string $version, array $events): ?bool
    {
        if (! Version::isOrderable($version)) {
            return null;
        }
        $affected = VersionSet::fromEvents($events);

        return $affected === null ? null : VersionSet::contains($affected, $version);
    }

    /**
     * Whether $version satisfies every comma-separated clause of a constraint
     * (clauses are AND-ed, as in npm/GitHub ranges). Null if any clause is
     * unparseable — or if the constraint has "|" / "||" alternatives, which
     * only VersionSet reads: AND-ing their clauses would fail a version that
     * one alternative admits.
     */
    private static function satisfies(string $version, string $constraint): ?bool
    {
        // "*" — every version (NVD's unbounded CPE match).
        if (trim($constraint) === '*') {
            return true;
        }
        if (str_contains($constraint, '|')) {
            return null;
        }

        $clauses = array_filter(array_map('trim', explode(',', $constraint)), fn (string $c) => $c !== '');
        if ($clauses === []) {
            return null;
        }

        foreach ($clauses as $clause) {
            if (! preg_match('/^(>=|=>|<=|=<|===|==|=|>|<)\s*(.+)$/', $clause, $m)) {
                return null;
            }
            $operator = ['=>' => '>=', '=<' => '<=', '===' => '=', '==' => '='][$m[1]] ?? $m[1];
            $bound = self::normalise($m[2]);

            // Equality needs no ordering, so letter-suffixed release tags
            // ("1.1.0a") and other unorderable versions still decide —
            // EUVD's old records enumerate affected releases exactly this way.
            if ($operator === '=') {
                $equal = self::equals($version, $bound);
                if ($equal !== true) {
                    return $equal; // null: can't tell; false: one clause fails → the AND fails
                }

                continue;
            }

            // version_compare misorders anything that isn't a clean
            // dotted-numeric version — Debian epochs "1:1.5" or "1.1.1k"
            // sort BELOW a bare number, which would make ">= 1.1.1" wrongly
            // fail and clear a genuinely vulnerable package (a false negative
            // — the dangerous direction). Version::order() only orders what
            // every ecosystem agrees on; otherwise stay fail-safe.
            $cmp = Version::order($version, $bound);
            if ($cmp === null) {
                return null;
            }

            $ok = match ($operator) {
                '>=' => $cmp >= 0,
                '>' => $cmp > 0,
                '<=' => $cmp <= 0,
                default => $cmp < 0, // '<' — the clause regex admits nothing else
            };

            if ($ok === false) {
                return false; // one clause fails → the AND fails
            }
        }

        return true;
    }

    /**
     * Whether two versions are the same release: true / false only when that
     * is provable — both orderable, the same string, or both a plain
     * release with at most one trailing letter ("1.1.0a" ≠ "1.1.0b" ≠
     * "1.1.0"). Anything else (a bound that is itself a range, "1.0.0rc1"
     * vs "1.0rc1", "2.0.0beta2" vs "2.0.0-beta2") is null.
     */
    private static function equals(string $version, string $bound): ?bool
    {
        $order = Version::order($version, $bound);
        if ($order !== null) {
            return $order === 0;
        }
        if (strcasecmp($version, $bound) === 0) {
            return true;
        }

        $letterRelease = '/^(\d+(?:\.\d+)*)([a-z]?)$/i';
        if (preg_match($letterRelease, $version, $a) && preg_match($letterRelease, $bound, $b)) {
            return self::compare($a[1], $b[1]) === 0 && strcasecmp($a[2], $b[2]) === 0;
        }

        return null;
    }

    /**
     * Whether the installed version sits at or above EVERY published fix — the
     * package is past all known fixes, so a finding still claiming it's
     * affected is a false positive (typically from a source that matched by
     * name without a version range). Fixes accumulate within a release line, so
     * being past all of them means safe.
     *
     * Requires at least one comparable fix; an unorderable version or fix makes
     * it undeterminable (false), staying fail-safe. Fix entries may carry an
     * ecosystem prefix ("Packagist:1.8.0") which is stripped.
     *
     * @param  array<int, string>  $fixedVersions
     */
    public static function isPastAllFixes(?string $version, array $fixedVersions): bool
    {
        if ($version === null) {
            return false;
        }
        if (! Version::isOrderable($version)) {
            // A constraint is past the fixes when its lowest allowed version
            // is: every version it admits lies at or above that.
            $set = VersionSet::parse(self::normalise($version));
            $lowest = $set !== null ? VersionSet::lowest($set) : null;
            if ($lowest === null) {
                return false;
            }
            $version = $lowest;
        }

        $fixes = [];
        foreach ($fixedVersions as $entry) {
            if (trim((string) $entry) === '') {
                continue;
            }
            $fix = self::stripEcosystem((string) $entry);
            if (! Version::isOrderable($fix)) {
                return false; // an unorderable fix (1:2.0, 2.0.post1) may lie above installed
            }
            $fixes[] = $fix;
        }
        if ($fixes === []) {
            return false; // no fix data — can't conclude
        }

        foreach ($fixes as $fix) {
            $order = Version::order($fix, $version);
            if ($order === null || $order > 0) {
                return false; // a fix lies (or may lie) above installed → not yet past it
            }
        }

        return true;
    }

    /** "Packagist:1.8.0" → "1.8.0"; bare versions pass through. */
    private static function stripEcosystem(string $entry): string
    {
        // A numeric prefix is a Debian/RPM epoch ("1:0.9"), part of the version.
        return preg_match('/^[A-Za-z][^:]*:(.+)$/', $entry, $m) ? $m[1] : $entry;
    }

    private static function normalise(string $version): string
    {
        return Version::normalize($version);
    }
}
