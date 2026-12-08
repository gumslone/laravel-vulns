<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Support;

/**
 * The single home for version-string normalization. Four call sites used to
 * carry their own copies and disagreed on details (two stripped only a
 * lowercase "v" prefix), so a "V1.2" release compared differently depending on
 * which code path touched it.
 */
final class Version
{
    /** Strip whitespace and a leading "v"/"V" prefix. */
    public static function normalize(string $version): string
    {
        return ltrim(trim($version), 'vV');
    }

    /**
     * Normalize, and return null unless the result is a pure dotted-numeric
     * version (1, 1.2, 1.2.3.4) — the only shape PHP's version_compare orders
     * reliably. Qualifiers (RELEASE, rc1), Debian epochs (1:x) and hashes
     * return null so callers can stay fail-safe instead of mis-comparing.
     */
    public static function comparable(string $version): ?string
    {
        $version = self::normalize($version);

        return preg_match('/^\d+(\.\d+)*$/', $version) ? $version : null;
    }

    /**
     * version_compare on two comparable() versions with the shorter side
     * zero-padded, so 1.0 equals 1.0.0 (unpadded, PHP orders 1.0 BELOW
     * 1.0.0 — which would put a vulnerable "1.0" outside ">= 1.0.0").
     */
    public static function compare(string $a, string $b): int
    {
        $pa = explode('.', $a);
        $pb = explode('.', $b);
        $length = max(count($pa), count($pb));

        return version_compare(
            implode('.', array_pad($pa, $length, '0')),
            implode('.', array_pad($pb, $length, '0')),
        );
    }

    /**
     * Pre-release tags and their conventional rank (Composer, PEP 440, Maven),
     * lowest first. Anything else after a dash ("-1" is a Debian/Maven
     * REVISION, above the release; composer's "-p1" is a patch) is left
     * unordered.
     *
     * The rank alone does not order two tags: semver (npm, Cargo, Go, NuGet)
     * compares them as ASCII strings, so "dev" sorts ABOVE "alpha" there and
     * below it in Composer / PEP 440. Two tags are ordered only when the rank
     * and the string comparison agree (see order()); "pre"/"preview" share
     * rc's rank because PEP 440 reads them as rc.
     */
    private const PRE_RELEASE_RANK = [
        'dev' => 0, 'nightly' => 0, 'canary' => 0,
        'a' => 1, 'alpha' => 1,
        'b' => 2, 'beta' => 2,
        'm' => 3, 'milestone' => 3,
        'rc' => 5, 'cr' => 5, 'pre' => 5, 'preview' => 5,
        'snapshot' => 6,
    ];

    /**
     * Order two versions, or null when it can't be done SAFELY — the answer
     * VersionRange turns into "can't tell" rather than "not affected".
     *
     * Orderable: dotted-numeric cores (zero-padded, so 1.0 = 1.0.0), an
     * optional dash pre-release made of known tags and numbers
     * (1.0.0-rc.1 < 1.0.0, 2.0-beta9 < 2.0-beta10 < 2.0), semver build
     * metadata (ignored) and Maven's release markers (5.3.0.RELEASE = 5.3.0).
     * Not orderable: epochs (1:2.0), "~", PEP 440 suffixes (1.0rc1,
     * 1.0.post1), letter releases (1.1.1k), revisions (1.0-1), hashes,
     * Debian/Ubuntu repacks that look like build metadata (2.9.13+dfsg-1).
     * Null too for two tags the ecosystems order differently (dev vs alpha)
     * and for two DIFFERENT build metadata on the same version (semver calls
     * 1.0+a and 1.0+b equal; dpkg orders them).
     */
    public static function order(string $a, string $b): ?int
    {
        $pa = self::parts($a);
        $pb = self::parts($b);
        if ($pa === null || $pb === null) {
            return null;
        }

        $core = self::compare($pa[0], $pb[0]);
        if ($core !== 0) {
            return $core;
        }

        $tags = self::orderTags($pa[1], $pb[1]);
        if ($tags !== 0) {
            return $tags;
        }

        // Equal but for build metadata: semver ignores it, dpkg orders it
        // (2.9.13+dfsg < 2.9.13+dfsg1) — only one side carrying any is safe.
        return $pa[2] !== '' && $pb[2] !== '' && strcasecmp($pa[2], $pb[2]) !== 0 ? null : 0;
    }

    /**
     * @param  array<int, int|array{0: string, 1: string}>  $a  pre-release tokens
     * @param  array<int, int|array{0: string, 1: string}>  $b
     */
    private static function orderTags(array $a, array $b): ?int
    {
        // A release outranks its pre-releases.
        if ($a === [] || $b === []) {
            return ($a === [] ? 1 : 0) <=> ($b === [] ? 1 : 0);
        }

        foreach ($a as $i => $token) {
            if (! isset($b[$i])) {
                return 1; // rc.1.1 > rc.1
            }
            $other = $b[$i];
            if (is_int($token) || is_int($other)) {
                $cmp = match (true) {
                    is_int($token) && is_int($other) => $token <=> $other,
                    is_int($token) => -1, // numeric identifiers rank below tags (semver §11)
                    default => 1,
                };
            } else {
                // [lower-case tag, as written]: the conventional rank and
                // semver's case-sensitive ASCII compare must agree.
                $rank = self::PRE_RELEASE_RANK[$token[0]] <=> self::PRE_RELEASE_RANK[$other[0]];
                $ascii = strcmp($token[1], $other[1]) <=> 0;
                if ($rank !== $ascii) {
                    return null; // "dev" vs "alpha", "rc" vs "cr", "RC" vs "beta"
                }
                $cmp = $rank;
            }
            if ($cmp !== 0) {
                return $cmp;
            }
        }

        return count($a) <=> count($b);
    }

    /** Whether order() can place this version at all. */
    public static function isOrderable(string $version): bool
    {
        return self::parts($version) !== null;
    }

    /**
     * @return array{0: string, 1: array<int, int|array{0: string, 1: string}>, 2: string}|null [dotted-numeric core, pre-release tokens, build metadata]
     */
    private static function parts(string $version): ?array
    {
        $version = self::normalize($version);

        // Semver build metadata — but a Debian/Ubuntu version spells its
        // repacks the same way ("2.9.13+dfsg-1ubuntu0.3", "1.2+really1.1"),
        // and dpkg orders what semver would strip: those are not orderable.
        $build = '';
        if (preg_match('/^(.*?)\+([0-9A-Za-z.-]+)$/', $version, $b)) {
            if (str_contains($b[2], '-') || preg_match('/dfsg|repack|really|ubuntu|nmu|^deb\d|^ds(\d|\.|$)/i', $b[2])) {
                return null;
            }
            [$version, $build] = [$b[1], $b[2]];
        }
        $version = (string) preg_replace('/[.-](release|final|ga)$/i', '', $version);      // Maven release markers

        if (! preg_match('/^(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?$/', $version, $m)) {
            return null;
        }
        if (! isset($m[2])) {
            return [$m[1], [], $build];
        }

        // "beta9" → beta, 9 — so beta9 < beta10, which a string compare gets wrong.
        preg_match_all('/[A-Za-z]+|\d+/', $m[2], $found);
        $tokens = [];
        foreach ($found[0] as $token) {
            if (ctype_digit($token)) {
                $tokens[] = (int) $token;
            } elseif (isset(self::PRE_RELEASE_RANK[strtolower($token)])) {
                $tokens[] = [strtolower($token), $token];
            } else {
                return null; // an unknown qualifier — never guess its place
            }
        }

        // A leading number is a revision (1.0-1), which sorts ABOVE the
        // release in dpkg/rpm/Maven and below it in semver: not orderable.
        return $tokens === [] || is_int($tokens[0]) ? null : [$m[1], $tokens, $build];
    }
}
