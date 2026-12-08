<?php

declare(strict_types=1);

namespace Gumslone\Vulns;

use Gumslone\Vulns\Contracts\Source;
use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Enrichment\ThreatEnricher;
use Gumslone\Vulns\Sources\AbstractSource;
use Gumslone\Vulns\Support\VersionRange;
use Gumslone\Vulns\Support\VersionSet;

/**
 * Queries every enabled source and merges the answers.
 *
 * Sources disagree in useful ways — one has ranges, another a CVSS vector, a
 * third only knows the GHSA id — so results are merged by canonical id (CVE
 * when known, else the primary id) with aliases pooled and the richest field
 * kept. A source that throws is recorded in errors() rather than aborting the
 * search: an unreachable feed means "possibly under-reported", not "clean".
 */
class VulnSearch
{
    /**
     * Default trust order when sources disagree about the same advisory.
     * Curated ecosystem feeds first (they know package-level ranges), the
     * CPE-driven aggregators last (they map coarsest).
     */
    public const DEFAULT_PRIORITY = [
        'osv', 'github', 'nvd', 'mitre', 'redhat', 'oss_index',
        'vulncheck', 'snyk', 'euvd', 'shodan_cvedb', 'vulnerability_lookup', 'cve_search',
    ];

    /** @var array<string, string> source name => error message from the last search */
    private array $errors = [];

    /** @var array<string, true> sources that failed outright in the last search (a warning does not count) */
    private array $down = [];

    /** @var array<array-key, array{queried: string[], skipped: string[], failed: string[]}> per package key */
    private array $coverage = [];

    /** @var string[] */
    private readonly array $priority;

    /**
     * The source payload checksums behind each merged record, so a merged
     * record's rawDataChecksum covers every part however the merges nest.
     *
     * @var \WeakMap<VulnerabilityData, string[]>|null
     */
    private ?\WeakMap $checksumParts = null;

    /**
     * @param  iterable<Source>  $sources
     * @param  string[]|null  $priority  trust order for merging; null = DEFAULT_PRIORITY
     * @param  bool  $preferLatest  let the most recently modified record win the merge
     */
    public function __construct(
        private readonly iterable $sources,
        ?array $priority = null,
        private readonly bool $preferLatest = false,
        private readonly ?ThreatEnricher $enricher = null,
        private readonly bool $filterByVersion = true,
        private readonly ?\Closure $listener = null,
        /** @var array{sources: string[], max: int}|null null = off */
        private readonly ?array $completeAliases = null,
        /** @var array{sources: string[], max: int}|null null = off */
        private readonly ?array $completeRanges = null,
    ) {
        $this->priority = array_values(array_map('strtolower', $priority ?? self::DEFAULT_PRIORITY));
    }

    /**
     * A copy restricted to the named sources — the library equivalent of
     * `--source=nvd,osv`. Names are the sources' own `name()` values
     * ('osv', 'nvd', 'github', 'cve_search', 'euvd', 'snyk', 'oss_index',
     * 'redhat', 'shodan_cvedb', 'mitre', 'vulncheck').
     *
     * An unknown name throws rather than quietly searching a smaller set:
     * a typo that silently narrows the search would read as "nothing found".
     *
     * @param  string|string[]  $names
     */
    public function only(string|array $names): self
    {
        $wanted = array_map('strtolower', (array) $names);
        $known = array_map(fn (Source $s) => $s->name(), $this->all());

        if ($unknown = array_diff($wanted, $known)) {
            throw new \InvalidArgumentException(sprintf(
                'Unknown vulnerability source(s): %s. Available: %s.',
                implode(', ', $unknown),
                implode(', ', $known),
            ));
        }

        return new self(array_values(array_filter(
            $this->all(),
            fn (Source $s) => in_array($s->name(), $wanted, true),
        )), $this->priority, $this->preferLatest, $this->enricher, $this->filterByVersion, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy with the named sources removed — e.g. skip a feed that needs
     * credentials you don't have, or one that is rate-limiting you.
     *
     * @param  string|string[]  $names
     */
    public function except(string|array $names): self
    {
        $unwanted = array_map('strtolower', (array) $names);

        return new self(array_values(array_filter(
            $this->all(),
            fn (Source $s) => ! in_array($s->name(), $unwanted, true),
        )), $this->priority, $this->preferLatest, $this->enricher, $this->filterByVersion, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy with a different trust order for merging. When several sources
     * describe the same advisory, the earliest-listed source's record becomes
     * the merge base — its score, severity, and summary win; the rest only
     * fill gaps. Sources not listed rank after all listed ones.
     *
     * @param  string|string[]  $names
     */
    public function prioritize(string|array $names): self
    {
        return new self($this->sources, (array) $names, $this->preferLatest, $this->enricher, $this->filterByVersion, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy where the most recently modified record wins the merge instead
     * of the highest-priority source — so a CVSS rescore or rewritten
     * description reaches the result no matter which feed published it first.
     * Records without a modification date fall back to priority order.
     */
    public function preferLatest(bool $prefer = true): self
    {
        return new self($this->sources, $this->priority, $prefer, $this->enricher, $this->filterByVersion, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy with a (different) threat enricher, or null to disable
     * EPSS / KEV stamping for this instance.
     */
    public function withEnricher(?ThreatEnricher $enricher): self
    {
        return new self($this->sources, $this->priority, $this->preferLatest, $enricher, $this->filterByVersion, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy that keeps (or drops) advisories the package's version provably
     * escapes. On by default: several feeds answer by package NAME alone
     * (GitHub, CVE-Search, Shodan), so without it a fully patched package is
     * flagged for every advisory its name ever had. Only a provable miss is
     * dropped — a range that can't be read or ordered keeps the advisory.
     */
    public function filterByVersion(bool $filter = true): self
    {
        return new self($this->sources, $this->priority, $this->preferLatest, $this->enricher, $filter, $this->listener, $this->completeAliases, $this->completeRanges);
    }

    /**
     * A copy that reports what happens to a listener: Events\SourceFailed for
     * every source that threw or answered partially, Events\SearchCompleted
     * (with the SearchReport) after each batch. The Laravel provider wires
     * this to the event dispatcher; a listener's own exception never breaks
     * a search.
     *
     * @param  callable(object): void|null  $listener
     */
    public function listen(?callable $listener): self
    {
        return new self(
            $this->sources, $this->priority, $this->preferLatest, $this->enricher, $this->filterByVersion,
            $listener === null ? null : $listener(...), $this->completeAliases, $this->completeRanges,
        );
    }

    /**
     * A copy that completes the ids of CVE-only records: a CVE reported by
     * NVD or CVE-Search comes without its GHSA / PYSEC / GO- aliases, and
     * when no alias-carrying feed (OSV, GitHub) answered the package search
     * — a pkg:github/… purl OSV can't map — those ids never arrive. After
     * the merge, every CVE record with no aliases is looked up ONCE by id
     * on the named sources and the answers merged in (aliases, and any gaps
     * they fill). Lookups are cached per id, so the cost is one request per
     * NEW CVE per source; $max bounds a single search.
     *
     * Off by default (an extra outbound request per new CVE); `false` turns
     * it off on a copy that had it.
     *
     * @param  string[]|bool  $sources  source names to ask, in order — true = ['osv', 'github']
     */
    public function completeAliases(array|bool $sources = true, int $max = 50): self
    {
        $setting = match (true) {
            $sources === false => null,
            $sources === true => ['sources' => ['osv', 'github'], 'max' => $max],
            default => ['sources' => array_values(array_map('strtolower', $sources)), 'max' => $max],
        };

        return new self(
            $this->sources, $this->priority, $this->preferLatest, $this->enricher, $this->filterByVersion,
            $this->listener, $setting, $this->completeRanges,
        );
    }

    /**
     * A copy that completes the version ranges of records that have none —
     * so the version filter can judge them. CVE-Search (and Shodan, GitHub
     * repository advisories) match by package NAME and hand back every CVE
     * the product ever had; a 2018 CVE whose record says `version: n/a`
     * cannot be cleared and would be reported against today's release. After
     * the merge, every such record for a versioned package is looked up ONCE
     * by id on the named sources (GitHub's advisory ranges, NVD's CPE
     * configurations) and only an answer that proves the version outside
     * every range drops it. Lookups are cached per id; $max bounds a search.
     *
     * The Laravel provider turns this on (config `vulns.complete_ranges`);
     * `false` turns it off on a copy that had it. NVD is throttled — without
     * NVD_API_KEY that is six seconds per lookup.
     *
     * @param  string[]|bool  $sources  source names to ask, in order — true = ['github', 'nvd']
     */
    public function completeRanges(array|bool $sources = true, int $max = 50): self
    {
        $setting = match (true) {
            $sources === false => null,
            $sources === true => ['sources' => ['github', 'nvd'], 'max' => $max],
            default => ['sources' => array_values(array_map('strtolower', $sources)), 'max' => $max],
        };

        return new self(
            $this->sources, $this->priority, $this->preferLatest, $this->enricher, $this->filterByVersion,
            $this->listener, $this->completeAliases, $setting,
        );
    }

    /**
     * @param  array<array-key, VulnerabilityData[]>  $results
     * @return array<array-key, VulnerabilityData[]>
     */
    private function completeIds(array $results): array
    {
        if ($this->completeAliases === null) {
            return $results;
        }

        $wanted = [];
        foreach ($results as $vulns) {
            foreach ($vulns as $vuln) {
                if ($vuln->aliases === [] && VulnerabilityData::isCveId($vuln->vulnId)) {
                    $wanted[$vuln->vulnId] = true;
                }
            }
        }

        $found = $this->lookupByIds(array_keys($wanted), $this->completeAliases, 'aliases', 'CVEs', 'alias lookup');

        // A completed id can link records the first merge had to keep apart:
        // NVD's bare CVE-1 now carries GHSA-x, which Snyk reported on its own.
        return $found === [] ? $results : array_map($this->merge(...), $this->fillFrom($results, $found));
    }

    /**
     * Records the version filter could not judge (no range, or none it can
     * read) are looked up by id on sources that know version ranges, then
     * judged again — see completeRanges().
     *
     * @param  PackageData[]  $packages
     * @param  array<array-key, VulnerabilityData[]>  $results
     * @return array<array-key, VulnerabilityData[]>
     */
    private function completeVersionRanges(array $packages, array $results): array
    {
        if ($this->completeRanges === null || ! $this->filterByVersion) {
            return $results;
        }

        $wanted = [];
        foreach ($results as $key => $vulns) {
            $package = $packages[$key] ?? null;
            if ($package === null || $package->version === null || trim($package->version) === '') {
                continue;
            }
            foreach ($vulns as $vuln) {
                if ($this->needsRangeLookup($package, $vuln)) {
                    $wanted[$vuln->vulnId] = true;
                }
            }
        }

        $found = $this->lookupByIds(array_keys($wanted), $this->completeRanges, 'ranges', 'advisories', 'range lookup');
        if ($found === []) {
            return $results;
        }

        foreach ($results as $key => $vulns) {
            $package = $packages[$key] ?? null;
            $vulns = array_map(function (VulnerabilityData $vuln) use ($package, $found): VulnerabilityData {
                $extras = $found[$vuln->vulnId] ?? [];
                // Judged on the record as the search left it, before the
                // lookup's ranges are pooled in by the fill below.
                if ($package !== null && $extras !== [] && $this->needsRangeLookup($package, $vuln)) {
                    $vuln = $this->withLookupRanges($package, $vuln, $extras);
                }
                foreach ($extras as $extra) {
                    $vuln = $this->mergeOrdered($vuln, $extra);
                }

                return $vuln;
            }, $vulns);
            // The lookup may have linked ids (GitHub's GHSA answer names the
            // CVE): records for one advisory become one before the judgement.
            $vulns = $this->merge($vulns);
            $results[$key] = $package === null ? $vulns : $this->affecting($package, $vulns);
        }

        return $results;
    }

    /**
     * The by-id lookup's answer replaces only the record's "fix unknown"
     * statements — open-ended ("affected from 1.0", "< unspecified") or
     * unreadable ranges about this package — never a bounded, readable
     * range another source gave: the lookup bounds what no one bounded, it
     * does not overrule a source that did ("< 2.5" from EUVD stands next to
     * NVD's "< 1.16.0"). A lookup that says nothing about this package
     * replaces nothing; its ranges are only pooled in.
     *
     * @param  VulnerabilityData[]  $extras  the lookup's answers for this id
     */
    private function withLookupRanges(PackageData $package, VulnerabilityData $vuln, array $extras): VulnerabilityData
    {
        $lookup = [];
        foreach ($extras as $extra) {
            $lookup = self::unionRanges($lookup, $extra->affectedRanges);
        }
        if ($lookup === [] || VersionRange::relevantTo($lookup, $package->name, $package->ecosystem) === []) {
            return $vuln;
        }

        $relevant = VersionRange::relevantTo($vuln->affectedRanges, $package->name, $package->ecosystem);
        $kept = array_values(array_filter($vuln->affectedRanges, fn ($range) => ! (
            (! self::isProductTagged($range) || in_array($range, $relevant, true))
            && self::isUnknownFix((string) $package->version, $range)
        )));

        // The lookup's payloads now shape the record: their checksums join
        // its own, so a consumer skipping unchanged checksums still stores
        // a range update that came from the lookup.
        $parts = $this->checksumPartsOf($vuln, ...$extras);
        $completed = VulnerabilityData::fromArray(
            ['affected_ranges' => self::unionRanges($kept, $lookup), 'raw_data_checksum' => VulnerabilityData::combinedChecksum(...$parts)]
            + $vuln->toArray(),
        );

        return $this->rememberChecksumParts($completed, $parts);
    }

    /**
     * The leaf payload checksums behind the given records (a merged record
     * stands for all of its parts), unique and sorted.
     *
     * @return string[]
     */
    private function checksumPartsOf(VulnerabilityData ...$records): array
    {
        $parts = [];
        foreach ($records as $record) {
            $own = $this->checksumParts[$record] ?? null;
            foreach ($own ?? [$record->rawDataChecksum] as $checksum) {
                if ($checksum !== null && $checksum !== '') {
                    $parts[$checksum] = true;
                }
            }
        }
        $parts = array_keys($parts);
        sort($parts);

        return array_map('strval', $parts);
    }

    /** @param  string[]  $parts */
    private function rememberChecksumParts(VulnerabilityData $record, array $parts): VulnerabilityData
    {
        if (count($parts) > 1) {
            $this->checksumParts ??= new \WeakMap;
            $this->checksumParts[$record] = $parts;
        }

        return $record;
    }

    /**
     * Worth a by-id lookup: nothing speaks about the package, or some range
     * that does is a "fix unknown" statement — open-ended ("affected from
     * 0.0.0", "lessThan: unspecified", a CNA's disclosure-time "no fix
     * known", which NVD's later analysis bounds as "< 1.16.0") or unreadable
     * — and no bounded, readable range already holds the version (then no
     * answer could clear it). Judged on the merged record's pooled ranges,
     * the same way withLookupRanges() replaces them.
     */
    private function needsRangeLookup(PackageData $package, VulnerabilityData $vuln): bool
    {
        $ranges = VersionRange::relevantTo($vuln->affectedRanges, $package->name, $package->ecosystem);
        if ($ranges === []) {
            return true;
        }

        $unknown = false;
        foreach ($ranges as $range) {
            if (self::isUnknownFix((string) $package->version, $range)) {
                $unknown = true;
            } elseif (VersionRange::isVulnerable($package->version, [$range]) === true) {
                return false;
            }
        }

        return $unknown;
    }

    /**
     * A range that cannot settle the question for this version: unreadable,
     * no version data at all (a product tag alone), or open-ended. An OSV
     * event list that reads is the feed's curated statement and counts as
     * bounded; a GIT range says nothing in version space and is left alone.
     */
    private static function isUnknownFix(string $version, mixed $range): bool
    {
        if (is_array($range) && ! isset($range['range']) && is_array($range['events'] ?? null)) {
            return strtoupper((string) ($range['type'] ?? '')) !== 'GIT'
                && VersionRange::isVulnerable($version, [$range]) === null;
        }
        $constraint = is_array($range) ? ($range['range'] ?? null) : $range;
        if (! is_string($constraint) || trim($constraint) === '') {
            return true;
        }

        return VersionRange::isVulnerable($version, [$range]) === null || self::isOpenEnded($constraint);
    }

    /** Whether a range is scoped to a named product (multi-product advisories). */
    private static function isProductTagged(mixed $range): bool
    {
        return is_array($range) && is_string($range['product'] ?? null) && trim($range['product']) !== '';
    }

    /**
     * No readable upper bound: ">= 1.0", "> 1.0", "*", or "0.0.0 to
     * unspecified" — "from here on, fix unknown". A "<" whose version can't
     * be read is no bound either; "^5.5" or "[5.5,5.6)" are bounded.
     */
    private static function isOpenEnded(string $constraint): bool
    {
        $set = VersionSet::parse($constraint, allowBare: false);
        if ($set !== null) {
            foreach ($set as $interval) {
                if ($interval[2] === null) {
                    return true;
                }
            }

            return false;
        }

        foreach (array_map('trim', explode(',', $constraint)) as $clause) {
            if (preg_match('/^[<=]=?\s*v?\d/i', $clause) === 1) {
                return false;
            }
        }

        return true;
    }

    /**
     * Ask the named sources about each id once; a failing feed lands in
     * errors() and is not asked again this search. The `max` cap is
     * reported under $errorKey so a capped search never reads as complete.
     *
     * @param  string[]  $ids
     * @param  array{sources: string[], max: int}  $setting
     * @return array<string, VulnerabilityData[]> id => answers
     */
    private function lookupByIds(array $ids, array $setting, string $errorKey, string $noun, string $what): array
    {
        $all = count($ids);
        $ids = array_slice($ids, 0, max(0, $setting['max']));
        if ($ids === []) {
            return [];
        }
        if ($all > count($ids)) {
            $this->errors[$errorKey] = sprintf('%d of %d %s left without %s (max %d per search)', $all - count($ids), $all, $noun, $what, count($ids));
        }

        // A source that has just failed outright is not asked again: with
        // patient retries behind it, a second round against a feed that is
        // down could hold the search for minutes more to no end.
        $sources = array_filter($this->all(), fn (Source $s) => $s->isEnabled()
            && in_array($s->name(), $setting['sources'], true)
            && ! isset($this->down[$s->name()]));
        $found = [];
        foreach ($sources as $source) {
            foreach ($ids as $id) {
                if ($source instanceof AbstractSource && ! $source->knowsId($id)) {
                    continue;
                }
                try {
                    if ($extra = $source->fetchById($id)) {
                        $found[$id][] = $extra;
                    }
                } catch (\Throwable $e) {
                    $this->errors[$source->name()] = ($this->errors[$source->name()] ?? '') === ''
                        ? "{$what}: {$e->getMessage()}"
                        : $this->errors[$source->name()];
                    $this->down[$source->name()] = true;
                    break; // a failing feed is not asked again this search
                }
            }
        }

        return $found;
    }

    /**
     * The original record stays the base — completion fills, never rewrites.
     *
     * @param  array<array-key, VulnerabilityData[]>  $results
     * @param  array<string, VulnerabilityData[]>  $found
     * @return array<array-key, VulnerabilityData[]>
     */
    private function fillFrom(array $results, array $found): array
    {
        return array_map(fn (array $vulns) => array_map(function (VulnerabilityData $vuln) use ($found): VulnerabilityData {
            foreach ($found[$vuln->vulnId] ?? [] as $extra) {
                $vuln = $this->mergeOrdered($vuln, $extra);
            }

            return $vuln;
        }, $vulns), $results);
    }

    private function emit(object $event): void
    {
        try {
            ($this->listener)?->__invoke($event);
        } catch (\Throwable) {
            // observers must not be able to fail a lookup
        }
    }

    /**
     * Names of every registered source, enabled or not — the vocabulary
     * only()/except() accept.
     *
     * @return string[]
     */
    public function availableSources(): array
    {
        return array_map(fn (Source $s) => $s->name(), $this->all());
    }

    /**
     * Names of the sources a search will actually ask: registered, enabled,
     * and not removed by only()/except().
     *
     * @return string[]
     */
    public function enabledSources(): array
    {
        return array_values(array_map(fn (Source $s) => $s->name(), array_filter($this->all(), fn (Source $s) => $s->isEnabled())));
    }

    /** @return Source[] every registered source, enabled or not */
    private function all(): array
    {
        return is_array($this->sources) ? $this->sources : iterator_to_array($this->sources);
    }

    /**
     * Every vulnerability affecting a package, from all enabled sources.
     *
     * @return VulnerabilityData[]
     */
    public function search(PackageData $package): array
    {
        return $this->searchBatch([$package])[0] ?? [];
    }

    /** Search by Package URL: `pkg:npm/lodash@4.17.20`. */
    public function searchPurl(string $purl): array
    {
        return $this->search(PackageData::fromPurl($purl));
    }

    /**
     * Search by CPE 2.3. The CPE-driven sources (NVD, CVE-Search, Shodan
     * CVEDB's cpe23 filter) use it directly; product-name sources (EUVD,
     * Red Hat) query the CPE's product, with the CPE's version applied to
     * their version filtering.
     */
    public function searchCpe(string $cpe23): array
    {
        return $this->search(PackageData::fromCpe($cpe23));
    }

    /**
     * Search by git commit — a bare sha or a forge commit URL. OSV resolves
     * commits directly against advisory git ranges; a URL additionally
     * yields forge coordinates (pkg:github/…@sha) for the other sources.
     */
    public function searchCommit(string $commitOrUrl): array
    {
        return $this->search(PackageData::fromCommit($commitOrUrl));
    }

    /**
     * One entry point for any identifier a user might paste: an advisory id
     * (CVE, GHSA, EUVD, or an OSV-family id like PYSEC-/RUSTSEC-/GO-/MAL-/RHSA-
     * → the single matching record), a purl, a CPE 2.3, a
     * git commit sha, or a forge commit URL. Unrecognisable input throws
     * rather than guessing — a wrong guess would read as "nothing found".
     *
     * @return VulnerabilityData[]
     */
    public function searchAny(string $query): array
    {
        $query = trim($query);

        if (VulnerabilityData::looksLikeAdvisoryId($query)) {
            $found = $this->fetchById(VulnerabilityData::normaliseId($query));

            return $found !== null ? [$found] : [];
        }
        if (str_starts_with($query, 'pkg:')) {
            return $this->searchPurl($query);
        }
        if (str_starts_with($query, 'cpe:2.3:')) {
            return $this->searchCpe($query);
        }
        if (preg_match('/^[0-9a-f]{7,64}$/i', $query)) {
            return $this->searchCommit($query);
        }
        if (preg_match('#^https?://#i', $query)) {
            return $this->searchUrl($query);
        }

        throw new \InvalidArgumentException(
            "Unrecognised query '{$query}'. Pass an advisory id (CVE, GHSA, EUVD, PYSEC, RUSTSEC, GO, MAL, RHSA, …), a purl (pkg:…), a CPE 2.3, a commit sha, or a package URL.",
        );
    }

    /**
     * Search by any package-ish URL — commit pages natively; download,
     * release, archive and registry URLs when gumslone/laravel-package-url
     * is installed (see PackageData::fromUrl).
     */
    public function searchUrl(string $url): array
    {
        return $this->search(PackageData::fromUrl($url));
    }

    /**
     * Batch search — sources use their bulk endpoints and request pooling
     * where they have them. Results keep the input array's keys.
     *
     * @param  PackageData[]  $packages
     * @return array<array-key, VulnerabilityData[]>
     */
    public function searchBatch(array $packages): array
    {
        $results = array_fill_keys(array_keys($packages), []);
        $this->errors = [];
        $this->down = [];
        $this->coverage = array_fill_keys(array_keys($packages), ['queried' => [], 'skipped' => [], 'failed' => []]);

        foreach ($this->sources as $source) {
            if (! $source->isEnabled()) {
                continue;
            }

            // Which packages this source can look up at all — an unmapped
            // ecosystem, a purl-less package on a purl-keyed feed — so an
            // empty answer can be told apart from "not covered". Inside the
            // try: supports() may consult a curated CPE catalog, and a
            // catalog outage is this source failing, not the search aborting.
            $applicable = array_keys($packages);
            if ($source instanceof AbstractSource) {
                $source->resetWarnings();
            }
            try {
                if ($source instanceof AbstractSource) {
                    $applicable = [];
                    foreach ($packages as $key => $package) {
                        if ($source->supports($package)) {
                            $applicable[] = $key;
                        } else {
                            $this->coverage[$key]['skipped'][] = $source->name();
                        }
                    }
                }

                foreach ($source->queryBatch($packages) as $key => $vulns) {
                    if (array_key_exists($key, $results)) {
                        $results[$key] = array_merge($results[$key], $this->affecting($packages[$key], $vulns));
                    }
                }

                // Partial trouble — one package's lookup failed or was cut
                // short while the rest stood: the results are kept, the gap
                // is reported, and those packages don't count as covered.
                $incomplete = [];
                if ($source instanceof AbstractSource && $source->warnings() !== []) {
                    $this->errors[$source->name()] = implode('; ', $source->warnings());
                    // A warning that names no package could concern any of
                    // them: none of the source's answers counts as complete.
                    $incomplete = $source->incompleteKeys() ?: $applicable;
                    $this->emit(new Events\SourceFailed($source->name(), $this->errors[$source->name()], partial: true));
                }
                foreach ($applicable as $key) {
                    $this->coverage[$key][in_array($key, $incomplete, true) ? 'failed' : 'queried'][] = $source->name();
                }
            } catch (\Throwable $e) {
                $this->errors[$source->name()] = $e->getMessage();
                $this->down[$source->name()] = true;
                $this->emit(new Events\SourceFailed($source->name(), $e->getMessage()));
                // Everything not already recorded as skipped failed — the
                // throw may have come from supports() part-way through.
                foreach (array_keys($packages) as $key) {
                    if (! in_array($source->name(), $this->coverage[$key]['skipped'], true)) {
                        $this->coverage[$key]['failed'][] = $source->name();
                    }
                }
            }
        }

        $results = $this->enrich($this->completeVersionRanges($packages, $this->completeIds(array_map($this->merge(...), $results))));
        if ($this->listener !== null) {
            $this->emit(new Events\SearchCompleted(new SearchReport($results, $this->errors, $this->coverage)));
        }

        return $results;
    }

    /**
     * The advisories that may affect the package's version: only a provable
     * "outside every range that speaks about this package" drops one.
     *
     * @param  VulnerabilityData[]  $vulns
     * @return VulnerabilityData[]
     */
    private function affecting(PackageData $package, array $vulns): array
    {
        if (! $this->filterByVersion) {
            return $vulns;
        }
        $versioned = $package->version !== null && trim($package->version) !== '';

        return array_values(array_filter($vulns, fn (VulnerabilityData $vuln) =>
            // Every range naming the package is bound to another language's
            // runtime (Ruby msgpack for a PyPI msgpack): another product,
            // whatever the version.
            ! VersionRange::onlyOtherPlatforms($vuln->affectedRanges, $package->name, $package->ecosystem)
            && (! $versioned || VersionRange::isVulnerable(
                $package->version,
                VersionRange::relevantTo($vuln->affectedRanges, $package->name, $package->ecosystem),
            ) !== false)));
    }

    /**
     * searchBatch() with its outcome attached: results, source failures and
     * per-package coverage in one immutable SearchReport that belongs to this
     * call — prefer it over errors()/coverage() wherever the instance is
     * shared (the container singleton under Octane or in a queue worker).
     *
     * @param  PackageData[]  $packages
     */
    public function report(array $packages): SearchReport
    {
        $results = $this->searchBatch($packages);

        return new SearchReport($results, $this->errors, $this->coverage);
    }

    /**
     * Stamp merged results with EPSS / KEV signals. Runs after the merge so
     * canonical CVE ids are settled; a failing feed leaves results
     * un-enriched and lands in errors() rather than aborting the search.
     *
     * @param  array<array-key, VulnerabilityData[]>  $results
     * @return array<array-key, VulnerabilityData[]>
     */
    private function enrich(array $results): array
    {
        if ($this->enricher === null) {
            return $results;
        }

        try {
            $results = $this->enricher->apply($results);
            $this->errors += $this->enricher->errors();
        } catch (\Throwable $e) {
            $this->errors['enrichment'] = $e->getMessage();
        }

        return $results;
    }

    /**
     * Look up one advisory by id (CVE, GHSA, …) across sources, richest
     * answer first. Returns null when no source knows it.
     */
    public function fetchById(string $vulnId): ?VulnerabilityData
    {
        // errors() reports the most recent operation only — without the reset
        // a stale failure from an earlier search would taint this lookup.
        $this->errors = [];
        $this->down = [];
        $this->coverage = [$vulnId => ['queried' => [], 'skipped' => [], 'failed' => []]];
        $found = [];

        foreach ($this->sources as $source) {
            if (! $source->isEnabled()) {
                continue;
            }

            // A CVE-only feed can't look a GHSA up (and would 400 on it):
            // that is "not covered", never an outage.
            if ($source instanceof AbstractSource && ! $source->knowsId($vulnId)) {
                $this->coverage[$vulnId]['skipped'][] = $source->name();

                continue;
            }

            try {
                if ($data = $source->fetchById($vulnId)) {
                    $found[] = $data;
                }
                $this->coverage[$vulnId]['queried'][] = $source->name();
            } catch (\Throwable $e) {
                $this->errors[$source->name()] = $e->getMessage();
                $this->coverage[$vulnId]['failed'][] = $source->name();
                $this->emit(new Events\SourceFailed($source->name(), $e->getMessage()));
            }
        }

        return $this->enrich([$this->merge($found)])[0][0] ?? null;
    }

    /**
     * The freshest merged record for one advisory id: every enabled source
     * asked, the most recently modified answer winning the merge — so a
     * rescore or rewritten description reaches you whichever feed published
     * it — then EPSS / KEV stamped. Null when no source knows the id; check
     * errors() before reading that as "gone", a feed may just be down.
     */
    public function latest(string $vulnId): ?VulnerabilityData
    {
        $vulnId = trim($vulnId);
        if (VulnerabilityData::isCveId($vulnId)) {
            $vulnId = strtoupper($vulnId);
        }

        $fresh = $this->preferLatest ? $this : $this->preferLatest();
        $found = $fresh->fetchById($vulnId);
        $this->errors = $fresh->errors();
        $this->coverage = $fresh->coverage();

        return $found;
    }

    /**
     * Re-query a stored advisory and classify what changed: ->current is
     * the fresh merged record, ->impact() whether triage should reopen.
     * Null when no source knows it any more.
     */
    public function refresh(VulnerabilityData $stored): ?VulnChange
    {
        return $this->latest($stored->canonicalId())?->changesSince($stored);
    }

    /**
     * Which sources actually looked at each package in the most recent
     * batch search: `queried` answered, `skipped` could not look the package
     * up at all (unmapped ecosystem, no purl/CPE/version, id-only feed),
     * `failed` threw. An empty result with nothing queried is "not covered",
     * not "clean" — surface it like errors().
     *
     * @return array<array-key, array{queried: string[], skipped: string[], failed: string[]}> keyed like the input
     */
    public function coverage(): array
    {
        return $this->coverage;
    }

    /**
     * Source failures from the most recent search. Non-empty means results
     * may be incomplete — surface it rather than reporting a clean bill.
     *
     * @return array<string, string> source name => error
     */
    public function errors(): array
    {
        return $this->errors;
    }

    /** The enabled sources this instance will actually query. */
    public function sources(): array
    {
        return array_values(array_filter($this->all(), fn (Source $s) => $s->isEnabled()));
    }

    /**
     * Merge records describing the same advisory, keeping the strongest
     * signal for each field.
     *
     * @param  VulnerabilityData[]  $vulns
     * @return VulnerabilityData[]
     */
    private function merge(array $vulns): array
    {
        // Records describe the same advisory when they share ANY id — not
        // only a CVE: OSV may know GHSA-x as an alias of CVE-1 while GitHub's
        // GHSA-x record has no CVE yet and Snyk only cites the GHSA. Group
        // transitively (union-find over ids + aliases), then merge a group.
        $parent = [];
        $find = function (string $id) use (&$parent, &$find): string {
            $parent[$id] ??= $id;

            return $parent[$id] === $id ? $id : $parent[$id] = $find($parent[$id]);
        };
        foreach ($vulns as $vuln) {
            $root = $find(strtoupper($vuln->vulnId));
            foreach ($vuln->aliases as $alias) {
                $parent[$find(strtoupper($alias))] = $root;
            }
        }

        /** @var array<string, VulnerabilityData> $byId */
        $byId = [];
        foreach ($vulns as $vuln) {
            $key = $find(strtoupper($vuln->vulnId));
            $byId[$key] = isset($byId[$key]) ? $this->mergePair($byId[$key], $vuln) : $vuln;
        }

        $merged = array_values($byId);
        // effectiveCvssScore (v4 → v3 → v2) so a v4-only-scored Critical
        // doesn't sort below a v3-scored Low.
        usort($merged, fn ($a, $b) => ($b->effectiveCvssScore() ?? -1) <=> ($a->effectiveCvssScore() ?? -1)
            ?: $b->severity->weight() <=> $a->severity->weight());

        return $merged;
    }

    private function mergePair(VulnerabilityData $a, VulnerabilityData $b): VulnerabilityData
    {
        [$base, $other] = $this->pickBase($a, $b);

        return $this->mergeOrdered($base, $other);
    }

    /** Merge with the base already chosen: its opinion wins, $other only fills gaps. */
    private function mergeOrdered(VulnerabilityData $base, VulnerabilityData $other): VulnerabilityData
    {
        // The displayed id stays the CVE regardless of which record wins the
        // merge — canonical ids are how consumers correlate across scans.
        $vulnId = VulnerabilityData::isCveId($base->vulnId) || ! VulnerabilityData::isCveId($other->vulnId)
            ? $base->vulnId
            : $other->vulnId;

        $aliases = array_values(array_unique(array_filter(array_merge(
            $base->aliases, $other->aliases, [$base->vulnId, $other->vulnId],
        ), fn (string $id) => $id !== $vulnId)));

        // Scores merge as before — the base's opinion wins, gaps fill from
        // the other (a score computed from a source's own vector is exact
        // and counts as its opinion). Vectors are different: one inferred
        // for a bare score is only representative, so a source's own
        // vector beats it whichever record wins — provided it belongs to
        // the score being kept. With none that fits, the merged record
        // infers one again, so inferredFields stays truthful.
        $cvss = function (int $v) use ($base, $other): array {
            $score = $base->{"cvssV{$v}Score"} ?? $other->{"cvssV{$v}Score"};
            foreach ([$base, $other] as $record) {
                $vector = $record->reported("cvss_v{$v}_vector");
                if ($vector !== null && ($score === null || $record->{"cvssV{$v}Score"} === $score)) {
                    return [$score, $vector];
                }
            }

            return [$score, null];
        };
        [$v2Score, $v2Vector] = $cvss(2);
        // Severity likewise: only a source's stated rating counts (the base's
        // first); one a record derived from its score is re-derived from the
        // merged score, and stays flagged.
        $severity = fn (VulnerabilityData $r) => $r->severity === Severity::Unknown ? null : $r->reported('severity');
        [$v3Score, $v3Vector] = $cvss(3);
        [$v4Score, $v4Vector] = $cvss(4);

        // A source's own link beats a fallback one, and every source's own
        // link survives the merge, keyed by source.
        $sourceUrls = array_filter(
            ($base->extra['source_urls'] ?? []) + ($other->extra['source_urls'] ?? [])
            + [$base->source => $base->reported('source_url'), $other->source => $other->reported('source_url')],
        );

        // The merged record is built from every part, so its checksum covers
        // every part — order-independently. Keeping only the base's would let
        // a consumer that skips unchanged checksums miss an update that came
        // from another source (a new range, a rescore, a KEV flag).
        $checksumParts = $this->checksumPartsOf($base, $other);

        $merged = new VulnerabilityData(
            vulnId: $vulnId,
            source: $base->source,
            summary: $base->summary ?? $other->summary,
            details: $base->details ?? $other->details,
            // The base is authoritative when it has an opinion — taking the
            // max instead would undo a deliberate downward rescore.
            severity: $severity($base) ?? $severity($other) ?? Severity::Unknown,
            cvssV3Score: $v3Score,
            cvssV3Vector: $v3Vector,
            cvssV2Score: $v2Score,
            cvssV2Vector: $v2Vector,
            cvssV4Score: $v4Score,
            cvssV4Vector: $v4Vector,
            epssScore: $base->epssScore ?? $other->epssScore,
            epssPercentile: $base->epssPercentile ?? $other->epssPercentile,
            isKnownExploited: $base->isKnownExploited || $other->isKnownExploited,
            kevSince: $base->kevSince ?? $other->kevSince,
            kevDueDate: $base->kevDueDate ?? $other->kevDueDate,
            usedInRansomware: $base->usedInRansomware || $other->usedInRansomware,
            // Withdrawn only when every merged record is: a withdrawn
            // duplicate GHSA, or a rejected CVE alias, must not hide the live
            // advisory it shares an id with. Who withdrew stays in
            // extra['withdrawn_by'].
            isWithdrawn: $base->isWithdrawn && $other->isWithdrawn,
            isDisputed: $base->isDisputed || $other->isDisputed,
            ssvc: $base->ssvc ?: $other->ssvc,
            aliases: $aliases,
            affectedEcosystems: $base->affectedEcosystems ?: $other->affectedEcosystems,
            // Every record's ranges, pooled: GitHub sends one record per
            // vulnerable range, and sources bound different lines. A union
            // can only add "affected" or "can't tell" — it never clears.
            affectedRanges: self::unionRanges($base->affectedRanges, $other->affectedRanges),
            // Pooled, the base's first: an EXPLOIT link or a fix only one feed
            // knows about must survive whichever record wins the merge.
            references: self::poolReferences($base->references, $other->references),
            cwes: array_values(array_unique(array_merge($base->cwes, $other->cwes))),
            isFixed: $base->isFixed || $other->isFixed,
            fixedVersions: self::poolFixes($base->fixedVersions, $other->fixedVersions),
            remediationAdvice: $base->remediationAdvice ?? $other->remediationAdvice,
            sourcePublishedAt: $base->sourcePublishedAt ?? $other->sourcePublishedAt,
            sourceModifiedAt: $base->sourceModifiedAt ?? $other->sourceModifiedAt,
            sourceUrl: $base->reported('source_url') ?? $other->reported('source_url'),
            rawDataChecksum: VulnerabilityData::combinedChecksum(...$checksumParts),
            // The pooled links must come FIRST: + is left-biased, and a pair-merge
            // has already stored a (shorter) source_urls in the base's extra.
            extra: ['source_urls' => $sourceUrls] + self::withdrawnBy($base, $other) + $base->extra + $other->extra,
        );

        // A representative vector is re-derived for the merged record; the
        // modifiers put on a part's inferred vector are not inferred, so
        // they carry over (a source's own vector already keeps its own).
        return $this->rememberChecksumParts($merged->withInferredModifiersOf($base, $other), $checksumParts);
    }

    /**
     * Which sources withdrew which ids, pooled across a merge — the signal
     * stays visible even when a live record keeps the advisory open.
     *
     * @return array{withdrawn_by?: array<string, string[]>} source => ids
     */
    private static function withdrawnBy(VulnerabilityData $base, VulnerabilityData $other): array
    {
        $by = [];
        foreach ([$base, $other] as $record) {
            $listed = $record->extra['withdrawn_by'] ?? null;
            if (is_array($listed)) {
                foreach ($listed as $source => $ids) {
                    $by[(string) $source] = array_merge($by[(string) $source] ?? [], array_map('strval', (array) $ids));
                }
            } elseif ($record->isWithdrawn) {
                $by[$record->source][] = $record->vulnId;
            }
        }

        return $by === [] ? [] : ['withdrawn_by' => array_map(fn (array $ids) => array_values(array_unique($ids)), $by)];
    }

    /**
     * @param  array<int, array<string, mixed>|string>  $a
     * @param  array<int, array<string, mixed>|string>  $b
     * @return array<int, array<string, mixed>|string> $a's ranges, then $b's not already present
     */
    private static function unionRanges(array $a, array $b): array
    {
        $seen = [];
        $union = [];
        foreach (array_merge($a, $b) as $range) {
            $key = is_array($range) ? (string) json_encode(self::sortedKeys($range)) : 's:'.(is_scalar($range) ? (string) $range : '');
            if (! isset($seen[$key])) {
                $seen[$key] = true;
                $union[] = $range;
            }
        }

        return $union;
    }

    /**
     * @param  array<array-key, mixed>  $value
     * @return array<array-key, mixed>
     */
    private static function sortedKeys(array $value): array
    {
        if (! array_is_list($value)) {
            ksort($value);
        }

        return array_map(fn ($v) => is_array($v) ? self::sortedKeys($v) : $v, $value);
    }

    /**
     * @param  array<int, array<string, mixed>|string>  $a
     * @param  array<int, array<string, mixed>|string>  $b
     * @return array<int, array<string, mixed>|string> unique by URL; a typed entry beats an untyped duplicate
     */
    private static function poolReferences(array $a, array $b): array
    {
        $byUrl = [];
        foreach (array_merge($a, $b) as $ref) {
            $url = is_array($ref) ? (string) ($ref['url'] ?? '') : (string) $ref;
            $key = $url !== '' ? rtrim(strtolower($url), '/') : 'ref#'.count($byUrl);
            if (! isset($byUrl[$key]) || (is_array($ref) && ! empty($ref['type']) && (! is_array($byUrl[$key]) || empty($byUrl[$key]['type'])))) {
                $byUrl[$key] = $ref;
            }
        }

        return array_values($byUrl);
    }

    /**
     * @param  string[]  $a
     * @param  string[]  $b
     * @return string[] unique by bare version ("Packagist:1.2.0" and "1.2.0" are one fix)
     */
    private static function poolFixes(array $a, array $b): array
    {
        $bare = fn (string $fix): string => strtolower(ltrim((string) preg_replace('/^[A-Za-z][^:]*:/', '', trim($fix)), 'vV'));
        $seen = [];
        $fixes = [];
        foreach (array_merge($a, $b) as $fix) {
            $fix = (string) $fix;
            if ($fix !== '' && ! isset($seen[$bare($fix)])) {
                $seen[$bare($fix)] = true;
                $fixes[] = $fix;
            }
        }

        return $fixes;
    }

    /**
     * Which of two records describing the same advisory wins the merge.
     * preferLatest: the newer sourceModifiedAt wins (a rescore or rewritten
     * description reaches the result no matter who published it). Ties and
     * missing dates fall back to the source trust order.
     *
     * @return array{0: VulnerabilityData, 1: VulnerabilityData} [base, other]
     */
    private function pickBase(VulnerabilityData $a, VulnerabilityData $b): array
    {
        if ($this->preferLatest && $a->sourceModifiedAt !== null && $b->sourceModifiedAt !== null
            && $a->sourceModifiedAt->getTimestamp() !== $b->sourceModifiedAt->getTimestamp()) {
            return $a->sourceModifiedAt > $b->sourceModifiedAt ? [$a, $b] : [$b, $a];
        }

        return $this->rank($a->source) <= $this->rank($b->source) ? [$a, $b] : [$b, $a];
    }

    /** Position of a source in the trust order; unlisted sources rank last. */
    private function rank(string $source): int
    {
        $rank = array_search(strtolower($source), $this->priority, true);

        return $rank === false ? PHP_INT_MAX : $rank;
    }
}
