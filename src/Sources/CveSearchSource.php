<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Sources;

use Gumslone\Vulns\Contracts\CpeLookup;
use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Severity as SeverityLevel;
use Gumslone\Vulns\Support\BuildsCpeRanges;
use Gumslone\Vulns\Support\CpeResolver;
use Gumslone\Vulns\Support\ResolvesLookupCpe;
use Gumslone\Vulns\Support\VersionRange;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Pool;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;

/**
 * CVE-Search adapter — for a self-hosted https://github.com/cve-search/cve-search
 * (or anything that speaks its API). Endpoints: /api/cve/{id},
 * /api/search/{vendor}/{product}.
 *
 * The public CIRCL service at cve.circl.lu no longer runs cve-search: it is a
 * Vulnerability-Lookup instance that still answers these two paths as
 * undocumented aliases. For it — or any Vulnerability-Lookup instance — use
 * VulnerabilityLookupSource, which talks to the documented API.
 *
 * Self-hosted instances (CVE-Search-Docker) serve HTTPS with a self-signed
 * certificate — set CVE_SEARCH_VERIFY_TLS=false for those.
 */
class CveSearchSource extends AbstractSource
{
    use BuildsCpeRanges;
    use ResolvesLookupCpe;

    public const DEFAULT_BASE_URL = 'https://cve.circl.lu/api';

    protected string $uiBase;

    public function __construct(private readonly CpeResolver $cpeResolver, private readonly ?CpeLookup $cpeLookup = null, ?Client $http = null, array $options = [], ?LoggerInterface $logger = null, ?CacheInterface $cache = null)
    {
        $this->boot($options, $logger, $cache);
        $base = rtrim((string) $this->config('base_url', static::DEFAULT_BASE_URL), '/');
        // Record links point at the instance that answered: a self-hosted
        // Vulnerability-Lookup / cve-search serves its UI next to /api.
        $this->uiBase = preg_replace('#/api$#', '', $base) ?? $base;
        $this->http = $http ?? $this->makeClient($base.'/', options: ['verify' => (bool) $this->config('verify_tls', true)]);
    }

    public function name(): string
    {
        return 'cve_search';
    }

    /** How the service is called in log lines and error messages. */
    protected function label(): string
    {
        return 'CVE-Search';
    }

    /** Request path (relative to the API base) of a vendor/product search; segments already URL-encoded. */
    protected function searchPath(string $vendor, string $product): string
    {
        return "search/{$vendor}/{$product}";
    }

    /** Request path (relative to the API base) of one record; the id already URL-encoded. */
    protected function recordPath(string $vulnId): string
    {
        return "cve/{$vulnId}";
    }

    /** Where a person can read the record on the instance that answered. */
    protected function recordUrl(string $vulnId): string
    {
        return $this->uiBase.'/cve/'.rawurlencode($vulnId);
    }

    public function supports(PackageData $package): bool
    {
        return $this->resolveLookupCpe($package) !== null;
    }

    public function queryBatch(array $packages): array
    {
        $results = array_fill_keys(array_keys($packages), []);

        // Lookup is by CPE vendor/product (no version), so packages that
        // resolve to the same pair share one request.
        $keysByPath = [];
        $productByPath = [];
        $vendorByPath = [];
        foreach ($packages as $key => $package) {
            $cpe = $this->resolveLookupCpe($package);
            if (! $cpe) {
                continue;
            }

            $parts = $this->cpeResolver->parse23($cpe);
            // Encoded per segment: a crafted CPE must not be able to climb
            // out of search/ or append a query string.
            $path = $this->searchPath(rawurlencode((string) $parts['vendor']), rawurlencode((string) $parts['product']));
            $keysByPath[$path][] = $key;
            $productByPath[$path] = $parts['product'];
            $vendorByPath[$path] = $parts['vendor'];
        }

        $perPage = max(1, (int) $this->config('page_size', 100));
        $maxPages = max(1, (int) $this->config('max_pages', 20));

        // Fail safe: a rejected or unreadable page must not read as "no known
        // vulnerabilities" for its packages — collect failures during the
        // pool rounds and throw once they have drained.
        $failed = 0;
        $requested = 0;
        $firstReason = null;
        $itemsByPath = array_fill_keys(array_keys($keysByPath), []);

        // Each round fetches one page per pending lookup concurrently; a
        // full page means there may be another (a popular product runs to
        // hundreds of rows — page 1 alone holds only the newest CVEs, and an
        // old installed version is affected by exactly the older ones).
        $pending = array_fill_keys(array_keys($keysByPath), 1);
        // Product-level lookups answered recently come from the cache (see
        // AbstractSource::cachedLookup) — only complete answers are stored.
        $truncated = [];
        foreach (array_keys($pending) as $lookup) {
            if (($cached = $this->cachedLookup($this->name().'|'.$perPage.'|'.$lookup)) !== null) {
                $itemsByPath[$lookup] = $cached;
                unset($pending[$lookup]);
            }
        }
        $fetched = array_keys($pending);
        while ($pending !== []) {
            $next = [];
            $requests = function () use ($pending, $perPage) {
                foreach ($pending as $path => $page) {
                    yield $path => fn () => $this->http->getAsync("{$path}?per_page={$perPage}&page={$page}");
                }
            };

            $pool = new Pool($this->http, $requests(), [
                'concurrency' => (int) $this->config('max_concurrency', 8),
                'fulfilled' => function ($response, $path) use (&$itemsByPath, &$next, &$failed, &$firstReason, &$truncated, $pending, $perPage, $maxPages, $keysByPath) {
                    $data = json_decode($response->getBody()->getContents(), true);
                    if (! is_array($data)) {
                        $failed++;
                        $firstReason ??= 'the response was not valid JSON';

                        return;
                    }

                    // A JSON body that is not a result list (`{"message": "Too
                    // many requests"}`, `{"results": null, "error": …}`) is a
                    // failed request, not "no vulnerabilities".
                    $items = $this->normaliseResults($data);
                    if ($items === null) {
                        $failed++;
                        $firstReason ??= 'the response carried no results'.(is_scalar($data['message'] ?? $data['error'] ?? null) ? ': '.($data['message'] ?? $data['error']) : '');

                        return;
                    }
                    $itemsByPath[$path] = array_merge($itemsByPath[$path], $items);

                    $total = is_numeric($data['total_count'] ?? null) ? (int) $data['total_count'] : null;
                    $more = $total !== null ? count($itemsByPath[$path]) < $total : count($items) >= $perPage;
                    if ($items === [] && $more && $total !== null) {
                        // An empty page before the reported total: the rest
                        // was never delivered — incomplete, and not cached.
                        $truncated[$path] = true;
                        $this->warn(
                            sprintf('results for %s ended at %d of %d rows (empty page %d)', $path, count($itemsByPath[$path]), $total, $pending[$path]),
                            [], $keysByPath[$path],
                        );

                        return;
                    }
                    if ($items === [] || ! $more) {
                        return;
                    }
                    if ($pending[$path] >= $maxPages) {
                        $truncated[$path] = true;
                        $this->warn(
                            sprintf('results for %s truncated at %d rows (max_pages=%d)', $path, count($itemsByPath[$path]), $maxPages),
                            [], $keysByPath[$path],
                        );

                        return;
                    }
                    $next[$path] = $pending[$path] + 1;
                },
                'rejected' => function ($reason, $path) use (&$failed, &$firstReason) {
                    $failed++;
                    $message = $reason instanceof \Throwable ? $reason->getMessage() : (string) $reason;
                    $firstReason ??= $message;
                    $this->log('warning', '[vulns] '.$this->label().' query failed', [
                        'lookup' => $path,
                        'error' => $message,
                    ]);
                },
            ]);

            $requested += count($pending);
            $pool->promise()->wait();
            $pending = $next;
        }

        if ($failed > 0) {
            throw new \RuntimeException(sprintf(
                '%s: %d of %d requests failed: %s', $this->label(), $failed, $requested, $firstReason,
            ));
        }

        foreach ($fetched as $lookup) {
            if (! isset($truncated[$lookup])) {
                $this->cacheLookup($this->name().'|'.$perPage.'|'.$lookup, $itemsByPath[$lookup]);
            }
        }

        foreach ($itemsByPath as $path => $items) {
            // The same CVE arrives once per upstream feed (cvelistv5, nvd,
            // fkie_nvd, …), in no guaranteed order. The first copy's metadata
            // is kept, with what it lacks (scores, text, CWEs) filled in from
            // the later copies — a CVE.org copy often carries no CVSS while
            // the fkie_nvd copy has NVD's. Its ranges are not necessarily the
            // best either: a CVE.org copy may name only another product while
            // the fkie_nvd copy carries the queried product's own NVD range.
            // Take the ranges of the copy that speaks most directly about the
            // queried product.
            //
            // The merged record is built from every copy, so its checksum is
            // that of all of them (order-independent): a consumer that skips
            // re-saving on an unchanged checksum must see a change to ANY
            // copy, and feed order must not flip it between runs.
            $vulns = [];
            $rangesFrom = [];
            $checksums = [];
            foreach ($items as $item) {
                $vuln = $this->parseCve($item, $productByPath[$path] ?? null);
                if ($vuln === null) {
                    continue;
                }
                $id = $vuln->vulnId;
                $checksums[$id][] = $vuln->rawDataChecksum;
                if (! isset($vulns[$id])) {
                    $vulns[$id] = $vuln;
                    $rangesFrom[$id] = $vuln;

                    continue;
                }
                $vulns[$id] = self::withGapsFilled($vulns[$id], $vuln);
                if (self::rangeEvidence($vuln, $productByPath[$path] ?? null, $vendorByPath[$path] ?? null)
                    > self::rangeEvidence($rangesFrom[$id], $productByPath[$path] ?? null, $vendorByPath[$path] ?? null)) {
                    $rangesFrom[$id] = $vuln;
                }
            }
            foreach ($vulns as $id => $vuln) {
                $override = [];
                if ($rangesFrom[$id]->affectedRanges !== $vuln->affectedRanges) {
                    $override['affected_ranges'] = $rangesFrom[$id]->affectedRanges;
                }
                $checksum = VulnerabilityData::combinedChecksum(...$checksums[$id]);
                if ($checksum !== $vuln->rawDataChecksum) {
                    $override['raw_data_checksum'] = $checksum;
                }
                if ($override !== []) {
                    $vulns[$id] = VulnerabilityData::fromArray($override + $vuln->toArray());
                }
            }
            foreach ($keysByPath[$path] as $key) {
                // A record whose every range for the product is bound to
                // another language runtime (CPE target_sw "ruby" for a PyPI
                // package) is about a same-named library elsewhere.
                $results[$key] = array_values(array_filter(
                    $vulns,
                    fn (VulnerabilityData $vuln) => ! VersionRange::onlyOtherPlatforms($vuln->affectedRanges, (string) ($productByPath[$path] ?? $packages[$key]->name), $packages[$key]->ecosystem),
                ));
            }
        }

        return $results;
    }

    public function fetchById(string $vulnId): ?VulnerabilityData
    {
        $vulnId = trim($vulnId);

        try {
            $response = $this->http->get($this->recordPath(rawurlencode($vulnId)));
            // An unknown id answers 200 with a literal `null` (cve-search) or
            // an empty object (Vulnerability-Lookup).
            $data = $this->decode($response, "{$this->label()} lookup of {$vulnId}", allowNull: true);

            return $data ? $this->parseCve($data) : null;
        } catch (GuzzleException $e) {
            if (self::isNotFound($e)) {
                return null;
            }

            // Fail safe: an unreachable instance is not "unknown CVE".
            throw new \RuntimeException("{$this->label()} lookup failed for {$vulnId}: {$e->getMessage()}", 0, $e);
        }
    }

    /**
     * Normalise the /api/search response into a flat list of records.
     *
     * Three shapes exist in the wild:
     *   - classic cve-search: a bare list of records
     *   - classic wrapped:    {"results": [record, ...]}
     *   - Vulnerability-Lookup (cve.circl.lu since 2025): {"results":
     *     {"nvd": [[id, record], ...], "github": [[id, record], ...], ...}}
     *
     * Null when the body is none of them — an error object such as
     * `{"message": "Too many requests"}` or `{"results": null}`.
     */
    private function normaliseResults(array $data): ?array
    {
        if (array_is_list($data)) {
            $results = $data; // classic bare list (an empty one included)
        } elseif (array_key_exists('results', $data) && is_array($data['results'])) {
            $results = $data['results'];
        } else {
            return null;
        }

        if (array_is_list($results)) {
            return $results;
        }

        $items = [];
        foreach ($results as $perSource) {
            if (! is_array($perSource)) {
                continue;
            }
            foreach ($perSource as $entry) {
                // Entries are [id, record] pairs; tolerate bare records too
                if (is_array($entry) && array_is_list($entry) && isset($entry[1]) && is_array($entry[1])) {
                    $items[] = $entry[1];
                } elseif (is_array($entry)) {
                    $items[] = $entry;
                }
            }
        }

        return $items;
    }

    /** The first of several spellings of a key that is present and non-empty. */
    private static function first(array $item, string ...$keys): mixed
    {
        foreach ($keys as $key) {
            if (isset($item[$key]) && $item[$key] !== '' && $item[$key] !== []) {
                return $item[$key];
            }
        }

        return null;
    }

    private static function float(mixed $value): ?float
    {
        return is_numeric($value) ? (float) $value : null;
    }

    private static function string(mixed $value): ?string
    {
        return is_string($value) && trim($value) !== '' ? trim($value) : (is_numeric($value) ? (string) $value : null);
    }

    private static function date(?string $value): ?\DateTime
    {
        try {
            return $value !== null ? new \DateTime($value) : null;
        } catch (\Exception) {
            return null; // an unparseable stamp is no reason to drop the CVE
        }
    }

    private function parseCve(array $item, ?string $product = null): ?VulnerabilityData
    {
        $vulnId = $item['id'] ?? $item['cveMetadata']['cveId'] ?? null;
        if (! $vulnId) {
            return null;
        }

        // Both legacy (flat) and CVE 5.x (nested container) response shapes exist,
        // plus NVD-API-shaped records (fkie_nvd feed) with top-level descriptions.
        $cna = $item['containers']['cna'] ?? [];
        $summary = $item['summary']
            ?? collect($cna['descriptions'] ?? [])->firstWhere('lang', 'en')['value']
            ?? (is_array($item['descriptions'] ?? null) ? collect($item['descriptions'])->firstWhere('lang', 'en')['value'] ?? null : null)
            ?? null;

        // Flat records spell their keys differently across cve-search
        // generations and forks: "cvss3-vector" (classic), "cvss3Vector"
        // (Vulnerability-Lookup / newer self-hosted instances), "cvss4Vector".
        $flat = fn (string ...$keys) => self::first($item, ...$keys);

        $cvssV3Score = self::float($flat('cvss3', 'cvss3Score', 'cvss3_score'));
        $cvssV3Vector = self::string($flat('cvss3-vector', 'cvss3Vector', 'cvss3_vector', 'cvssV3Vector'));
        $cvssV4Score = self::float($flat('cvss4', 'cvss4Score', 'cvss4_score'));
        $cvssV4Vector = self::string($flat('cvss4-vector', 'cvss4Vector', 'cvss4_vector', 'cvssV4Vector'));
        $cvssV2Score = self::float($flat('cvss', 'cvss2', 'cvssScore', 'cvss_score'));
        $cvssV2Vector = self::string($flat('cvss-vector', 'cvssVector', 'cvss_vector', 'cvss2Vector', 'cvssV2Vector'));

        if ($cvssV3Score === null && $cvssV3Vector === null && $cvssV4Score === null && $cvssV4Vector === null) {
            // CNA-supplied metrics first, then ADP enrichment (NVD/CISA often
            // attach CVSS in containers.adp rather than containers.cna)
            $metricSets = collect($cna['metrics'] ?? [])
                ->concat(collect($item['containers']['adp'] ?? [])->flatMap(fn ($adp) => $adp['metrics'] ?? []));

            // Each standard lands in its own column — a v4 vector is not a
            // v3.1 vector, so it must never sit where downstream labels it
            // CVSSv31.
            foreach ($metricSets as $metric) {
                foreach (['cvssV3_1', 'cvssV3_0'] as $key) {
                    if ($cvssV3Score === null && isset($metric[$key]['baseScore'])) {
                        $cvssV3Score = (float) $metric[$key]['baseScore'];
                        $cvssV3Vector = $metric[$key]['vectorString'] ?? null;
                    }
                }
                if ($cvssV4Score === null && isset($metric['cvssV4_0']['baseScore'])) {
                    $cvssV4Score = (float) $metric['cvssV4_0']['baseScore'];
                    $cvssV4Vector = $metric['cvssV4_0']['vectorString'] ?? null;
                }
            }
        }

        // NVD-API shape (fkie_nvd copies): top-level `metrics.cvssMetricV31` etc.
        if (is_array($item['metrics'] ?? null) && ! array_is_list($item['metrics'])) {
            if ($cvssV3Score === null) {
                [$cvssV3Score, $cvssV3Vector] = $this->cvssMetric($item['metrics'], ['cvssMetricV31', 'cvssMetricV30']);
            }
            if ($cvssV4Score === null) {
                [$cvssV4Score, $cvssV4Vector] = $this->cvssMetric($item['metrics'], ['cvssMetricV40']);
            }
            if ($cvssV2Score === null) {
                [$cvssV2Score, $cvssV2Vector] = $this->cvssMetric($item['metrics'], ['cvssMetricV2']);
            }
        }

        $severity = SeverityLevel::fromCvssScore(
            $cvssV4Score ?? $cvssV3Score ?? $cvssV2Score,
            $cvssV4Score === null && $cvssV3Score === null ? 2 : null,
        );

        $references = $item['references'] ?? array_column($cna['references'] ?? [], 'url');
        $references = is_array($references) ? $references : [];

        $cwes = array_values(array_filter(array_map(
            fn ($pt) => collect($pt['descriptions'] ?? [])->first()['cweId'] ?? null,
            $cna['problemTypes'] ?? [],
        )));
        // `cwe` is a string on classic instances and a LIST on newer ones
        // (and sometimes "NVD-CWE-Other" / "Unknown", which is no CWE).
        foreach ((array) ($item['cwe'] ?? []) as $cwe) {
            $cwe = is_array($cwe) ? ($cwe['id'] ?? $cwe['cweId'] ?? null) : $cwe;
            if (is_string($cwe) && preg_match('/^CWE-\d+$/i', trim($cwe))) {
                $cwes[] = strtoupper(trim($cwe));
            }
        }

        $published = self::string($flat('Published', 'published', 'publishedAt', 'datePublished')) ?? $item['cveMetadata']['datePublished'] ?? null;
        $modified = self::string($flat('Modified', 'modified', 'lastModified', 'last-modified', 'updatedAt', 'dateUpdated')) ?? $item['cveMetadata']['dateUpdated'] ?? null;

        return new VulnerabilityData(
            vulnId: $vulnId,
            source: $this->name(),
            summary: $summary ? mb_substr($summary, 0, 255) : null,
            details: $summary,
            severity: $severity,
            cvssV3Score: $cvssV3Score,
            cvssV3Vector: $cvssV3Vector,
            cvssV2Score: $cvssV2Score,
            cvssV2Vector: $cvssV2Vector,
            cvssV4Score: $cvssV4Score,
            cvssV4Vector: $cvssV4Vector,
            // CVE 5 records keep REJECTED ids resolvable; they must not look live.
            isWithdrawn: strcasecmp((string) ($item['cveMetadata']['state'] ?? ''), 'REJECTED') === 0,
            references: array_map(fn ($url) => ['type' => null, 'url' => is_array($url) ? ($url['url'] ?? '') : $url], $references),
            cwes: array_values(array_unique($cwes)),
            sourcePublishedAt: self::date($published),
            sourceModifiedAt: self::date($modified),
            sourceUrl: $this->recordUrl($vulnId),
            rawDataChecksum: hash('sha256', json_encode($item)),
            affectedRanges: $this->extractRanges($item, $product),
            extra: ['vulnerable_configuration' => $item['vulnerable_configuration'] ?? []],
        );
    }

    /**
     * Affected version ranges as constraint strings for VersionRange, so the
     * aggregator can prove an installed version outside every range and drop
     * the false positive (this source matches by name only).
     *
     * Reads every place a CVE 5.x record keeps version data: the CNA's
     * `containers.cna.affected[].versions[]`, the CISA ADP "Vulnrichment"
     * block (`containers.adp[].affected[]`, often the ONLY structured data on
     * an old MITRE-assigned CVE), the embedded legacy v4 record
     * (`x_legacyV4Record.affects…version_data[]`), and the NVD-API
     * `configurations` node of self-hosted / fkie records.
     *
     * Fail-safe: any entry that says "affected" but carries no expressible
     * bound makes the WHOLE record undeterminable ([]) — partial ranges would
     * let VersionRange wrongly prove "not affected". The MITRE placeholder
     * row (`vendor: n/a, product: n/a, version: n/a`) is no statement at all,
     * so it neither blocks the other blocks nor counts as a bound.
     *
     * Every range carries the `product` it belongs to when the record says
     * so ("vendor:product"), the same tagging BuildsCpeRanges gives NvdSource.
     * VulnSearch then judges a package by VersionRange::relevantTo(): only
     * its own product's ranges count, and a record whose ranges all name
     * other products is "can't tell" — never a confident answer borrowed from
     * an unrelated product (an Apple "< 11" deciding about Boost 1.83.0).
     *
     * @return array<int, array{range: string, source: string, product?: string}>
     */
    private function extractRanges(array $item, ?string $product): array
    {
        $cna = $item['containers']['cna'] ?? [];
        $blocks = [$cna['affected'] ?? []];
        foreach ($item['containers']['adp'] ?? [] as $adp) {
            $blocks[] = $adp['affected'] ?? [];
        }

        $ranges = [];
        foreach ($blocks as $entries) {
            $entries = array_values(array_filter((array) $entries, fn ($e) => is_array($e) && ! self::isPlaceholderEntry($e)));
            $entries = $this->forProduct($entries, $product);

            foreach ($entries as $entry) {
                $label = self::entryProduct($entry, $product);
                // An entry that cannot be read blanks the record — unless it
                // is plainly about ANOTHER product (forProduct() keeps every
                // entry of a block none of whose entries names ours, often an
                // ADP block). Its ranges would be tagged with that product and
                // never judge ours, so its unreadable rows must not discard
                // the queried product's own readable ranges either. An entry
                // naming no product at all may be ours: it still blanks.
                $foreign = self::isOtherProduct($label, $product);

                // defaultStatus "affected" (the Linux-kernel CNA pattern):
                // every version NOT listed unaffected is affected, so the
                // affected rows alone are far narrower than the truth —
                // "5.10 affected" next to "< 5.10 / >= 6.8 unaffected" means
                // all of 5.10 … 6.7, not the 5.10 line. Undeterminable.
                if (strcasecmp(trim((string) ($entry['defaultStatus'] ?? '')), 'affected') === 0) {
                    if ($foreign) {
                        continue;
                    }

                    return [];
                }

                $versions = collect($entry['versions'] ?? [])
                    ->filter(fn ($v) => is_array($v) && ($v['status'] ?? 'affected') === 'affected');

                // "This product is affected" with no affected version rows —
                // either no version data or inverted defaultStatus/unaffected
                // listing we can't express. Undeterminable.
                if ($versions->isEmpty()) {
                    if ($foreign) {
                        continue;
                    }

                    return [];
                }

                $platform = self::entryPlatform($entry);
                $readable = [];
                foreach ($versions as $v) {
                    $range = $this->rangeFromVersionEntry($v);
                    if ($range === null) {
                        if ($foreign) {
                            continue 2; // the whole entry is unreadable — skip it, not half of it
                        }

                        return [];
                    }
                    $readable[] = $this->tagged($range, $label, $platform);
                }
                array_push($ranges, ...$readable);
            }
        }

        foreach ($this->legacyRanges($cna['x_legacyV4Record'] ?? [], $product) as $row) {
            if ($row === null) {
                return [];
            }
            $ranges[] = $this->tagged($row[0], $row[1]);
        }

        // Tagged per cpeMatch; an unbounded match becomes "*" for ITS product
        // only, so it no longer blanks the whole record.
        foreach ($this->configurationRanges((array) ($item['configurations'] ?? [])) as $range) {
            $ranges[] = $range;
        }

        return $ranges;
    }

    /**
     * Whether an affected entry's "vendor:product" label plainly names a
     * product other than the queried one. False when there is no queried
     * product or the entry names none — then it may be ours.
     */
    private static function isOtherProduct(?string $label, ?string $product): bool
    {
        return $product !== null && $label !== null && ! VersionRange::sameProduct($label, $product);
    }

    /** @return array{range: string, source: string, product?: string, platform?: string} */
    private function tagged(string $range, ?string $product, ?string $platform = null): array
    {
        return ['range' => $range, 'source' => $this->name()]
            + ($product !== null ? ['product' => $product] : [])
            + ($product !== null && $platform !== null ? ['platform' => $platform] : []);
    }

    /**
     * The language runtime an affected entry is bound to: the CPE target_sw
     * (field 10) its `cpes` agree on, as BuildsCpeRanges reads it for NVD
     * configurations. Null unless EVERY cpe names the same one — an entry
     * with an unbound cpe, or cpes for several runtimes, is not bound.
     */
    private static function entryPlatform(array $entry): ?string
    {
        $platforms = [];
        foreach ((array) ($entry['cpes'] ?? []) as $cpe) {
            $parts = is_string($cpe) ? CpeResolver::split23($cpe) : [];
            if (($parts[0] ?? '') !== 'cpe' || ($parts[1] ?? '') !== '2.3') {
                return null;
            }
            $platform = strtolower(stripslashes($parts[10] ?? ''));
            if (in_array($platform, ['', '*', '-'], true)) {
                return null;
            }
            $platforms[$platform] = true;
        }

        return count($platforms) === 1 ? (string) array_key_first($platforms) : null;
    }

    /**
     * "vendor:product" (lower-case) an affected entry speaks about, or null
     * when it names none. A `cpes` entry naming the queried product wins —
     * that is what forProduct() matched it by.
     */
    private static function entryProduct(array $entry, ?string $product): ?string
    {
        $na = fn (mixed $value): bool => in_array(strtolower(trim((string) $value)), ['', 'n/a', '-', 'unspecified', '*'], true);

        if ($product !== null) {
            foreach ((array) ($entry['cpes'] ?? []) as $cpe) {
                $parts = is_string($cpe) ? CpeResolver::split23($cpe) : [];
                if (strcasecmp((string) ($parts[4] ?? ''), $product) === 0) {
                    return strtolower($parts[3].':'.$parts[4]);
                }
            }
        }

        $name = $entry['product'] ?? $entry['packageName'] ?? null;
        if ($na($name)) {
            return null;
        }
        $vendor = $entry['vendor'] ?? null;

        return strtolower(($na($vendor) ? '' : trim((string) $vendor).':').trim((string) $name));
    }

    /**
     * The kept copy of a CVE, with what it does not say taken from another
     * copy of the same CVE: each CVSS version's score and vector (as a pair,
     * never mixed across copies), summary, details and CWEs. Severity is
     * re-derived from the filled score when the kept copy had none.
     */
    private static function withGapsFilled(VulnerabilityData $kept, VulnerabilityData $other): VulnerabilityData
    {
        $data = $kept->toArray();
        $more = $other->toArray();
        $filled = false;
        foreach (['cvss_v4', 'cvss_v3', 'cvss_v2'] as $cvss) {
            if ($data["{$cvss}_score"] === null && $data["{$cvss}_vector"] === null && $more["{$cvss}_score"] !== null) {
                $data["{$cvss}_score"] = $more["{$cvss}_score"];
                $data["{$cvss}_vector"] = $more["{$cvss}_vector"];
                $filled = true;
            }
        }
        foreach (['summary', 'details'] as $text) {
            if (trim((string) $data[$text]) === '' && trim((string) $more[$text]) !== '') {
                $data[$text] = $more[$text];
                $filled = true;
            }
        }
        if ($data['cwes'] === [] && $more['cwes'] !== []) {
            $data['cwes'] = $more['cwes'];
            $filled = true;
        }
        if (! $filled) {
            return $kept;
        }

        // Inferred values are re-derived on construction from what is
        // reported now; a severity read from no score at all is one of them.
        if ($kept->severity === SeverityLevel::Unknown) {
            $data['inferred_fields'][] = 'severity';
        }

        return VulnerabilityData::fromArray($data);
    }

    /**
     * How directly a parsed copy's ranges speak about the queried product,
     * to pick the best copy when several feeds deliver the same CVE:
     * 3 = a range tagged with exactly vendor:product, 2 = tagged with a
     * matching product name, 1 = only untagged ranges, 0 = nothing usable.
     */
    private static function rangeEvidence(VulnerabilityData $vuln, ?string $product, ?string $vendor): int
    {
        if ($product === null) {
            return $vuln->affectedRanges === [] ? 0 : 1;
        }

        $own = VersionRange::relevantTo($vuln->affectedRanges, $product);
        if ($own === []) {
            return 0;
        }

        $exact = strtolower(($vendor ?? '').':'.$product);
        $best = 1;
        foreach ($own as $range) {
            $tag = is_array($range) ? ($range['product'] ?? null) : null;
            if (! is_string($tag)) {
                continue;
            }
            if ($vendor !== null && $tag === $exact) {
                return 3;
            }
            $best = 2;
        }

        return $best;
    }

    /**
     * A CVE can list several products; keep only the queried one when the
     * names line up (ADP rows also carry `cpes`, whose product segment is
     * exactly what we searched by). If none match, keep all: their ranges
     * are tagged with THEIR product (entryProduct), so VersionRange::
     * relevantTo() reads "only other products named" as can't-tell (null)
     * rather than letting, say, a Siemens "< V2511" decide about Boost.
     *
     * @param  array<int, array<string, mixed>>  $entries
     * @return array<int, array<string, mixed>>
     */
    private function forProduct(array $entries, ?string $product): array
    {
        if ($product === null || $entries === []) {
            return $entries;
        }

        $matching = array_values(array_filter($entries, function (array $e) use ($product): bool {
            if (strcasecmp((string) ($e['product'] ?? $e['packageName'] ?? ''), $product) === 0) {
                return true;
            }
            foreach ((array) ($e['cpes'] ?? []) as $cpe) {
                if (is_string($cpe) && strcasecmp((string) (CpeResolver::split23($cpe)[4] ?? ''), $product) === 0) {
                    return true;
                }
            }

            return false;
        }));

        return $matching !== [] ? $matching : $entries;
    }

    /** The MITRE "no data" row: every identifying field is n/a or empty. */
    private static function isPlaceholderEntry(array $entry): bool
    {
        $na = fn (mixed $value): bool => in_array(strtolower(trim((string) $value)), ['', 'n/a', '-', 'unspecified'], true);
        if (! $na($entry['product'] ?? '') || ! $na($entry['vendor'] ?? '') || ! empty($entry['cpes'])) {
            return false;
        }
        foreach ((array) ($entry['versions'] ?? []) as $v) {
            if (! is_array($v) || ! $na($v['version'] ?? '') || isset($v['lessThan']) || isset($v['lessThanOrEqual'])) {
                return false;
            }
        }

        return true;
    }

    /**
     * One CVE 5.x version entry → constraint string, or null when it affirms
     * "affected" without a usable bound.
     */
    private function rangeFromVersionEntry(array $v): ?string
    {
        $version = trim((string) ($v['version'] ?? ''));

        // GitHub-CNA style packs the whole constraint into `version`
        if (preg_match('/^[<>=]/', $version)) {
            return $version;
        }

        // Legacy CNA freetext: "through 0.18.0" = inclusive upper bound,
        // "before 1.2.3" = exclusive upper bound
        if (preg_match('/^(through|before|prior to)\s+(\S+)$/i', $version, $m)) {
            return (strtolower($m[1]) === 'through' ? '<= ' : '< ').$m[2];
        }

        $noLower = in_array(strtolower($version), ['', '0', '*', '-', 'unspecified', 'n/a'], true);

        foreach (['lessThan' => '<', 'lessThanOrEqual' => '<='] as $key => $op) {
            if (! isset($v[$key])) {
                continue;
            }
            if ($v[$key] === '*') {
                return $noLower ? null : ">= {$version}"; // open-ended upper
            }

            return $noLower ? "{$op} {$v[$key]}" : ">= {$version}, {$op} {$v[$key]}";
        }

        return $noLower ? null : self::singleVersion($version);
    }

    /**
     * A lone version as a constraint. A bare "8" or "5.1" on an affected
     * row names a release LINE, not one build (ADP writes "8" for 8.x), so
     * it becomes the prefix range — zero-padded "= 8.0.0" would clear 8.5.0.
     */
    private static function singleVersion(string $version): ?string
    {
        if (preg_match('/^v?(\d+)(?:\.(\d+))?$/', $version, $m)) {
            $next = isset($m[2]) ? "{$m[1]}.".((int) $m[2] + 1) : (string) ((int) $m[1] + 1);

            return ">= {$version}, < {$next}";
        }

        // "5.5.x" (and "5.5.*"): the whole minor line
        if (preg_match('/^v?(\d+(?:\.\d+)*)\.[x*]$/i', $version, $m)) {
            $parts = explode('.', $m[1]);
            $parts[count($parts) - 1] = (string) ((int) end($parts) + 1);

            return ">= {$m[1]}, < ".implode('.', $parts);
        }

        if (preg_match('/^v?\d[\w.+\-]*$/', $version)) {
            return "= {$version}";
        }

        return null; // freetext we can't read — undeterminable, never "not affected"
    }

    /**
     * The CVE 4.0 record MITRE embeds in converted CVEs
     * (`affects.vendor.vendor_data[].product.product_data[].version.version_data[]`):
     * `version_affected` is an operator ("<", "<=", "=", ">=", "!<" …) and
     * `version_value` the version — or freetext like "5.5.x before 5.5.21".
     * Yields [range, "vendor:product"|null] pairs, or null for an affirmative
     * row without a readable bound.
     *
     * @return iterable<int, array{0: string, 1: ?string}|null>
     */
    private function legacyRanges(array $legacy, ?string $product): iterable
    {
        $products = [];
        foreach ($legacy['affects']['vendor']['vendor_data'] ?? [] as $vendor) {
            foreach ($vendor['product']['product_data'] ?? [] as $row) {
                $products[] = ['vendor' => $vendor['vendor_name'] ?? null, 'product' => $row['product_name'] ?? null] + $row;
            }
        }
        if ($product !== null) {
            $own = array_values(array_filter($products, fn ($p) => strcasecmp((string) ($p['product_name'] ?? ''), $product) === 0));
            $products = $own ?: $products;
        }

        foreach ($products as $row) {
            $label = self::entryProduct($row, $product);
            foreach ($row['version']['version_data'] ?? [] as $v) {
                if (! is_array($v)) {
                    continue;
                }
                $value = trim((string) ($v['version_value'] ?? ''));
                $op = trim((string) ($v['version_affected'] ?? ''));
                if (in_array(strtolower($value), ['', 'n/a', '-', 'unspecified'], true)) {
                    continue; // the placeholder: no statement
                }
                if (str_starts_with($op, '!')) {
                    continue; // "!<" = NOT affected below — says nothing about what IS
                }
                if (in_array($op, ['<', '<=', '>', '>='], true) && preg_match('/^v?\d[\w.+\-]*$/', $value)) {
                    yield ["{$op} {$value}", $label];

                    continue;
                }
                if (preg_match('/^v?(\d+(?:\.\d+)*)\.[x*]\s+(before|prior to|through)\s+(\S+)$/i', $value, $m)) {
                    yield [">= {$m[1]}, ".(strtolower($m[2]) === 'through' ? '<= ' : '< ').$m[3], $label];

                    continue;
                }

                $range = $this->rangeFromVersionEntry(['version' => $value]);
                if ($range === null && self::isOtherProduct($label, $product)) {
                    continue; // another product's unreadable row says nothing about ours
                }
                yield $range === null ? null : [$range, $label];
            }
        }
    }
}
