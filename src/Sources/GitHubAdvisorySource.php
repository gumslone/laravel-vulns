<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Sources;

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Severity as SeverityLevel;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Pool;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;

/**
 * GitHub Security Advisory Database adapter (GraphQL API).
 * https://docs.github.com/en/graphql/reference/objects#securityvulnerability
 *
 * Requires GITHUB_TOKEN (a classic PAT with no scopes is sufficient).
 */
class GitHubAdvisorySource extends AbstractSource
{
    private const ECOSYSTEM_MAP = [
        'composer' => 'COMPOSER',
        'npm' => 'NPM',
        'pip' => 'PIP',
        'pypi' => 'PIP',
        'maven' => 'MAVEN',
        'gradle' => 'MAVEN',
        'nuget' => 'NUGET',
        'go' => 'GO',
        'golang' => 'GO',
        'cargo' => 'RUST',
        'gem' => 'RUBYGEMS',
        // No 'cocoapods': GitHub has no CocoaPods ecosystem, and SWIFT
        // advisories name packages "github.com/owner/repo", which a pod name
        // never matches — mapped, every pod read as clean instead of skipped.
        'swift' => 'SWIFT',
        'pub' => 'PUB',
        'hex' => 'ERLANG',
    ];

    private const VULNERABILITIES_QUERY = <<<'GRAPHQL'
    query($ecosystem: SecurityAdvisoryEcosystem!, $package: String!, $cursor: String) {
      securityVulnerabilities(ecosystem: $ecosystem, package: $package, first: 100, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          vulnerableVersionRange
          firstPatchedVersion { identifier }
          advisory {
            ghsaId
            summary
            description
            severity
            publishedAt
            updatedAt
            permalink
            identifiers { type value }
            references { url }
            cwes(first: 10) { nodes { cweId } }
            withdrawnAt
            cvssSeverities { cvssV3 { score vectorString } cvssV4 { score vectorString } }
          }
        }
      }
    }
    GRAPHQL;

    public function __construct(?Client $http = null, array $options = [], ?LoggerInterface $logger = null, ?CacheInterface $cache = null)
    {
        $this->boot($options, $logger, $cache);
        // A malformed "Bearer " header 401s even on public endpoints — only
        // send auth when a token is actually configured.
        $token = (string) $this->config('token');
        $this->http = $http ?? $this->makeClient(
            'https://api.github.com',
            $token !== '' ? ['Authorization' => 'Bearer '.$token] : [],
        );
    }

    public function name(): string
    {
        return 'github';
    }

    /**
     * Enabled even without a token: REPOSITORY advisories are public REST
     * (rate-limited but sufficient). The registry GraphQL feed still needs a
     * token — queryBatch skips it when none is configured.
     */
    public function isEnabled(): bool
    {
        return (bool) $this->config('enabled', true);
    }

    public function supports(PackageData $package): bool
    {
        return (isset(self::ECOSYSTEM_MAP[$package->ecosystem]) && (bool) $this->config('token'))
            || ($package->ecosystem === 'github' && str_contains($package->name, '/'));
    }

    public function queryBatch(array $packages): array
    {
        $results = array_fill_keys(array_keys($packages), []);

        // key => cursor of the next page to fetch (null = first page)
        $hasToken = (bool) $this->config('token');
        $pending = [];
        $repoFailures = [];
        foreach ($packages as $key => $package) {
            if (isset(self::ECOSYSTEM_MAP[$package->ecosystem])) {
                // The registry GraphQL feed requires authentication.
                if ($hasToken) {
                    $pending[$key] = null;
                }
            } elseif ($package->ecosystem === 'github' && str_contains($package->name, '/')) {
                // Repo-shaped packages (git submodules, apps declared by their
                // repository) aren't on any registry — but their repos can
                // publish REPOSITORY security advisories, which never appear
                // in the registry-scoped GraphQL feed (or OSV).
                try {
                    $results[$key] = $this->repoAdvisories($package, $key);
                } catch (\RuntimeException $e) {
                    $repoFailures[$key] = $e->getMessage();
                }
            }
        }

        // A rate-limited (403) or failing repository lookup is that package's
        // lookup failing — never "this repo has no advisories". With nothing
        // else in the batch it is the source failing outright.
        if ($repoFailures !== []) {
            if (count($repoFailures) === count($packages)) {
                throw new \RuntimeException(reset($repoFailures));
            }
            $this->warn(
                sprintf('repository advisory lookup failed for %d package(s): %s', count($repoFailures), reset($repoFailures)),
                [], array_keys($repoFailures),
            );
        }

        // GitHub's GraphQL API returns HTTP 200 with a top-level `errors` array
        // (e.g. RATE_LIMITED) rather than a 4xx — those never reach the pool's
        // `rejected` handler, so track them and fail loudly at the end.
        $graphqlErrors = [];

        // Fail safe: a transport-level rejection must not read as "no known
        // vulnerabilities" for its package — collect rejections during the
        // pool rounds and throw once pagination has drained.
        $failed = 0;
        $requested = 0;
        $firstReason = null;
        $registryKeys = array_keys($pending);
        // key => ghsaId => {advisory, ranges, fixed}: securityVulnerabilities
        // answers one node per (advisory, vulnerable range), possibly across
        // pages — grouped, so one advisory is ONE record carrying every range.
        $nodesByKey = [];
        // key => true: "there is a next page" without a cursor that leads to
        // one (none, or the one just fetched) — following it would fetch the
        // same page forever, so the lookup stops there, incomplete.
        $stalled = [];
        // Cursors already followed per package, and the page cap: a cursor
        // that comes back (A → B → A) or a feed that never ends must stop
        // the lookup, incomplete, rather than loop or run unbounded.
        $seenCursors = [];
        $pagesFetched = [];
        $maxPages = max(1, (int) $this->config('graphql_max_pages', 50));
        $truncated = [];

        // Each round fetches one page per pending package concurrently;
        // packages with further pages carry their cursor into the next round.
        while ($pending !== []) {
            $next = [];

            $requests = function () use ($pending, $packages) {
                foreach ($pending as $key => $cursor) {
                    $package = $packages[$key];
                    yield $key => fn () => $this->http->postAsync('/graphql', [
                        'json' => [
                            'query' => self::VULNERABILITIES_QUERY,
                            'variables' => [
                                'ecosystem' => self::ECOSYSTEM_MAP[$package->ecosystem],
                                'package' => $package->registryName(),
                                'cursor' => $cursor,
                            ],
                        ],
                    ]);
                }
            };

            $pool = new Pool($this->http, $requests(), [
                'concurrency' => (int) $this->config('max_concurrency', 8),
                'fulfilled' => function ($response, $key) use (&$nodesByKey, &$next, &$graphqlErrors, &$stalled, &$seenCursors, &$pagesFetched, &$truncated, $maxPages, $pending, $packages) {
                    $data = json_decode($response->getBody()->getContents(), true);

                    // A GraphQL error (RATE_LIMITED, …) or an unreadable body
                    // leaves THIS package's lookup incomplete — on page 1 or
                    // page N alike. It is attributed to the package so it
                    // can't read as clean while the rest of the batch stands.
                    $error = match (true) {
                        ! is_array($data) => 'response was not valid JSON',
                        ! empty($data['errors']) => (string) ($data['errors'][0]['type'] ?? ($data['errors'][0]['message'] ?? 'unknown GraphQL error')),
                        default => null,
                    };
                    if ($error !== null) {
                        $graphqlErrors[$key] = $error;

                        return;
                    }

                    $result = $data['data']['securityVulnerabilities'] ?? [];

                    $nodesByKey[$key] ??= [];
                    foreach ($result['nodes'] ?? [] as $node) {
                        if (is_array($node)) {
                            $this->collectNode($nodesByKey[$key], $node, $packages[$key]->ecosystem);
                        }
                    }

                    if ($result['pageInfo']['hasNextPage'] ?? false) {
                        $cursor = $result['pageInfo']['endCursor'] ?? null;
                        if (! is_string($cursor) || $cursor === '' || $cursor === $pending[$key] || isset($seenCursors[$key][$cursor])) {
                            $stalled[$key] = true;

                            return;
                        }
                        $pagesFetched[$key] = ($pagesFetched[$key] ?? 0) + 1;
                        if ($pagesFetched[$key] >= $maxPages) {
                            $truncated[$key] = true;

                            return;
                        }
                        $seenCursors[$key][$cursor] = true;
                        $next[$key] = $cursor;
                    }
                },
                'rejected' => function ($reason, $key) use ($packages, &$failed, &$firstReason) {
                    $failed++;
                    $message = $reason instanceof \Throwable ? $reason->getMessage() : (string) $reason;
                    $firstReason ??= $message;
                    $this->log('warning', '[vulns] GitHub Advisory query failed', [
                        'package' => $packages[$key]->name,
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
                'GitHub Advisory: %d of %d requests failed: %s', $failed, $requested, $firstReason,
            ));
        }

        if ($stalled !== []) {
            $this->warn(
                sprintf('GraphQL pagination for %d package(s) reported a next page without a new cursor — their results are incomplete', count($stalled)),
                ['packages' => array_map(fn ($key) => $packages[$key]->name, array_keys($stalled))],
                array_keys($stalled),
            );
        }

        if ($truncated !== []) {
            $this->warn(
                sprintf('GraphQL results for %d package(s) truncated at %d pages — their results are incomplete', count($truncated), $maxPages),
                ['packages' => array_map(fn ($key) => $packages[$key]->name, array_keys($truncated))],
                array_keys($truncated),
            );
        }

        foreach ($nodesByKey as $key => $advisories) {
            foreach ($advisories as $group) {
                if ($vuln = $this->parseAdvisory($group['advisory'], $group['ranges'], $group['fixed'])) {
                    $results[$key][] = $vuln;
                }
            }
        }

        // A GraphQL-level failure (rate limit, bad query): when nothing at all
        // succeeded the source failed; otherwise keep the advisories already
        // collected and flag exactly the packages whose lookup is incomplete.
        if ($graphqlErrors !== []) {
            $reasons = implode(', ', array_unique($graphqlErrors));
            if (count($graphqlErrors) >= count($registryKeys) && array_sum(array_map('count', $results)) === 0) {
                throw new \RuntimeException('GitHub GraphQL error: '.$reasons);
            }
            $this->warn(
                sprintf('GraphQL error for %d package(s): %s — their results are incomplete', count($graphqlErrors), $reasons),
                ['packages' => array_map(fn ($key) => $packages[$key]->name, array_keys($graphqlErrors))],
                array_keys($graphqlErrors),
            );
        }

        return $results;
    }

    public function knowsId(string $vulnId): bool
    {
        $id = strtoupper(trim($vulnId));

        return (str_starts_with($id, 'GHSA-') || VulnerabilityData::isCveId($id)) && (bool) $this->config('token');
    }

    public function fetchById(string $vulnId): ?VulnerabilityData
    {
        // The GraphQL feed needs a token; without one this source can't look
        // an advisory up at all, which is "not covered", not a failure.
        if (! $this->knowsId($vulnId)) {
            return null;
        }
        $vulnId = VulnerabilityData::normaliseId($vulnId);

        if (($cached = $this->cachedLookup('github|id|'.$vulnId)) !== null) {
            return $cached === [] ? null : $this->parseAdvisory($cached, [], null);
        }

        $fields = <<<'GRAPHQL'
            ghsaId
            summary
            description
            severity
            publishedAt
            updatedAt
            permalink
            identifiers { type value }
            references { url }
            cwes(first: 10) { nodes { cweId } }
            withdrawnAt
            cvssSeverities { cvssV3 { score vectorString } cvssV4 { score vectorString } }
            GRAPHQL;

        try {
            // A CVE id is looked up through the advisory's identifiers — the
            // way to learn a CVE's GHSA (and the rest of its aliases) when
            // the feed that reported the CVE carried none.
            $data = VulnerabilityData::isCveId($vulnId)
                ? $this->graphql(
                    "query(\$cve: String!) { securityAdvisories(identifier: {type: CVE, value: \$cve}, first: 1) { nodes { {$fields} } } }",
                    ['cve' => $vulnId],
                )
                : $this->graphql(
                    "query(\$ghsaId: String!) { securityAdvisory(ghsaId: \$ghsaId) { {$fields} } }",
                    ['ghsaId' => $vulnId],
                );
            if (isset($data['data']['securityAdvisories'])) {
                $data['data']['securityAdvisory'] = $data['data']['securityAdvisories']['nodes'][0] ?? null;
            }

            if (! empty($data['errors']) && ! isset($data['data']['securityAdvisory'])) {
                $type = (string) ($data['errors'][0]['type'] ?? '');
                if ($type === 'NOT_FOUND') {
                    return null;
                }

                throw new \RuntimeException('GitHub GraphQL error: '.($type ?: ($data['errors'][0]['message'] ?? 'unknown')));
            }

            $advisory = $data['data']['securityAdvisory'] ?? null;
            $this->cacheLookup('github|id|'.$vulnId, is_array($advisory) ? $advisory : []);

            return is_array($advisory) ? $this->parseAdvisory($advisory, [], null) : null;
        } catch (GuzzleException $e) {
            // Fail safe: "GitHub is down / rate-limiting" ≠ "unknown advisory".
            throw new \RuntimeException("GitHub advisory lookup failed for {$vulnId}: {$e->getMessage()}", 0, $e);
        }
    }

    /**
     * Advisories published ON a repository (REST; the GraphQL securityAdvisories
     * feed only covers registry packages). Example: GumCP's GHSA-c2wp-qw9x-94g7,
     * a critical RCE with no CVE and no registry ecosystem — invisible to every
     * other source.
     *
     * @return VulnerabilityData[]
     */
    private function repoAdvisories(PackageData $package, int|string|null $key = null): array
    {
        // Encode owner and repo individually — the '/' between them is a real
        // path separator, but anything inside a segment must not be able to
        // rewrite the request path.
        $path = '/repos/'.implode('/', array_map('rawurlencode', explode('/', $package->name, 2)))
            .'/security-advisories?per_page=100';

        $advisories = [];
        // Hard safety cap on Link-header pagination; log when it truncates.
        $maxPages = (int) $this->config('max_pages', 10);
        $seen = [];

        try {
            for ($page = 0; $path !== null && $page < $maxPages; $page++) {
                $seen[$path] = true;
                $response = $this->http->get($path);
                $advisories = array_merge($advisories, $this->decode($response, "GitHub repository advisories for {$package->name}"));

                // RFC 5988 Link header: follow rel="next" until absent.
                $path = preg_match('/<([^>]+)>;\s*rel="next"/', $response->getHeaderLine('Link'), $m)
                    ? $m[1]
                    : null;
                if ($path !== null && isset($seen[$path])) {
                    // A "next" link back to a page already fetched: following
                    // it re-reads the same pages; the rest is unreachable.
                    $this->warn("repository advisories for {$package->name}: pagination looped back to an already fetched page — results are incomplete", [], $key === null ? [] : [$key]);

                    $path = null;
                }
            }
        } catch (GuzzleException $e) {
            // 404: no such repository (or it is private) — a real "nothing".
            if (self::isNotFound($e)) {
                return [];
            }
            $this->log('warning', '[vulns] GitHub repo-advisory query failed', [
                'repo' => $package->name, 'error' => $e->getMessage(),
            ]);

            throw new \RuntimeException("GitHub repository advisory query failed for {$package->name}: {$e->getMessage()}", 0, $e);
        }

        if ($path !== null) {
            $this->warn("repository advisories for {$package->name} truncated at {$maxPages} pages", [], $key === null ? [] : [$key]);
        }

        $vulns = [];
        foreach ($advisories as $a) {
            if (($a['state'] ?? 'published') !== 'published') {
                continue;
            }

            // The repo's own vulnerability entry carries the range/patch info.
            $entry = collect($a['vulnerabilities'] ?? [])
                ->first(fn ($v) => strcasecmp($v['package']['name'] ?? '', $package->name) === 0)
                ?? ($a['vulnerabilities'][0] ?? []);
            $range = $entry['vulnerable_version_range'] ?? null;
            $patched = $entry['patched_versions'] ?? null;

            // Translate the REST shape into the GraphQL field names so both
            // advisory flavours share one mapper.
            $vuln = $this->parseAdvisory([
                'ghsaId' => $a['ghsa_id'] ?? null,
                'summary' => $a['summary'] ?? null,
                'description' => $a['description'] ?? null,
                'severity' => $a['severity'] ?? null,
                'publishedAt' => $a['published_at'] ?? null,
                'updatedAt' => $a['updated_at'] ?? null,
                'permalink' => $a['html_url'] ?? null,
                'identifiers' => $a['identifiers'] ?? [],
                'references' => [['url' => $a['html_url'] ?? '']],
                'cwes' => ['nodes' => array_map(fn ($c) => ['cweId' => $c['cwe_id'] ?? null], $a['cwes'] ?? [])],
                'withdrawnAt' => $a['withdrawn_at'] ?? null,
                'cvssSeverities' => [
                    'cvssV3' => [
                        'score' => $a['cvss_severities']['cvss_v3']['score'] ?? $a['cvss']['score'] ?? null,
                        'vectorString' => $a['cvss_severities']['cvss_v3']['vector_string'] ?? $a['cvss']['vector_string'] ?? null,
                    ],
                    'cvssV4' => [
                        'score' => $a['cvss_severities']['cvss_v4']['score'] ?? null,
                        'vectorString' => $a['cvss_severities']['cvss_v4']['vector_string'] ?? null,
                    ],
                ],
            ], array_filter([
                'range' => $range,
                'fixed' => $patched,
                'ecosystem' => 'github',
            ]) ? [array_filter(['range' => $range, 'fixed' => $patched, 'ecosystem' => 'github'])] : [], $patched);

            if ($vuln) {
                $vulns[] = $vuln;
            }
        }

        return $vulns;
    }

    private function graphql(string $query, array $variables): array
    {
        $response = $this->http->post('/graphql', [
            'json' => ['query' => $query, 'variables' => $variables],
        ]);

        return $this->decode($response, 'GitHub GraphQL');
    }

    /**
     * File one securityVulnerabilities node under its advisory: the range
     * (with its first patched version) joins the advisory's other ranges.
     *
     * @param  array<string, array<string, mixed>>  $groups  ghsaId => {advisory, ranges, fixed}
     */
    private function collectNode(array &$groups, array $node, string $ecosystem): void
    {
        $advisory = $node['advisory'] ?? null;
        if (! is_array($advisory) || empty($advisory['ghsaId'])) {
            return;
        }

        $ghsa = (string) $advisory['ghsaId'];
        $groups[$ghsa] ??= ['advisory' => $advisory, 'ranges' => [], 'fixed' => []];

        $fixed = $node['firstPatchedVersion']['identifier'] ?? null;
        $range = array_filter([
            'range' => $node['vulnerableVersionRange'] ?? null,
            'fixed' => $fixed,
            'ecosystem' => $ecosystem,
        ]);
        if (! in_array($range, $groups[$ghsa]['ranges'], true)) {
            $groups[$ghsa]['ranges'][] = $range;
        }
        if (is_string($fixed) && $fixed !== '' && ! in_array($fixed, $groups[$ghsa]['fixed'], true)) {
            $groups[$ghsa]['fixed'][] = $fixed;
        }
    }

    /**
     * @param  string|string[]|null  $fixedVersions  the first patched version(s), one per vulnerable range
     */
    private function parseAdvisory(array $advisory, array $ranges, string|array|null $fixedVersions): ?VulnerabilityData
    {
        if (empty($advisory['ghsaId'])) {
            return null;
        }

        // Prefer the CVE ID as the canonical identifier when available
        $aliases = array_column($advisory['identifiers'] ?? [], 'value');
        $cveId = collect($advisory['identifiers'] ?? [])->firstWhere('type', 'CVE')['value'] ?? null;
        $vulnId = $cveId ?? $advisory['ghsaId'];

        // `cvssSeverities` carries both standards (the older single `cvss`
        // field is deprecated and v3-only); a 0.0 score means "not scored".
        // A vector filed under the wrong key is re-slotted by the DTO.
        $v3 = $advisory['cvssSeverities']['cvssV3'] ?? $advisory['cvss'] ?? [];
        $v4 = $advisory['cvssSeverities']['cvssV4'] ?? [];
        $scoreOf = fn (array $cvss): ?float => isset($cvss['score']) && $cvss['score'] > 0 ? (float) $cvss['score'] : null;
        $cvssScore = $scoreOf($v3);
        $cvssV4Score = $scoreOf($v4);

        $fixedVersions = array_values(array_filter((array) $fixedVersions, fn ($v) => is_string($v) && $v !== ''));

        $severity = ($cvssV4Score ?? $cvssScore) !== null
            ? SeverityLevel::fromCvssScore($cvssV4Score ?? $cvssScore)
            : SeverityLevel::fromLabel($advisory['severity'] ?? null);

        return new VulnerabilityData(
            vulnId: $vulnId,
            source: 'github',
            summary: $advisory['summary'] ?? null,
            details: $advisory['description'] ?? null,
            severity: $severity,
            cvssV3Score: $cvssScore,
            cvssV3Vector: ($v3['vectorString'] ?? null) ?: null,
            cvssV4Score: $cvssV4Score,
            cvssV4Vector: ($v4['vectorString'] ?? null) ?: null,
            isWithdrawn: ! empty($advisory['withdrawnAt']),
            aliases: array_values(array_diff($aliases, [$vulnId])),
            affectedRanges: $ranges,
            references: array_map(fn ($r) => ['type' => null, 'url' => $r['url'] ?? ''], $advisory['references'] ?? []),
            cwes: array_column($advisory['cwes']['nodes'] ?? [], 'cweId'),
            isFixed: $fixedVersions !== [],
            fixedVersions: $fixedVersions,
            sourcePublishedAt: isset($advisory['publishedAt']) ? new \DateTime($advisory['publishedAt']) : null,
            sourceModifiedAt: isset($advisory['updatedAt']) ? new \DateTime($advisory['updatedAt']) : null,
            sourceUrl: $advisory['permalink'] ?? (isset($advisory['ghsaId']) ? 'https://github.com/advisories/'.$advisory['ghsaId'] : null),
            rawDataChecksum: hash('sha256', json_encode($advisory)),
            extra: ['ghsa_id' => $advisory['ghsaId']],
        );
    }
}
