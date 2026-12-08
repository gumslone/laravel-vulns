<?php

/*
 * 1.23.3 source / support fixes: merged-copy checksums (CVE-Search), the
 * platform-only CPE match (NVD), an unrelated product's unreadable entry
 * blanking the record (CVE-Search), stalled pagination cursors (GitHub),
 * unbuildable purls failing a batch (Snyk, OSS Index), Retry-After clamped
 * below the server's window, untrimmed ids in request paths, RPM name case,
 * and unescaped CPE versions.
 */

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Sources\CveSearchSource;
use Gumslone\Vulns\Sources\GitHubAdvisorySource;
use Gumslone\Vulns\Sources\MitreCveSource;
use Gumslone\Vulns\Sources\NvdSource;
use Gumslone\Vulns\Sources\OssIndexSource;
use Gumslone\Vulns\Sources\RedHatSource;
use Gumslone\Vulns\Sources\SnykSource;
use Gumslone\Vulns\Sources\VulnCheckSource;
use Gumslone\Vulns\Support\CpeResolver;
use Gumslone\Vulns\Support\PurlBuilder;
use Gumslone\Vulns\Support\RetryHandlerFactory;
use Gumslone\Vulns\Support\VersionRange;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;

/** A handler stack answering $responses in turn, recording requests in $history. */
function sf1233Stack(array $responses, array &$history): HandlerStack
{
    $stack = HandlerStack::create(new MockHandler($responses));
    $stack->push(Middleware::history($history));

    return $stack;
}

/** @param  array<int, array<string, mixed>>  $records */
function sf1233CveSearch(array $records): CveSearchSource
{
    $history = [];
    $client = new Client(['handler' => sf1233Stack([
        new Response(200, [], json_encode(['results' => $records, 'total_count' => count($records)])),
    ], $history)]);

    return new CveSearchSource(new CpeResolver, null, $client);
}

function sf1233Cve5(string $id, string $description, array $cnaAffected = [], array $adp = []): array
{
    return [
        'cveMetadata' => ['cveId' => $id, 'state' => 'PUBLISHED'],
        'containers' => [
            'cna' => ['descriptions' => [['lang' => 'en', 'value' => $description]], 'affected' => $cnaAffected],
            'adp' => $adp,
        ],
    ];
}

function sf1233Boost(string $version): PackageData
{
    return new PackageData(name: 'boost', version: $version, ecosystem: 'generic', cpe23: "cpe:2.3:a:boost:boost:{$version}:*:*:*:*:*:*:*");
}

// ── 1. CVE-Search: the merged record's checksum covers every copy ─────────

it('gives a CVE-Search record merged from several feed copies the checksum of all of them', function () {
    $cna = sf1233Cve5('CVE-2024-1111', 'CVE.org copy');
    $nvd = [
        'id' => 'CVE-2024-1111',
        'descriptions' => [['lang' => 'en', 'value' => 'fkie_nvd copy']],
        'metrics' => ['cvssMetricV31' => [['type' => 'Primary', 'cvssData' => ['baseScore' => 7.5, 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N']]]],
    ];
    $nvdUpdated = $nvd;
    $nvdUpdated['metrics']['cvssMetricV31'][0]['cvssData']['baseScore'] = 9.1;

    $checksum = fn (array $records): ?string => sf1233CveSearch($records)->queryPackage(sf1233Boost('1.80'))[0]->rawDataChecksum;

    $merged = $checksum([$cna, $nvd]);

    expect($merged)->not->toBe(hash('sha256', json_encode($cna)))       // not the first copy's alone
        ->and($merged)->toBe(VulnerabilityData::combinedChecksum(hash('sha256', json_encode($cna)), hash('sha256', json_encode($nvd))))
        ->and($checksum([$cna, $nvdUpdated]))->not->toBe($merged)       // an update to the SECOND copy is seen
        ->and($checksum([$nvd, $cna]))->toBe($merged);                  // feed order does not flip it
});

it('keeps a single CVE-Search copy at its own checksum', function () {
    $record = sf1233Cve5('CVE-2024-1112', 'only copy');

    expect(sf1233CveSearch([$record])->queryPackage(sf1233Boost('1.80'))[0]->rawDataChecksum)
        ->toBe(hash('sha256', json_encode($record)));
});

// ── 2. NVD: a product named only as a running-on platform ─────────────────

function sf1233NvdPluginCve(): array
{
    return [
        'id' => 'CVE-2024-2222',
        'descriptions' => [['lang' => 'en', 'value' => 'A WordPress plugin flaw']],
        'configurations' => [[
            'operator' => 'AND',
            'nodes' => [
                ['operator' => 'OR', 'cpeMatch' => [[
                    'vulnerable' => true,
                    'criteria' => 'cpe:2.3:a:acme:shop_plugin:*:*:*:*:*:wordpress:*:*',
                    'versionEndExcluding' => '7.0',
                ]]],
                ['operator' => 'OR', 'cpeMatch' => [[
                    'vulnerable' => false,
                    'criteria' => 'cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*',
                ]]],
            ],
        ]],
    ];
}

function sf1233Nvd(array $cves): NvdSource
{
    $history = [];
    $client = new Client(['handler' => sf1233Stack([
        new Response(200, [], json_encode(['totalResults' => count($cves), 'vulnerabilities' => array_map(fn ($c) => ['cve' => $c], $cves)])),
    ], $history)]);

    return new NvdSource(new CpeResolver, null, $client, ['rate_limit_max' => 1000, 'min_interval' => 0]);
}

it('does not judge a platform named only in vulnerable:false NVD matches by the plugin\'s range', function () {
    // WordPress 6.4 is where the plugin runs, not what is vulnerable: the
    // plugin's "< 7.0" must not flag it (nor would a "< 5.2" clear it — it
    // is simply not affected).
    $wordpress = fn (string $version) => new PackageData(name: 'wordpress', version: $version, ecosystem: 'generic', cpe23: "cpe:2.3:a:wordpress:wordpress:{$version}:*:*:*:*:*:*:*");

    expect(sf1233Nvd([sf1233NvdPluginCve()])->queryPackage($wordpress('6.4')))->toBe([])
        ->and(sf1233Nvd([sf1233NvdPluginCve()])->queryPackage($wordpress('7.1')))->toBe([]);
});

it('still judges by the other products\' ranges when NVD does not name the queried product at all', function () {
    // Matched through a CPE alias: the record never names acme_alias:shop_plugin,
    // so the ranges it carries remain the only evidence.
    $alias = fn (string $version) => new PackageData(name: 'shop-plugin', version: $version, ecosystem: 'generic', cpe23: "cpe:2.3:a:acme_alias:shop_plugin:{$version}:*:*:*:*:*:*:*");

    expect(array_map(fn ($v) => $v->vulnId, sf1233Nvd([sf1233NvdPluginCve()])->queryPackage($alias('6.4'))))->toBe(['CVE-2024-2222'])
        ->and(sf1233Nvd([sf1233NvdPluginCve()])->queryPackage($alias('7.1')))->toBe([]);
});

// ── 3. CVE-Search: an unrelated product's unreadable entry ────────────────

function sf1233BoostRecord(array $adpAffected): array
{
    return sf1233Cve5('CVE-2024-3333', 'Boost flaw', [[
        'vendor' => 'boost', 'product' => 'boost',
        'versions' => [['version' => '0', 'lessThan' => '1.84', 'status' => 'affected', 'versionType' => 'semver']],
    ]], [['providerMetadata' => ['shortName' => 'CISA-ADP'], 'affected' => $adpAffected]]);
}

function sf1233BoostVerdict(array $record, string $version): ?bool
{
    $vulns = sf1233CveSearch([$record])->queryPackage(sf1233Boost($version));
    expect($vulns)->toHaveCount(1);

    return VersionRange::isVulnerable($version, VersionRange::relevantTo($vulns[0]->affectedRanges, 'boost', 'generic'));
}

it('keeps the queried product\'s CVE-Search ranges when an unrelated ADP entry has no version rows', function () {
    $record = sf1233BoostRecord([['vendor' => 'siemens', 'product' => 'foo', 'versions' => []]]);

    expect(sf1233BoostVerdict($record, '1.85'))->toBeFalse()
        ->and(sf1233BoostVerdict($record, '1.80'))->toBeTrue();
});

it('keeps them too when the unrelated entry\'s bound is unreadable', function () {
    $record = sf1233BoostRecord([['vendor' => 'siemens', 'product' => 'foo', 'versions' => [['version' => 'all builds since spring', 'status' => 'affected']]]]);

    expect(sf1233BoostVerdict($record, '1.85'))->toBeFalse()
        ->and(sf1233BoostVerdict($record, '1.80'))->toBeTrue();
});

it('still blanks the CVE-Search record when the unreadable entry names no product, or names ours', function () {
    // No product label: it may be ours.
    $unlabelled = sf1233BoostRecord([['vendor' => 'siemens', 'product' => 'n/a', 'versions' => []]]);
    $vulns = sf1233CveSearch([$unlabelled])->queryPackage(sf1233Boost('1.85'));
    expect($vulns[0]->affectedRanges)->toBe([]);

    // Our own product with no readable bound.
    $ours = sf1233BoostRecord([['vendor' => 'boost', 'product' => 'boost', 'versions' => []]]);
    $vulns = sf1233CveSearch([$ours])->queryPackage(sf1233Boost('1.85'));
    expect($vulns[0]->affectedRanges)->toBe([]);
});

// ── 4. GitHub: pagination without a usable cursor ─────────────────────────

function sf1233GhPage(string $ghsaId, bool $hasNextPage, ?string $endCursor): Response
{
    return new Response(200, [], json_encode(['data' => ['securityVulnerabilities' => [
        'pageInfo' => ['hasNextPage' => $hasNextPage, 'endCursor' => $endCursor],
        'nodes' => [[
            'vulnerableVersionRange' => '< 2.0.0',
            'firstPatchedVersion' => ['identifier' => '2.0.0'],
            'advisory' => [
                'ghsaId' => $ghsaId, 'summary' => 's', 'description' => 'd', 'severity' => 'HIGH',
                'publishedAt' => '2024-01-01T00:00:00Z', 'updatedAt' => '2024-01-02T00:00:00Z',
                'permalink' => "https://github.com/advisories/{$ghsaId}",
                'identifiers' => [['type' => 'GHSA', 'value' => $ghsaId]], 'references' => [], 'cwes' => ['nodes' => []],
            ],
        ]],
    ]]]));
}

it('stops and warns when GitHub reports a next page with no endCursor', function () {
    $history = [];
    // A second answer is queued: re-fetching the first page must not happen.
    $source = new GitHubAdvisorySource(new Client(['handler' => sf1233Stack([
        sf1233GhPage('GHSA-aaaa-bbbb-cccc', true, null),
        sf1233GhPage('GHSA-aaaa-bbbb-cccc', true, null),
    ], $history)]), ['token' => 't']);

    $results = $source->queryBatch([new PackageData(name: 'monolog/monolog', version: '1.0.0', ecosystem: 'composer')]);

    expect($history)->toHaveCount(1)
        ->and($results[0])->toHaveCount(1)
        ->and($source->incompleteKeys())->toBe([0])
        ->and($source->warnings())->not->toBe([]);
});

it('stops and warns when GitHub hands back the cursor it was just given', function () {
    $history = [];
    $source = new GitHubAdvisorySource(new Client(['handler' => sf1233Stack([
        sf1233GhPage('GHSA-aaaa-bbbb-cccc', true, 'c1'),
        sf1233GhPage('GHSA-dddd-eeee-ffff', true, 'c1'),
        sf1233GhPage('GHSA-dddd-eeee-ffff', true, 'c1'),
    ], $history)]), ['token' => 't']);

    $results = $source->queryBatch([new PackageData(name: 'monolog/monolog', version: '1.0.0', ecosystem: 'composer')]);

    expect($history)->toHaveCount(2)
        ->and($results[0])->toHaveCount(2)
        ->and($source->incompleteKeys())->toBe([0]);
});

it('stops and warns when a repository-advisory Link header points back at a fetched page', function () {
    $history = [];
    $page = fn () => new Response(200, ['Link' => '</repos/gumslone/GumCP/security-advisories?per_page=100>; rel="next"'], json_encode([[
        'ghsa_id' => 'GHSA-c2wp-qw9x-94g7', 'state' => 'published', 'summary' => 's', 'severity' => 'high',
        'html_url' => 'https://github.com/gumslone/GumCP/security/advisories/GHSA-c2wp-qw9x-94g7',
        'vulnerabilities' => [['package' => ['name' => 'gumslone/GumCP'], 'vulnerable_version_range' => '< 2.5.2', 'patched_versions' => '2.5.2']],
    ]]));
    $source = new GitHubAdvisorySource(new Client(['handler' => sf1233Stack([$page(), $page(), $page()], $history)]), ['token' => 't']);

    $results = $source->queryBatch([PackageData::fromArray(['name' => 'gumslone/GumCP', 'version' => '2.5.0', 'ecosystem' => 'github'])]);

    expect($history)->toHaveCount(1)
        ->and($results[0])->toHaveCount(1)
        ->and($source->incompleteKeys())->toBe([0]);
});

// ── 5. Snyk / OSS Index: an unbuildable purl in the batch ─────────────────

it('skips a package Snyk cannot build a purl for instead of failing the batch', function () {
    $history = [];
    $source = new SnykSource(new PurlBuilder, new Client(['handler' => sf1233Stack([
        new Response(200, [], json_encode(['data' => []])),
    ], $history)]), ['enabled' => true, 'api_token' => 't', 'org_id' => 'org-1']);

    $bad = new PackageData(name: 'thing', version: '1.0.0', ecosystem: '');
    $results = $source->queryBatch(['bad' => $bad, 'good' => new PackageData(name: 'lodash', version: '4.17.20', ecosystem: 'npm')]);

    expect($source->supports($bad))->toBeFalse()
        ->and($results)->toBe(['bad' => [], 'good' => []])
        ->and($history)->toHaveCount(1);
});

it('skips a package OSS Index cannot build a purl for instead of failing the batch', function () {
    $history = [];
    $source = new OssIndexSource(new PurlBuilder, null, ['handler' => sf1233Stack([
        new Response(200, [], json_encode([['coordinates' => 'pkg:npm/lodash@4.17.20', 'vulnerabilities' => []]])),
    ], $history)]);

    $bad = new PackageData(name: 'thing', version: '1.0.0', ecosystem: '');
    $results = $source->queryBatch(['bad' => $bad, 'good' => new PackageData(name: 'lodash', version: '4.17.20', ecosystem: 'npm')]);

    expect($source->supports($bad))->toBeFalse()
        ->and($results)->toBe(['bad' => [], 'good' => []])
        ->and($history)->toHaveCount(1);
});

// ── 6. Retry-After honoured beyond the back-off cap ───────────────────────

/**
 * The back-off (ms) the retry stack asks for before each retry; a recording
 * handler stands in for the network, so nothing really waits.
 *
 * @param  Response[]  $answers
 * @return int[]
 */
function sf1233Backoffs(array $answers, ?int $retryAfterMaxMs = null): array
{
    $delays = [];
    $stack = RetryHandlerFactory::stack(3, 500, retryAfterMaxMs: $retryAfterMaxMs);
    $stack->setHandler(function ($request, array $options) use (&$answers, &$delays) {
        $delays[] = (int) ($options['delay'] ?? 0);

        return Create::promiseFor(array_shift($answers));
    });
    (new Client(['handler' => $stack, 'http_errors' => false]))->get('https://api.test/x');

    return array_slice($delays, 1);
}

it('waits the Retry-After a 429 asks for, beyond the 10 s back-off cap', function () {
    $throttled = fn (string $after) => new Response(429, ['Retry-After' => $after]);

    expect(sf1233Backoffs([$throttled('60'), $throttled('60'), $throttled('60'), new Response(200)]))->toBe([60000, 60000, 60000])
        // capped at the separate Retry-After ceiling (60 s by default) …
        ->and(sf1233Backoffs([$throttled('3600'), new Response(200)]))->toBe([60000])
        // … which is configurable
        ->and(sf1233Backoffs([$throttled('90'), new Response(200)], retryAfterMaxMs: 120_000))->toBe([90000])
        // a short Retry-After is still taken as given
        ->and(sf1233Backoffs([$throttled('2'), new Response(200)]))->toBe([2000]);
});

it('reads the HTTP-date form of Retry-After', function () {
    $at = gmdate('D, d M Y H:i:s', time() + 30).' GMT';
    $delay = sf1233Backoffs([new Response(503, ['Retry-After' => $at]), new Response(200)])[0];

    expect($delay)->toBeGreaterThanOrEqual(28000)->toBeLessThanOrEqual(30000)
        // a date in the past: retry straight away, never a negative pause
        ->and(sf1233Backoffs([new Response(503, ['Retry-After' => 'Wed, 21 Oct 2015 07:28:00 GMT']), new Response(200)]))->toBe([0])
        ->and(RetryHandlerFactory::retryAfterMs('Sunday, 06-Nov-94 08:49:37 GMT', strtotime('1994-11-06 08:49:07 GMT')))->toBe(30000)
        ->and(RetryHandlerFactory::retryAfterMs('Sun Nov  6 08:49:37 1994', strtotime('1994-11-06 08:49:07 GMT')))->toBe(30000)
        // not a date: the regular back-off applies
        ->and(RetryHandlerFactory::retryAfterMs('tomorrow'))->toBeNull()
        ->and(sf1233Backoffs([new Response(503, ['Retry-After' => 'soon']), new Response(200)]))->toBe([500]);
});

// ── 7. fetchById sends the trimmed id ─────────────────────────────────────

it('requests the trimmed id from MITRE, VulnCheck and Red Hat', function () {
    $history = [];
    $mitre = new MitreCveSource(new Client(['handler' => sf1233Stack([new Response(404)], $history)]));
    expect($mitre->fetchById(' cve-2024-1234 '))->toBeNull()
        ->and($history[0]['request']->getUri()->getPath())->toBe('cve/CVE-2024-1234');

    $history = [];
    $vulncheck = new VulnCheckSource(new Client(['handler' => sf1233Stack([new Response(404)], $history)]), ['enabled' => true, 'api_token' => 't']);
    expect($vulncheck->fetchById(" CVE-2024-1234\n"))->toBeNull();
    parse_str($history[0]['request']->getUri()->getQuery(), $query);
    expect($query['cve'])->toBe('CVE-2024-1234');

    $history = [];
    $redhat = new RedHatSource(null, ['handler' => sf1233Stack([new Response(404)], $history)]);
    expect($redhat->fetchById(' CVE-2024-1234'))->toBeNull()
        ->and($history[0]['request']->getUri()->getPath())->toEndWith('cve/CVE-2024-1234.json');
});

// ── 8. RPM names keep their case ──────────────────────────────────────────

it('keeps the case of an RPM package name and lowercases only its vendor', function () {
    $purls = new PurlBuilder;

    expect($purls->build('rpm', 'NetworkManager', '1.0', 'Fedora'))->toBe('pkg:rpm/fedora/NetworkManager@1.0')
        ->and($purls->parse('pkg:rpm/Fedora/NetworkManager@1.0')['name'])->toBe('NetworkManager')
        ->and($purls->parse('pkg:rpm/Fedora/NetworkManager@1.0')['namespace'])->toBe('fedora')
        ->and($purls->checksum('pkg:rpm/fedora/NetworkManager@1.0'))->not->toBe($purls->checksum('pkg:rpm/fedora/networkmanager@1.0'))
        ->and(PackageData::fromPurl('pkg:rpm/redhat/NetworkManager@1.0')->name)->toBe('redhat/NetworkManager')
        // the types whose names the spec does fold stay folded
        ->and($purls->build('deb', 'Curl', '7.0', 'Debian'))->toBe('pkg:deb/debian/curl@7.0')
        ->and($purls->build('pypi', 'Django_Rest', '1.0'))->toBe('pkg:pypi/django-rest@1.0')
        ->and($purls->build('npm', 'Core', '1.0', '@Babel'))->toBe('pkg:npm/%40babel/core@1.0');
});

// ── 9. CPE versions are escaped ───────────────────────────────────────────

it('escapes a CPE 2.3 version so an epoch or "+" cannot shift the fields', function () {
    $resolver = new CpeResolver;
    $cpe = fn (string $version) => $resolver->resolveCpe23(new PackageData(name: 'foo/bar', version: $version, ecosystem: 'composer'));

    $epoch = $cpe('1:2.0');
    expect($epoch)->toBe('cpe:2.3:a:foo:bar:1\\:2.0:*:*:*:*:*:*:*')
        ->and(CpeResolver::split23($epoch))->toHaveCount(13)
        ->and($resolver->parse23($epoch)['version'])->toBe('1\\:2.0')
        ->and($resolver->parse23($epoch)['update'])->toBe('*')
        ->and($resolver->isValidCpe23($epoch))->toBeTrue()
        ->and($cpe('1.0+build.5'))->toBe('cpe:2.3:a:foo:bar:1.0\\+build.5:*:*:*:*:*:*:*')
        ->and($cpe('2.4.1-rc_1'))->toBe('cpe:2.3:a:foo:bar:2.4.1-rc_1:*:*:*:*:*:*:*')
        // "0" is a version, not "any"
        ->and($cpe('0'))->toBe('cpe:2.3:a:foo:bar:0:*:*:*:*:*:*:*')
        ->and($cpe('^1.6'))->toBe('cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*')
        ->and($resolver->resolveCpe22(new PackageData(name: 'foo/bar', version: '1:2.0+b1', ecosystem: 'composer')))->toBe('cpe:/a:foo:bar:1%3a2.0%2bb1')
        ->and($resolver->resolveCpe22(new PackageData(name: 'foo/bar', version: '0', ecosystem: 'composer')))->toBe('cpe:/a:foo:bar:0');
});

it('looks an epoch-versioned package up by vendor:product with NVD and CVE-Search', function () {
    $package = new PackageData(name: 'foo/bar', version: '1:2.0', ecosystem: 'composer');

    $history = [];
    $nvd = new NvdSource(new CpeResolver, null, new Client(['handler' => sf1233Stack([
        new Response(200, [], json_encode(['totalResults' => 0, 'vulnerabilities' => []])),
    ], $history)]), ['rate_limit_max' => 1000, 'min_interval' => 0]);
    $nvd->queryPackage($package);
    parse_str($history[0]['request']->getUri()->getQuery(), $query);
    expect($query['virtualMatchString'])->toBe('cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*');

    $history = [];
    $cveSearch = new CveSearchSource(new CpeResolver, null, new Client(['handler' => sf1233Stack([
        new Response(200, [], json_encode(['results' => [], 'total_count' => 0])),
    ], $history)]));
    $cveSearch->queryPackage($package);
    expect($history[0]['request']->getUri()->getPath())->toBe('search/foo/bar');
});
