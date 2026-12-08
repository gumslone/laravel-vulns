<?php

/*
 * CVE-2016-9840 (zlib, bundled in Boost < 1.78.0) was reported for Boost
 * 1.83.0: Vulnerability-Lookup's fkie_nvd copy lists 37 CPEs, and Apple's
 * "< 11" (iphone_os) matched "1.83.0" because the ranges carried no product.
 * The CVE.org copy, arriving first, held only a Siemens CADRA row, and its
 * copy won the dedup. Fixture modelled on the live answer for boost/boost.
 */

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Severity;
use Gumslone\Vulns\Sources\VulnerabilityLookupSource;
use Gumslone\Vulns\Support\CpeResolver;
use Gumslone\Vulns\Support\VersionRange;
use Gumslone\Vulns\VulnSearch;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;

/** One NVD cpeMatch entry. */
function cpsMatch(string $vendor, string $product, string $version = '*', array $bounds = []): array
{
    return ['vulnerable' => true, 'criteria' => "cpe:2.3:a:{$vendor}:{$product}:{$version}:*:*:*:*:*:*:*"] + $bounds;
}

/** An NVD-API-shaped record as the fkie_nvd feed stores it. */
function cpsNvdRecord(string $id, array $matches, ?float $primaryV31 = null): array
{
    $record = [
        'id' => $id,
        'published' => '2016-12-05T16:59:00.173',
        'descriptions' => [['lang' => 'en', 'value' => "Summary {$id}"]],
        'configurations' => [['nodes' => [['operator' => 'OR', 'negate' => false, 'cpeMatch' => $matches]]]],
    ];
    if ($primaryV31 !== null) {
        $record['metrics'] = ['cvssMetricV31' => [
            ['type' => 'Secondary', 'cvssData' => ['baseScore' => 5.0, 'vectorString' => 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L']],
            ['type' => 'Primary', 'cvssData' => ['baseScore' => $primaryV31, 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H']],
        ]];
    }

    return $record;
}

/** @param  array<string, array<int, array{0: string, 1: array}>>  $feeds */
function cpsSource(array $feeds): VulnerabilityLookupSource
{
    $body = json_encode(['results' => $feeds, 'total_count' => array_sum(array_map('count', $feeds))]);
    $client = new Client(['handler' => HandlerStack::create(new MockHandler(array_fill(0, 4, fn () => new Response(200, [], $body))))]);

    return new VulnerabilityLookupSource(new CpeResolver, null, $client, ['enabled' => true]);
}

function cpsBoost(string $version): PackageData
{
    return new PackageData(name: 'boost', version: $version, ecosystem: 'generic', cpe23: "cpe:2.3:a:boost:boost:{$version}:*:*:*:*:*:*:*");
}

/** The boost/boost answer: the CVE.org copy first, then the fkie_nvd copies. */
function cpsBoostFeeds(): array
{
    $cve9840Org = [
        'cveMetadata' => ['cveId' => 'CVE-2016-9840', 'state' => 'PUBLISHED', 'datePublished' => '2017-05-23T03:56:00'],
        'containers' => [
            'cna' => [
                'descriptions' => [['lang' => 'en', 'value' => 'inftrees.c in zlib 1.2.8 might allow ...']],
                'affected' => [['vendor' => 'n/a', 'product' => 'n/a', 'versions' => [['version' => 'n/a', 'status' => 'affected']]]],
            ],
            'adp' => [['affected' => [['vendor' => 'siemens', 'product' => 'CADRA', 'defaultStatus' => 'unknown',
                'versions' => [['version' => '0', 'lessThan' => 'V2511', 'status' => 'affected', 'versionType' => 'custom']]]]]],
        ],
    ];
    $otherProductOnly = [
        'cveMetadata' => ['cveId' => 'CVE-2099-0001', 'state' => 'PUBLISHED'],
        'containers' => ['cna' => ['affected' => [['vendor' => 'acme', 'product' => 'widget',
            'versions' => [['version' => '0', 'lessThan' => '9.0', 'status' => 'affected']]]]]],
    ];

    return [
        'cvelistv5' => [['cve-2016-9840', $cve9840Org], ['cve-2099-0001', $otherProductOnly]],
        'fkie_nvd' => [
            ['fkie_cve-2016-9840', cpsNvdRecord('CVE-2016-9840', [
                cpsMatch('boost', 'boost', '*', ['versionEndExcluding' => '1.78.0']),
                cpsMatch('zlib', 'zlib', '*', ['versionStartIncluding' => '1.2.0.6', 'versionEndExcluding' => '1.2.9']),
                cpsMatch('apple', 'iphone_os', '*', ['versionEndExcluding' => '11']),
                cpsMatch('apple', 'tvos', '*', ['versionEndExcluding' => '11.0']),
                cpsMatch('apple', 'watchos', '*', ['versionEndExcluding' => '4']),
                cpsMatch('debian', 'debian_linux', '8.0'),
                cpsMatch('oracle', 'jdk', '1.6.0'),
            ], 8.8)],
            ['fkie_cve-2013-0252', cpsNvdRecord('CVE-2013-0252', array_map(
                fn (string $v) => cpsMatch('boost', 'boost', $v), ['1.48.0', '1.49.0', '1.50.0', '1.51.0', '1.52.0'],
            ), 7.5)],
            ['fkie_cve-2008-0171', cpsNvdRecord('CVE-2008-0171', [
                cpsMatch('boost', 'boost', '1.33'), cpsMatch('boost', 'boost', '1.34'), cpsMatch('boost', 'boost_regex_library'),
            ])],
        ],
    ];
}

/** @return array<string, VulnerabilityData> */
function cpsParsed(): array
{
    $byId = [];
    foreach (cpsSource(cpsBoostFeeds())->queryBatch(['q' => cpsBoost('1.73.0')])['q'] as $vuln) {
        $byId[$vuln->vulnId] = $vuln;
    }

    return $byId;
}

it('tags NVD configuration ranges with their product', function () {
    $ranges = cpsParsed()['CVE-2016-9840']->affectedRanges;

    expect(array_unique(array_column($ranges, 'product')))->toContain('boost:boost', 'zlib:zlib', 'apple:iphone_os')
        ->and(array_column(VersionRange::relevantTo($ranges, 'boost'), 'range'))->toBe(['< 1.78.0']);
});

it("takes a CVE's ranges from the copy that names the queried product, not from the first one", function () {
    // The CVE.org copy comes first and names only Siemens CADRA (< V2511).
    expect(array_column(cpsParsed()['CVE-2016-9840']->affectedRanges, 'range'))->not->toContain('< V2511');
});

it("fills the kept copy's missing score and text from a later copy", function () {
    $vuln = cpsParsed()['CVE-2016-9840'];

    // Metadata of the first (CVE.org) copy, NVD's Primary score from fkie_nvd.
    expect($vuln->summary)->toBe('inftrees.c in zlib 1.2.8 might allow ...')
        ->and($vuln->cvssV3Score)->toBe(8.8)
        ->and($vuln->cvssV3Vector)->toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H')
        ->and($vuln->severity)->toBe(Severity::High);
});

it('reads NVD-shaped records: top-level metrics (Primary preferred) and descriptions', function () {
    $vuln = cpsParsed()['CVE-2013-0252'];

    expect($vuln->cvssV3Score)->toBe(7.5)
        ->and($vuln->severity)->toBe(Severity::High)
        ->and($vuln->summary)->toBe('Summary CVE-2013-0252');
});

it("reads a record naming only another product as can't-tell, not as affected", function () {
    $ranges = cpsParsed()['CVE-2099-0001']->affectedRanges;

    expect($ranges[0]['product'] ?? null)->toBe('acme:widget')
        ->and(VersionRange::isVulnerable('1.73.0', VersionRange::relevantTo($ranges, 'boost')))->toBeNull();
});

it('judges each Boost version by Boost\'s own range end to end', function () {
    $packages = ['1.73.0' => cpsBoost('1.73.0'), '1.75.0' => cpsBoost('1.75.0'), '1.83.0' => cpsBoost('1.83.0')];
    $results = (new VulnSearch([cpsSource(cpsBoostFeeds())]))->searchBatch($packages);
    $ids = fn (string $version) => array_map(fn ($vuln) => $vuln->vulnId, $results[$version] ?? []);

    expect($ids('1.73.0'))->toContain('CVE-2016-9840')->not->toContain('CVE-2013-0252')
        ->and($ids('1.75.0'))->toContain('CVE-2016-9840')
        ->and($ids('1.83.0'))->not->toContain('CVE-2016-9840')
        // CVE-2008-0171 names boost:boost 1.33 / 1.34 itself: the sibling
        // boost_regex_library "*" does not decide about boost (1.23.2).
        ->and($ids('1.83.0'))->not->toContain('CVE-2008-0171')
        // Kept: the record that names only another product (can't tell).
        ->and($ids('1.83.0'))->toContain('CVE-2099-0001');
});

it("lets a record's exact product decide, not a sibling whose name contains it", function () {
    $r = fn (string $range, ?string $product = null) => ['range' => $range, 'source' => 'test'] + ($product !== null ? ['product' => $product] : []);
    $kept = fn (array $ranges, string $package) => array_column(VersionRange::relevantTo($ranges, $package), 'range');

    // CVE-2008-0171 as NVD lists it.
    expect($kept([$r('= 1.33', 'boost:boost'), $r('= 1.34', 'boost:boost'), $r('*', 'boost:boost_regex_library')], 'boost'))->toBe(['= 1.33', '= 1.34'])
        ->and($kept([$r('< 2.15.0', 'apache:log4j'), $r('< 2.17.0', 'apache:log4j-core')], 'log4j'))->toBe(['< 2.15.0'])
        ->and($kept([$r('< 1.0'), $r('= 1.33', 'boost:boost'), $r('*', 'boost:boost_regex_library')], 'boost'))->toBe(['< 1.0', '= 1.33'])
        ->and($kept([$r('= 1.33', 'Boost:Boost'), $r('*', 'boost:boost_regex_library')], 'BOOST'))->toBe(['= 1.33'])
        ->and($kept([$r('< 2.5', 'prasathmani:tiny_file_manager'), $r('*', 'prasathmani:tiny_file_manager_pro')], 'prasathmani/tinyfilemanager'))->toBe(['< 2.5'])
        // Unchanged: the fuzzy match is still the fallback when no range names the package itself …
        ->and($kept([$r('< 2.17.0', 'apache:log4j-core')], 'log4j'))->toBe(['< 2.17.0'])
        ->and($kept([$r('*', 'boost:boost_regex_library')], 'boost'))->toBe(['*'])
        // … only other products is still "can't tell", and untagged ranges still all count.
        ->and($kept([$r('< 11', 'apple:macos')], 'boost'))->toBe([])
        ->and($kept([$r('< 1.0'), $r('>= 2.0, < 2.1')], 'boost'))->toBe(['< 1.0', '>= 2.0, < 2.1'])
        ->and(VersionRange::exactProduct('boost:boost', 'boost'))->toBeTrue()
        ->and(VersionRange::exactProduct('boost:boost_regex_library', 'boost'))->toBeFalse()
        ->and(VersionRange::exactProduct('', 'boost'))->toBeFalse();
});

it('judges a log4j query by log4j, a log4j-core query by log4j-core, in one record', function () {
    $ranges = [
        ['range' => '>= 2.0, < 2.15.0', 'product' => 'apache:log4j', 'source' => 'test'],
        ['range' => '< 2.17.0', 'product' => 'apache:log4j-core', 'source' => 'test'],
    ];

    expect(VersionRange::isVulnerable('2.16.0', VersionRange::relevantTo($ranges, 'log4j')))->toBeFalse()
        ->and(VersionRange::isVulnerable('2.16.0', VersionRange::relevantTo($ranges, 'org.apache.logging.log4j:log4j-core')))->toBeTrue();
});

it('lets an unbounded match speak only for its own product, not blank the whole record', function () {
    // Before, any unbounded cpeMatch (debian_linux:*) made the record
    // undeterminable — even with boost's own "< 1.78.0" right next to it.
    $source = cpsSource(['fkie_nvd' => [['fkie_cve-2016-9840', cpsNvdRecord('CVE-2016-9840', [
        cpsMatch('boost', 'boost', '*', ['versionEndExcluding' => '1.78.0']),
        cpsMatch('debian', 'debian_linux'),
    ])]]]);
    $ranges = $source->queryBatch(['q' => cpsBoost('1.83.0')])['q'][0]->affectedRanges;

    expect(VersionRange::isVulnerable('1.83.0', VersionRange::relevantTo($ranges, 'boost')))->toBeFalse()
        ->and(VersionRange::isVulnerable('1.0', VersionRange::relevantTo($ranges, 'debian_linux')))->toBeTrue();
});

it('matches a CPE product to a package name spelled without its separators', function () {
    // Found live: Tiny File Manager's records are tagged with the very CPE
    // the package was looked up by, prasathmani:tiny_file_manager, and the
    // package is prasathmani/tinyfilemanager.
    $source = cpsSource(['cvelistv5' => [['cve-2025-15138', [
        'cveMetadata' => ['cveId' => 'CVE-2025-15138', 'state' => 'PUBLISHED'],
        'containers' => ['cna' => ['affected' => [['vendor' => 'prasathmani', 'product' => 'Tiny File Manager',
            'cpes' => ['cpe:2.3:a:prasathmani:tiny_file_manager:*:*:*:*:*:*:*:*'],
            'versions' => [['version' => '0', 'lessThanOrEqual' => '2.6', 'status' => 'affected']]]]]],
    ]]]]);
    $package = new PackageData(name: 'prasathmani/tinyfilemanager', version: '2.6', ecosystem: 'composer', cpe23: 'cpe:2.3:a:prasathmani:tiny_file_manager:2.6:*:*:*:*:*:*:*');
    $ranges = $source->queryBatch(['q' => $package])['q'][0]->affectedRanges;

    expect($ranges[0]['product'])->toBe('prasathmani:tiny_file_manager')
        ->and(VersionRange::isVulnerable('2.6', VersionRange::relevantTo($ranges, $package->name)))->toBeTrue()
        ->and(VersionRange::isVulnerable('2.6.1', VersionRange::relevantTo($ranges, $package->name)))->toBeFalse()
        ->and(VersionRange::sameProduct('tiny_file_manager', 'tinyfilemanager'))->toBeTrue()
        ->and(VersionRange::sameProduct('socket.io', 'socketio'))->toBeTrue()
        ->and(VersionRange::sameProduct('tiny_file_manager', 'file-manager'))->toBeTrue()  // word-boundary containment, as before
        ->and(VersionRange::sameProduct('tinyfile', 'tinyfilemanager'))->toBeFalse();
});
