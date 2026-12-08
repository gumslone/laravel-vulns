<?php

/*
 * 1.23.3 follow-ups: CPEs split at unquoted colons only (NVD ranges,
 * PackageData::fromCpe), EUVD ids trimmed before the lookup, and a v2-only
 * record rated on the v2 scale by every source and the CycloneDX export.
 */

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Export\CycloneDxExporter;
use Gumslone\Vulns\Severity;
use Gumslone\Vulns\Sources\EuvdSource;
use Gumslone\Vulns\Sources\NvdSource;
use Gumslone\Vulns\Sources\OsvSource;
use Gumslone\Vulns\Support\CpeResolver;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;

function fu1233Client(array $responses, array &$history = []): Client
{
    $stack = HandlerStack::create(new MockHandler($responses));
    $stack->push(Middleware::history($history));

    return new Client(['handler' => $stack]);
}

function fu1233Nvd(array $cve): NvdSource
{
    return new NvdSource(new CpeResolver, null, fu1233Client([
        new Response(200, [], json_encode(['vulnerabilities' => [['cve' => $cve + [
            'descriptions' => [['lang' => 'en', 'value' => 'x']],
        ]]]])),
    ]), ['rate_limit_max' => 1000]);
}

it('keeps an escaped epoch colon inside the CPE version of an NVD range', function () {
    $vuln = fu1233Nvd([
        'id' => 'CVE-2031-1',
        'configurations' => [['nodes' => [['cpeMatch' => [[
            'vulnerable' => true,
            'criteria' => 'cpe:2.3:a:acme:widget:1\:2.0:*:*:*:*:ruby:*:*',
        ]]]]]],
    ])->fetchById('CVE-2031-1');

    expect($vuln->affectedRanges)->toHaveCount(1)
        ->and($vuln->affectedRanges[0]['range'])->toBe('= 1:2.0')
        ->and($vuln->affectedRanges[0]['product'])->toBe('acme:widget')
        ->and($vuln->affectedRanges[0]['platform'] ?? null)->toBe('ruby');
});

it('reads an escaped CPE version as one value in PackageData::fromCpe()', function () {
    $pkg = PackageData::fromCpe('cpe:2.3:a:acme:widget:1\:2.0:*:*:*:*:*:*:*');

    expect($pkg->name)->toBe('widget')
        ->and($pkg->version)->toBe('1:2.0');
});

it('trims and uppercases an EUVD id before looking it up', function () {
    $history = [];
    $euvd = new EuvdSource(fu1233Client([new Response(200, [], json_encode([
        'id' => 'EUVD-2031-2', 'description' => 'x',
    ]))], $history));

    $vuln = $euvd->fetchById("  euvd-2031-2\n");

    expect($vuln?->vulnId)->toBe('EUVD-2031-2')
        ->and($history)->toHaveCount(1)
        ->and(urldecode($history[0]['request']->getUri()->getQuery()))->toBe('id=EUVD-2031-2');
});

it('rates a v2-only NVD record on the v2 scale, which has no Critical band', function () {
    $v2Only = fu1233Nvd([
        'id' => 'CVE-2031-3',
        'metrics' => ['cvssMetricV2' => [['cvssData' => ['baseScore' => 10.0, 'vectorString' => 'AV:N/AC:L/Au:N/C:C/I:C/A:C']]]],
    ])->fetchById('CVE-2031-3');

    $withV3 = fu1233Nvd([
        'id' => 'CVE-2031-4',
        'metrics' => [
            'cvssMetricV31' => [['cvssData' => ['baseScore' => 9.8, 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H']]],
            'cvssMetricV2' => [['cvssData' => ['baseScore' => 10.0, 'vectorString' => 'AV:N/AC:L/Au:N/C:C/I:C/A:C']]],
        ],
    ])->fetchById('CVE-2031-4');

    expect($v2Only->severity)->toBe(Severity::High)
        ->and($withV3->severity)->toBe(Severity::Critical);
});

it('rates a v2-only OSV record on the v2 scale', function () {
    $vuln = (new OsvSource)->mapOsvRecord([
        'id' => 'GHSA-2031-0005',
        'severity' => [['type' => 'CVSS_V2', 'score' => 'AV:N/AC:L/Au:N/C:C/I:C/A:C']],
    ]);

    expect($vuln->cvssV2Score)->toBe(10.0)
        ->and($vuln->severity)->toBe(Severity::High);
});

it('labels a CVSSv2 rating on the v2 scale in the CycloneDX export', function () {
    $vuln = new VulnerabilityData(
        vulnId: 'CVE-2031-6', source: 'nvd',
        cvssV3Score: 9.8, cvssV3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        cvssV2Score: 10.0, cvssV2Vector: 'AV:N/AC:L/Au:N/C:C/I:C/A:C',
    );

    $ratings = collect(CycloneDxExporter::export($vuln)['ratings'])->keyBy('method');

    expect($ratings['CVSSv31']['severity'])->toBe('critical')
        ->and($ratings['CVSSv2']['severity'])->toBe('high');
});
