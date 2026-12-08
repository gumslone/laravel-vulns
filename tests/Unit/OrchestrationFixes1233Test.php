<?php

/*
 * 1.23.3 orchestration / enrichment / export fixes: a merged record's
 * checksum covering every part, threat intel for every CVE a record carries,
 * change classification (reinstatement, disputes, reordered ranges, scores
 * per CVSS version) and schema-valid OSV / CycloneDX exports.
 */

use Gumslone\Vulns\ChangeImpact;
use Gumslone\Vulns\ChangeType;
use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Enrichment\ThreatEnricher;
use Gumslone\Vulns\Export\CycloneDxExporter;
use Gumslone\Vulns\Export\OpenVexExporter;
use Gumslone\Vulns\Export\OsvExporter;
use Gumslone\Vulns\Support\ArrayCache;
use Gumslone\Vulns\Testing\FakeSource;
use Gumslone\Vulns\VulnChange;
use Gumslone\Vulns\VulnSearch;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;

function of1233Pkg(string $version = '1.0.0'): PackageData
{
    return new PackageData(name: 'foo', version: $version, ecosystem: 'npm');
}

/** One record per source for CVE-2024-1000, each with its own payload checksum. */
function of1233Sources(string $nvdChecksum = 'nvd-1'): array
{
    return [
        new FakeSource('osv', ['foo' => [new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', aliases: ['CVE-2024-1000'], cvssV3Score: 7.5, rawDataChecksum: 'osv-1')]]),
        new FakeSource('nvd', ['foo' => [new VulnerabilityData('CVE-2024-1000', 'nvd', cvssV3Score: 7.5, rawDataChecksum: $nvdChecksum)]]),
        new FakeSource('euvd', ['foo' => [new VulnerabilityData('CVE-2024-1000', 'euvd', rawDataChecksum: 'euvd-1')]]),
    ];
}

function of1233Enricher(array $epss, array $kev): ThreatEnricher
{
    $stack = HandlerStack::create(new MockHandler([
        new Response(200, [], json_encode(['data' => $epss])),
        new Response(200, [], json_encode(['vulnerabilities' => $kev])),
    ]));

    return new ThreatEnricher(new Client(['handler' => $stack]), [], cache: new ArrayCache);
}

// Bug 1 — merged checksum

it('gives a merged record a checksum over every merged part, not only the base\'s', function () {
    $merged = (new VulnSearch(of1233Sources()))->filterByVersion(false)->search(of1233Pkg());
    // Only the non-base NVD payload changes.
    $updated = (new VulnSearch(of1233Sources('nvd-2')))->filterByVersion(false)->search(of1233Pkg());

    expect($merged)->toHaveCount(1)
        ->and($merged[0]->source)->toBe('osv')
        ->and($merged[0]->rawDataChecksum)->toBe(VulnerabilityData::combinedChecksum('osv-1', 'nvd-1', 'euvd-1'))
        ->and($updated[0]->rawDataChecksum)->not->toBe($merged[0]->rawDataChecksum);
});

it('keeps the merged checksum independent of the order the parts were merged in', function () {
    $sources = of1233Sources();
    $checksums = [];
    foreach ([[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] as $order) {
        $search = new VulnSearch(array_map(fn (int $i) => $sources[$i], $order));
        $checksums[] = $search->filterByVersion(false)->search(of1233Pkg())[0]->rawDataChecksum;
    }

    expect(array_unique($checksums))->toHaveCount(1);
});

it('folds the range lookup\'s payload into the completed record\'s checksum', function () {
    $search = function (string $lookupChecksum): VulnerabilityData {
        $mitre = new FakeSource('mitre', ['foo' => [new VulnerabilityData('CVE-2024-8888', 'mitre', affectedRanges: [['range' => '>=1.0']], rawDataChecksum: 'mitre-1')]]);
        $nvd = new FakeSource('nvd', ['zzz' => [new VulnerabilityData('CVE-2024-8888', 'nvd', affectedRanges: [['range' => '<3.0']], rawDataChecksum: $lookupChecksum)]]);
        $found = (new VulnSearch([$mitre, $nvd]))->completeRanges(['nvd'])->search(of1233Pkg('2.0'));
        expect($found)->toHaveCount(1);

        return $found[0];
    };

    expect($search('nvd-1')->rawDataChecksum)->toBe(VulnerabilityData::combinedChecksum('mitre-1', 'nvd-1'))
        ->and($search('nvd-2')->rawDataChecksum)->not->toBe($search('nvd-1')->rawDataChecksum);
});

// Bug 2 — every CVE of a record is enriched

it('marks a record known-exploited when ANY of its CVEs is in KEV, not only the first', function () {
    $enricher = of1233Enricher([], [['cveID' => 'CVE-2023-0002', 'dateAdded' => '2023-05-01', 'dueDate' => '2023-05-22']]);
    $out = $enricher->apply([[new VulnerabilityData('GO-2023-1234', 'osv', aliases: ['CVE-2023-0001', 'CVE-2023-0002'])]]);

    expect($out[0][0]->isKnownExploited)->toBeTrue()
        ->and($out[0][0]->kevSince?->format('Y-m-d'))->toBe('2023-05-01')
        ->and($out[0][0]->kevDueDate?->format('Y-m-d'))->toBe('2023-05-22');
});

it('takes the highest EPSS and the earliest KEV dates among a record\'s CVEs', function () {
    $enricher = of1233Enricher(
        [['cve' => 'CVE-2023-0001', 'epss' => '0.02', 'percentile' => '0.5'], ['cve' => 'CVE-2023-0002', 'epss' => '0.4', 'percentile' => '0.97']],
        [
            ['cveID' => 'CVE-2023-0001', 'dateAdded' => '2023-06-01', 'dueDate' => '2023-06-22', 'knownRansomwareCampaignUse' => 'Known'],
            ['cveID' => 'CVE-2023-0002', 'dateAdded' => '2023-05-01', 'dueDate' => '2023-07-01'],
        ],
    );
    $out = $enricher->apply(['k' => [new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'github', aliases: ['CVE-2023-0001', 'CVE-2023-0002'])]]);
    $vuln = $out['k'][0];

    expect($vuln->epssScore)->toBe(0.4)
        ->and($vuln->epssPercentile)->toBe(0.97)
        ->and($vuln->isKnownExploited)->toBeTrue()
        ->and($vuln->kevSince?->format('Y-m-d'))->toBe('2023-05-01')
        ->and($vuln->kevDueDate?->format('Y-m-d'))->toBe('2023-06-22')
        ->and($vuln->usedInRansomware)->toBeTrue();
});

// Bug 3 — change classification

it('classifies a reinstated advisory as a major change', function () {
    $change = VulnChange::between(
        new VulnerabilityData('CVE-2024-5555', 'nvd', cvssV3Score: 9.8, isWithdrawn: true),
        new VulnerabilityData('CVE-2024-5555', 'nvd', cvssV3Score: 9.8),
    );

    expect($change->has(ChangeType::Reinstated))->toBeTrue()
        ->and($change->has(ChangeType::Withdrawn))->toBeFalse()
        ->and($change->impact())->toBe(ChangeImpact::Major);
});

it('classifies a dispute being lifted as major and one being raised as minor', function () {
    $disputed = new VulnerabilityData('CVE-2024-5555', 'nvd', cvssV3Score: 9.8, isDisputed: true);
    $plain = new VulnerabilityData('CVE-2024-5555', 'nvd', cvssV3Score: 9.8);

    $lifted = VulnChange::between($disputed, $plain);
    $raised = VulnChange::between($plain, $disputed);

    expect($lifted->has(ChangeType::DisputeLifted))->toBeTrue()
        ->and($lifted->impact())->toBe(ChangeImpact::Major)
        ->and($raised->has(ChangeType::DisputeRaised))->toBeTrue()
        ->and($raised->impact())->toBe(ChangeImpact::Minor);
});

it('does not count reordered ranges (or reordered keys) as a range change', function () {
    $ranges = [['range' => '<1.0', 'source' => 'osv'], ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '2.0'], ['fixed' => '2.1']]]];
    $reordered = [['events' => [['introduced' => '2.0'], ['fixed' => '2.1']], 'type' => 'ECOSYSTEM'], ['source' => 'osv', 'range' => '<1.0']];

    $same = VulnChange::between(
        new VulnerabilityData('CVE-2024-6666', 'osv', affectedRanges: $ranges),
        new VulnerabilityData('CVE-2024-6666', 'osv', affectedRanges: $reordered),
    );
    $edited = VulnChange::between(
        new VulnerabilityData('CVE-2024-6666', 'osv', affectedRanges: $ranges),
        new VulnerabilityData('CVE-2024-6666', 'osv', affectedRanges: [$ranges[0], ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '2.0'], ['fixed' => '2.2']]]]),
    );

    expect($same->hasChanges())->toBeFalse()
        ->and($edited->has(ChangeType::RangesChanged))->toBeTrue();
});

it('classifies a v3 rescore even when both snapshots carry an unchanged v4 score', function () {
    $change = VulnChange::between(
        new VulnerabilityData('CVE-2024-7777', 'nvd', cvssV3Score: 9.8, cvssV4Score: 9.3),
        new VulnerabilityData('CVE-2024-7777', 'nvd', cvssV3Score: 5.3, cvssV4Score: 9.3),
    );
    $mixed = VulnChange::between(
        new VulnerabilityData('CVE-2024-7777', 'nvd', cvssV3Score: 9.8, cvssV4Score: 7.0),
        new VulnerabilityData('CVE-2024-7777', 'nvd', cvssV3Score: 5.3, cvssV4Score: 8.0),
    );

    expect($change->has(ChangeType::ScoreDecreased))->toBeTrue()
        ->and($change->isMajor())->toBeTrue()
        ->and($change->details['cvss_v3_score'])->toBe([9.8, 5.3])
        ->and($change->summary())->toContain('score decreased (9.8 → 5.3)')
        ->and($mixed->has(ChangeType::ScoreIncreased))->toBeTrue()
        ->and($mixed->has(ChangeType::ScoreDecreased))->toBeTrue()
        ->and($mixed->summary())->toContain('score increased (7 → 8)')
        ->and($mixed->summary())->toContain('score decreased (9.8 → 5.3)');
});

// Bug 4 — OSV export

it('exports one OSV affected entry per package instead of blending their timelines', function () {
    $vuln = new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', affectedRanges: [
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '1.0']], 'product' => 'pkg-a'],
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '5.0']], 'product' => 'pkg-b'],
    ], affectedEcosystems: ['npm']);

    expect(OsvExporter::export($vuln)['affected'])->toBe([
        ['package' => ['ecosystem' => 'npm', 'name' => 'pkg-a'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '1.0']]]]],
        ['package' => ['ecosystem' => 'npm', 'name' => 'pkg-b'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '5.0']]]]],
    ]);
});

it('names the exported package from the PackageData and keeps non-OSV ranges out of `ranges`', function () {
    $vuln = new VulnerabilityData('CVE-2024-9999', 'nvd', affectedRanges: [
        ['type' => 'SEMVER', 'events' => [['introduced' => '0'], ['fixed' => '2.0']], 'source' => 'nvd'],
        ['range' => '< 2.0'],
        ['type' => 'CPE', 'events' => [['introduced' => '0']], 'product' => 'acme:other'],
    ]);
    $affected = OsvExporter::export($vuln, new PackageData(name: 'foo', version: '1.0.0', ecosystem: 'composer'))['affected'];

    expect($affected[0])->toBe([
        'package' => ['ecosystem' => 'Packagist', 'name' => 'foo'],
        'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '0'], ['fixed' => '2.0']]]],
        'database_specific' => ['version_constraints' => ['< 2.0']],
    ])
        // Another product, ecosystem unknown: its own entry, never blended,
        // its unreadable range kept out of `ranges` but not dropped.
        ->and($affected[1])->toBe(['database_specific' => ['product' => 'acme:other', 'ranges' => [['type' => 'CPE', 'events' => [['introduced' => '0']]]]]]);
});

// Bug 5 — CycloneDX analysis state

it('maps OpenVEX statuses to CycloneDX analysis states and drops unknown values', function () {
    $state = fn (array $analysis) => CycloneDxExporter::export(exVuln1233(), [], $analysis)['analysis'] ?? [];

    expect($state(['state' => 'affected']))->toBe(['state' => 'exploitable'])
        ->and($state(['state' => 'under_investigation']))->toBe(['state' => 'in_triage'])
        ->and($state(['state' => 'fixed']))->toBe(['state' => 'resolved'])
        ->and($state(['state' => 'not_affected', 'justification' => 'vulnerable_code_not_in_execute_path']))
        ->toBe(['state' => 'not_affected', 'justification' => 'code_not_reachable'])
        ->and($state(['state' => 'false_positive', 'justification' => 'code_not_present']))
        ->toBe(['state' => 'false_positive', 'justification' => 'code_not_present'])
        ->and($state(['state' => 'meh', 'justification' => 'because', 'detail' => 'reviewed']))->toBe(['detail' => 'reviewed'])
        ->and($state(['state' => 'bogus']))->toBe([]);

    foreach (OpenVexExporter::STATUSES as $status) {
        expect(CycloneDxExporter::STATES)->toContain(CycloneDxExporter::OPENVEX_STATES[$status]);
    }
});

function exVuln1233(): VulnerabilityData
{
    return new VulnerabilityData('CVE-2030-1', 'osv', cvssV3Score: 9.8);
}
