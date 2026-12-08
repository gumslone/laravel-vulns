<?php

/*
 * 1.23.2 orchestration fixes: the merge, range completion, withdrawn flags,
 * coverage and per-package fixes — each a way an advisory for a vulnerable
 * package could be lost, or a gap read as "clean".
 */

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Export\SarifExporter;
use Gumslone\Vulns\Sources\AbstractSource;
use Gumslone\Vulns\Testing\FakeSource;
use Gumslone\Vulns\VulnSearch;

function ofPkg(string $version = '1.0.0', string $name = 'foo', string $ecosystem = 'npm'): PackageData
{
    return new PackageData(name: $name, version: $version, ecosystem: $ecosystem);
}

it('pools every merged record\'s ranges instead of keeping only the base\'s', function () {
    // GitHub sends one record per vulnerable range of one GHSA.
    $github = new FakeSource('github', ['foo' => [
        new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'github', aliases: ['CVE-2024-1000'], affectedRanges: [['range' => '< 1.2.5']]),
        new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'github', aliases: ['CVE-2024-1000'], affectedRanges: [['range' => '>= 2.0.0, < 2.0.3']]),
    ]]);
    $nvd = new FakeSource('nvd', ['foo' => [new VulnerabilityData('CVE-2024-1000', 'nvd', affectedRanges: [['range' => '< 1.2.5']])]]);

    $merged = (new VulnSearch([$github, $nvd]))->filterByVersion(false)->search(ofPkg('2.0.1'));

    expect($merged)->toHaveCount(1)
        ->and(array_column($merged[0]->affectedRanges, 'range'))->toBe(['< 1.2.5', '>= 2.0.0, < 2.0.3'])   // deduplicated
        ->and($merged[0]->affects('2.0.1', 'foo'))->toBeTrue()
        ->and((new VulnSearch([$github, $nvd]))->search(ofPkg('2.0.1')))->toHaveCount(1);
});

it('lets a by-id range lookup bound only the "fix unknown" ranges, never overrule a bounded one', function () {
    // P11: mitre ">= 1.0" + EUVD "< 2.5" + NVD-by-id "< 1.16.0" — foo@2.0 is inside EUVD's range.
    $sources = fn (array $euvdRanges) => [
        new FakeSource('mitre', ['foo' => [new VulnerabilityData('CVE-2024-8888', 'mitre', affectedRanges: [['range' => '>=1.0']])]]),
        new FakeSource('euvd', ['foo' => [new VulnerabilityData('CVE-2024-8888', 'euvd', affectedRanges: $euvdRanges)]]),
        new FakeSource('nvd', ['zzz' => [new VulnerabilityData('CVE-2024-8888', 'nvd', affectedRanges: [['range' => '<1.16.0']])]]),
    ];

    $kept = (new VulnSearch($sources([['range' => '<2.5']])))->completeRanges(['nvd'])->search(ofPkg('2.0'));
    // One record, both kinds: the bounded "< 0.5" stays, the open-ended ">= 1.0" is what NVD bounds.
    $bounded = (new VulnSearch([
        new FakeSource('mitre', ['foo' => [new VulnerabilityData('CVE-2024-8888', 'mitre', affectedRanges: [['range' => '>=1.0'], ['range' => '<0.5']])]]),
        new FakeSource('nvd', ['zzz' => [new VulnerabilityData('CVE-2024-8888', 'nvd', affectedRanges: [['range' => '<1.16.0']])]]),
    ]))->completeRanges(['nvd']);

    expect($kept)->toHaveCount(1)
        ->and(array_column($kept[0]->affectedRanges, 'range'))->toContain('<2.5')
        ->and($bounded->search(ofPkg('2.0')))->toBe([])
        ->and(array_column($bounded->search(ofPkg('1.2'))[0]->affectedRanges, 'range'))->toBe(['<0.5', '<1.16.0']);
});

it('marks a merged advisory withdrawn only when every merged record is, and says who withdrew', function () {
    // P2: a withdrawn duplicate GHSA shares the CVE alias of a live one.
    $osv = new FakeSource('osv', ['foo' => [
        new VulnerabilityData('GHSA-real-real-real', 'osv', aliases: ['CVE-2024-2222'], cvssV3Score: 9.8),
        new VulnerabilityData('GHSA-dupe-dupe-dupe', 'osv', aliases: ['CVE-2024-2222'], isWithdrawn: true),
    ]]);
    $gone = new FakeSource('osv', ['foo' => [
        new VulnerabilityData('GHSA-real-real-real', 'osv', aliases: ['CVE-2024-2222'], isWithdrawn: true),
        new VulnerabilityData('CVE-2024-2222', 'nvd', isWithdrawn: true),
    ]]);

    $live = (new VulnSearch([$osv]))->search(ofPkg());
    $withdrawn = (new VulnSearch([$gone]))->search(ofPkg());

    expect($live)->toHaveCount(1)
        ->and($live[0]->isWithdrawn)->toBeFalse()
        ->and($live[0]->extra['withdrawn_by'])->toBe(['osv' => ['GHSA-dupe-dupe-dupe']])
        ->and(VulnerabilityData::fromArray(json_decode(json_encode($live[0]), true))->extra['withdrawn_by'])->toBe(['osv' => ['GHSA-dupe-dupe-dupe']])
        ->and($withdrawn)->toHaveCount(1)
        ->and($withdrawn[0]->isWithdrawn)->toBeTrue()
        ->and($withdrawn[0]->extra['withdrawn_by'])->toBe(['osv' => ['GHSA-real-real-real'], 'nvd' => ['CVE-2024-2222']]);
});

it('counts every package a source was asked about as failed when its warning names none', function () {
    // P10: NVD-style truncation warning without input keys.
    $src = new class extends AbstractSource
    {
        public function __construct()
        {
            $this->boot([], null);
        }

        public function name(): string
        {
            return 'nvd';
        }

        public function queryBatch(array $packages): array
        {
            $this->warn('results for foo truncated at 2000 CVEs');

            return array_map(fn () => [], $packages);
        }

        public function fetchById(string $id): ?VulnerabilityData
        {
            return null;
        }
    };

    $report = (new VulnSearch([$src, new FakeSource('osv')]))->report(['a' => ofPkg(), 'b' => ofPkg(name: 'bar')]);

    expect($report->coverage['a'])->toBe(['queried' => ['osv'], 'skipped' => [], 'failed' => ['nvd']])
        ->and($report->isConclusive('a'))->toBeFalse()
        ->and($report->isConclusive('b'))->toBeFalse()
        ->and($report->errors)->toHaveKey('nvd');
});

it('drops an advisory every range of which is bound to another language runtime, but only with the version filter on', function () {
    $ruby = new VulnerabilityData('CVE-2024-7777', 'nvd', affectedRanges: [['range' => '< 9.0', 'product' => 'msgpack', 'platform' => 'ruby']]);
    $sources = [new FakeSource('nvd', ['msgpack' => [$ruby]])];
    $pypi = ofPkg('1.0.0', 'msgpack', 'pypi');

    expect((new VulnSearch($sources))->search($pypi))->toBe([])
        ->and((new VulnSearch($sources))->search(new PackageData(name: 'msgpack', version: null, ecosystem: 'pypi')))->toBe([])
        ->and((new VulnSearch($sources))->search(ofPkg('1.0.0', 'msgpack', 'gem')))->toHaveCount(1)
        ->and((new VulnSearch($sources))->filterByVersion(false)->search($pypi))->toHaveCount(1);
});

it('re-merges records an alias completion links', function () {
    // P1: NVD's CVE gains GHSA-x from OSV by id; Snyk reported GHSA-x on its own.
    $nvd = new FakeSource('nvd', ['foo' => [new VulnerabilityData('CVE-2024-1111', 'nvd', cvssV3Score: 7.5)]]);
    $snyk = new FakeSource('snyk', ['foo' => [new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'snyk', severity: 'high')]]);
    $osv = new FakeSource('osv', ['zzz' => [new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', aliases: ['CVE-2024-1111'])]]);

    $found = (new VulnSearch([$nvd, $snyk, $osv]))->completeAliases(['osv'])->search(ofPkg());

    expect($found)->toHaveCount(1)
        ->and($found[0]->vulnId)->toBe('CVE-2024-1111')
        ->and($found[0]->aliases)->toBe(['GHSA-aaaa-bbbb-cccc']);
});

it('carries coverage back from latest() and refresh()', function () {
    // P4: the shared instance kept the previous batch's coverage.
    $search = new VulnSearch([new FakeSource('osv', ['foo' => [new VulnerabilityData('CVE-2024-3333', 'osv')]])]);
    $search->report(['k' => ofPkg()]);
    $search->latest('CVE-2024-3333');

    expect(array_keys($search->coverage()))->toBe(['CVE-2024-3333'])
        ->and($search->coverage()['CVE-2024-3333']['queried'])->toBe(['osv']);
});

it('offers only the package\'s own fix in SARIF, not a sibling package\'s', function () {
    $vuln = new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', severity: 'high', fixedVersions: ['2.14.0', '5.4.21'], affectedRanges: [
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '5.4.21']], 'product' => 'vite'],
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '2.14.0']], 'product' => 'vite-plus'],
    ]);

    $sarif = SarifExporter::export(['k' => ofPkg('1.0.0', 'vite')], ['k' => [$vuln]]);

    expect($sarif['runs'][0]['results'][0]['message']['text'])->toContain('upgrade to 5.4.21')->not->toContain('2.14.0');
});
