<?php

declare(strict_types=1);

use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Support\VersionRange;

it("recommends the package's own fix from a multi-package advisory", function () {
    $vuln = new VulnerabilityData(
        vulnId: 'GHSA-dto0-scop-0001', source: 'osv',
        affectedRanges: [
            ['type' => 'SEMVER', 'events' => [['introduced' => '5.0.0'], ['fixed' => '5.4.21']], 'product' => 'vite'],
            ['type' => 'SEMVER', 'events' => [['introduced' => '0'], ['fixed' => '2.14.0']], 'product' => 'vite-plus'],
        ],
        fixedVersions: ['npm:2.14.0', 'npm:5.4.21', 'npm:9.9.9'],
    );

    expect($vuln->recommendedFix('2.0.0', 'vite-plus', 'npm'))->toBe('2.14.0')
        ->and($vuln->recommendedFix('5.4.20', 'vite', 'npm'))->toBe('5.4.21')
        // A fix no range attributes (another source's) stays a candidate.
        ->and(VersionRange::fixedVersionsFor($vuln->fixedVersions, $vuln->affectedRanges, 'vite'))->toBe(['npm:5.4.21', 'npm:9.9.9'])
        // Without a package name the pooled list is used, as before.
        ->and($vuln->recommendedFix('2.0.0'))->toBe('2.14.0');
});

it("reads a record about another language's same-named library as not affecting the package", function () {
    $vuln = new VulnerabilityData(
        vulnId: 'CVE-2026-54522', source: 'nvd',
        affectedRanges: [['range' => '< 1.8.2', 'product' => 'msgpack:msgpack', 'source' => 'nvd', 'platform' => 'ruby']],
    );

    expect($vuln->affects('1.1.2', 'msgpack', 'pip'))->toBeFalse()
        ->and($vuln->affects('1.7.0', 'msgpack', 'gem'))->toBeTrue()
        // Unknown ecosystem: the platform is not judged.
        ->and($vuln->affects('1.1.2', 'msgpack'))->toBeTrue()
        // A platform that is not a language runtime says nothing about the registry.
        ->and(VersionRange::onlyOtherPlatforms([['range' => '*', 'product' => 'a:msgpack', 'platform' => 'wordpress']], 'msgpack', 'pip'))->toBeFalse();
});
