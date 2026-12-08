<?php

/*
 * 1.23.4: GitHub's registry GraphQL paging has a page cap and stops on a
 * cursor it already followed; a merge keeps the modifiers put on a part's
 * inferred CVSS vector.
 */

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Sources\GitHubAdvisorySource;
use Gumslone\Vulns\Testing\FakeSource;
use Gumslone\Vulns\VulnSearch;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;

function fu1234Client(array $responses, array &$history): Client
{
    $stack = HandlerStack::create(new MockHandler($responses));
    $stack->push(Middleware::history($history));

    return new Client(['handler' => $stack]);
}

function fu1234GhPage(string $ghsaId, bool $hasNextPage, ?string $endCursor): Response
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

function fu1234Monolog(): PackageData
{
    return new PackageData(name: 'monolog/monolog', version: '1.0.0', ecosystem: 'composer');
}

it('stops GitHub paging when a cursor comes back after another page (A → B → A)', function () {
    $history = [];
    $source = new GitHubAdvisorySource(fu1234Client([
        fu1234GhPage('GHSA-aaaa-aaaa-aaaa', true, 'A'),
        fu1234GhPage('GHSA-bbbb-bbbb-bbbb', true, 'B'),
        fu1234GhPage('GHSA-cccc-cccc-cccc', true, 'A'),
        fu1234GhPage('GHSA-bbbb-bbbb-bbbb', true, 'B'),
    ], $history), ['token' => 't']);

    $results = $source->queryBatch([fu1234Monolog()]);

    expect($history)->toHaveCount(3)
        ->and($results[0])->toHaveCount(3)
        ->and($source->incompleteKeys())->toBe([0]);
});

it('caps GitHub GraphQL paging at graphql_max_pages and reports the package incomplete', function () {
    $history = [];
    $source = new GitHubAdvisorySource(fu1234Client([
        fu1234GhPage('GHSA-aaaa-aaaa-aaaa', true, 'c1'),
        fu1234GhPage('GHSA-bbbb-bbbb-bbbb', true, 'c2'),
        fu1234GhPage('GHSA-cccc-cccc-cccc', true, 'c3'),
    ], $history), ['token' => 't', 'graphql_max_pages' => 2]);

    $results = $source->queryBatch([fu1234Monolog()]);

    expect($history)->toHaveCount(2)
        ->and($results[0])->toHaveCount(2)
        ->and($source->incompleteKeys())->toBe([0])
        ->and(implode(' ', array_map(fn ($w) => is_array($w) ? json_encode($w) : (string) $w, $source->warnings())))->toContain('truncated at 2 pages');
});

it('reads a feed that ends within the cap as complete', function () {
    $history = [];
    $source = new GitHubAdvisorySource(fu1234Client([
        fu1234GhPage('GHSA-aaaa-aaaa-aaaa', true, 'c1'),
        fu1234GhPage('GHSA-bbbb-bbbb-bbbb', false, null),
    ], $history), ['token' => 't', 'graphql_max_pages' => 2]);

    $results = $source->queryBatch([fu1234Monolog()]);

    expect($history)->toHaveCount(2)
        ->and($results[0])->toHaveCount(2)
        ->and($source->incompleteKeys())->toBe([]);
});

it('keeps the modifiers on a part\'s inferred vector through a merge', function () {
    $osv = (new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', aliases: ['CVE-2024-1000'], cvssV3Score: 7.5))
        ->withCvssModifiers(['E' => 'U', 'CR' => 'H'], 3);
    $nvd = new VulnerabilityData('CVE-2024-1000', 'nvd', cvssV3Score: 7.5);

    $merged = (new VulnSearch([
        new FakeSource('osv', ['foo' => [$osv]]),
        new FakeSource('nvd', ['foo' => [$nvd]]),
    ]))->filterByVersion(false)->search(new PackageData(name: 'foo', version: '1.0.0', ecosystem: 'npm'));

    expect($osv->cvssV3Vector)->toContain('E:U')
        ->and($merged)->toHaveCount(1)
        ->and($merged[0]->isInferred('cvss_v3_vector'))->toBeTrue()
        ->and($merged[0]->cvssV3Score)->toBe(7.5)
        ->and($merged[0]->cvssV3Vector)->toContain('E:U')
        ->and($merged[0]->cvssV3Vector)->toContain('CR:H');
});

it('leaves a source\'s own vector alone in a merge', function () {
    $own = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N';
    $osv = (new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', aliases: ['CVE-2024-1000'], cvssV3Score: 7.5))
        ->withCvssModifiers(['E' => 'U'], 3);
    $nvd = new VulnerabilityData('CVE-2024-1000', 'nvd', cvssV3Score: 7.5, cvssV3Vector: $own);

    $merged = (new VulnSearch([
        new FakeSource('osv', ['foo' => [$osv]]),
        new FakeSource('nvd', ['foo' => [$nvd]]),
    ]))->filterByVersion(false)->search(new PackageData(name: 'foo', version: '1.0.0', ecosystem: 'npm'));

    expect($merged[0]->cvssV3Vector)->toBe($own)
        ->and($merged[0]->isInferred('cvss_v3_vector'))->toBeFalse();
});
