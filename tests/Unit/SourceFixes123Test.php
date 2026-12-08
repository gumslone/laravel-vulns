<?php

use Gumslone\Vulns\Data\PackageData;
use Gumslone\Vulns\Sources\CveSearchSource;
use Gumslone\Vulns\Sources\EuvdSource;
use Gumslone\Vulns\Sources\GitHubAdvisorySource;
use Gumslone\Vulns\Sources\NvdSource;
use Gumslone\Vulns\Sources\OssIndexSource;
use Gumslone\Vulns\Sources\OsvSource;
use Gumslone\Vulns\Sources\ShodanCvedbSource;
use Gumslone\Vulns\Sources\SnykSource;
use Gumslone\Vulns\Sources\VulnerabilityLookupSource;
use Gumslone\Vulns\Support\ArrayCache;
use Gumslone\Vulns\Support\CpeResolver;
use Gumslone\Vulns\Support\PurlBuilder;
use Gumslone\Vulns\Support\VersionRange;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;

/*
 * Regressions for the 1.23.2 source review: misread version text, failed or
 * partial answers read as "no vulnerabilities", and lookups attributed to the
 * wrong package. No network: every response is mocked.
 */

/** A Guzzle client answering from the given responses, recording requests into $history. */
function sf123Client(array $responses, ?array &$history = null, array $options = []): Client
{
    $history ??= [];
    $stack = HandlerStack::create(new MockHandler($responses));
    $stack->push(Middleware::history($history));

    return new Client(['handler' => $stack] + $options);
}

function sf123Json(mixed $body): Response
{
    return new Response(200, [], json_encode($body));
}

/** The constraint EUVD reads from one product_version text. */
function sf123EuvdConstraint(string $text): ?string
{
    return (fn (string $t) => self::constraintFromText($t))->call(new EuvdSource(sf123Client([])), $text);
}

/** One NVD record for msgpack:messagepack bound (target_sw) to Ruby. */
function sf123RubyMsgpackCve(): array
{
    return ['cve' => [
        'id' => 'CVE-2026-54522',
        'descriptions' => [['lang' => 'en', 'value' => 'msgpack for Ruby']],
        'configurations' => [['nodes' => [['cpeMatch' => [[
            'vulnerable' => true,
            'criteria' => 'cpe:2.3:a:msgpack:messagepack:*:*:*:*:*:ruby:*:*',
            'versionEndExcluding' => '1.8.2',
        ]]]]]],
    ]];
}

// ---------------------------------------------------------------- EUVD (1, 2, 5)

it('reads EUVD prose bounds as ranges, never as an exact pin on the last version', function (string $text, ?string $expected) {
    expect(sf123EuvdConstraint($text))->toBe($expected);
})->with([
    'before' => ['before 2.17.1', '< 2.17.1'],
    'prior to' => ['prior to 2.17.1', '< 2.17.1'],
    'through' => ['through 2.17.1', '<= 2.17.1'],
    'up to' => ['up to 2.17.1', '<= 2.17.1'],
    'name + before' => ['Apache Log4j before 2.17.1', '< 2.17.1'],
    'A - B' => ['2.0.0 - 2.17.0', '>= 2.0.0, <= 2.17.0'],
    'A to B' => ['1.0 to 2.0', '>= 1.0, <= 2.0'],
    'A before B' => ['from 2.0 before 2.5', '>= 2.0, < 2.5'],
    'and earlier' => ['2.17.0 and earlier', '<= 2.17.0'],
    'and later' => ['2.0 and later', '>= 2.0'],
    'unknown prose ending in a version' => ['fixed in 2.17.1', null],
    'name + exact version still pins' => ['log4j-core 2.13.0', '= 2.13.0'],
    'operator form unchanged' => ['2.13.1 <2.25.5', '>= 2.13.1, < 2.25.5'],
    'prose before an operator bound' => ['affected from release 2 <3.0', null],
]);

it('reads an EUVD bare major or major.minor as a release line, not one build', function (string $text, string $expected, string $inside) {
    $constraint = sf123EuvdConstraint($text);

    expect($constraint)->toBe($expected)
        ->and(VersionRange::isVulnerable($inside, [['range' => $constraint]]))->toBeTrue();
})->with([
    'name + major' => ['Apache Tomcat 8', '>= 8, < 9', '8.5.0'],
    'major.minor' => ['5.1', '>= 5.1, < 5.2', '5.1.7'],
    'bare major' => ['8', '>= 8, < 9', '8.0.1'],
]);

it('keeps an EUVD advisory whose text says "before" for versions other than the bound', function () {
    $item = ['id' => 'EUVD-2030-1', 'aliases' => 'CVE-2030-1', 'baseScore' => 9.0, 'description' => 'x',
        'enisaIdProduct' => [['product' => ['name' => 'curl'], 'product_version' => 'before 7.88.0']],
        'enisaIdVendor' => [['vendor' => ['name' => 'curl']]]];
    $source = new EuvdSource(sf123Client([sf123Json(['items' => [$item], 'total' => 1])]));

    expect($source->queryBatch([new PackageData(name: 'curl', version: '7.50.0', ecosystem: 'generic')])[0])->toHaveCount(1);
});

it('warns and does not cache when an EUVD page comes back empty before the reported total', function () {
    $cache = new ArrayCache;
    $hit = ['id' => 'EUVD-2030-2', 'aliases' => 'CVE-2030-2', 'description' => 'x',
        'enisaIdProduct' => [['product' => ['name' => 'curl'], 'product_version' => '0 <99']],
        'enisaIdVendor' => [['vendor' => ['name' => 'curl']]]];
    $first = array_fill(0, 100, $hit);
    $source = new EuvdSource(sf123Client([sf123Json(['items' => $first, 'total' => 150]), sf123Json(['items' => [], 'total' => 150])]), cache: $cache);

    $source->queryBatch(['pkg' => new PackageData(name: 'curl', version: '7.0.0', ecosystem: 'generic')]);

    expect($source->incompleteKeys())->toBe(['pkg'])
        ->and($source->warnings()[0])->toContain('empty page');

    // Nothing was cached: the next lookup asks again.
    $history = [];
    $again = new EuvdSource(sf123Client([sf123Json(['items' => [], 'total' => 0])], $history), cache: $cache);
    $again->queryBatch(['pkg' => new PackageData(name: 'curl', version: '7.0.0', ecosystem: 'generic')]);
    expect($history)->toHaveCount(1);
});

it('marks an EUVD vendor-narrowed search that ends early as incomplete', function () {
    $noise = fn (int $i) => ['id' => "EUVD-2031-{$i}", 'description' => 'x',
        'enisaIdProduct' => [['product' => ['name' => "curl thing {$i}"]]], 'enisaIdVendor' => [['vendor' => ['name' => 'Other']]]];
    $source = new EuvdSource(sf123Client([
        sf123Json(['items' => array_map($noise, range(1, 100)), 'total' => 5000]),
        sf123Json(['items' => [], 'total' => 40]), // the vendor search: empty, 40 promised
    ]));

    $source->queryBatch(['pkg' => new PackageData(name: 'curl', version: '7.0.0', ecosystem: 'generic')]);

    expect($source->incompleteKeys())->toBe(['pkg'])
        ->and($source->warnings()[0])->toContain('short of the reported total');
});

// ---------------------------------------------------------- CVE-Search (3, 4, 5, 14, 15)

function sf123CveSearch(array $responses, ?array &$history = null, array $options = [], ?ArrayCache $cache = null): CveSearchSource
{
    return new CveSearchSource(new CpeResolver, null, sf123Client($responses, $history, ['base_uri' => 'https://cve-search.test/api/']), $options, null, $cache);
}

function sf123Widget(string $version = '5.15.100', string $ecosystem = 'generic', string $cpe = 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'): PackageData
{
    return new PackageData(name: 'widget', version: $version, ecosystem: $ecosystem, cpe23: $cpe);
}

it('never narrows a CVE 5 defaultStatus "affected" entry to its affected rows alone', function () {
    $record = ['cveMetadata' => ['cveId' => 'CVE-2031-9', 'state' => 'PUBLISHED'], 'containers' => ['cna' => [
        'descriptions' => [['lang' => 'en', 'value' => 'x']],
        'affected' => [['vendor' => 'acme', 'product' => 'widget', 'defaultStatus' => 'affected', 'versions' => [
            ['version' => '5.10', 'status' => 'affected'],
            ['version' => '0', 'lessThan' => '5.10', 'status' => 'unaffected', 'versionType' => 'semver'],
            ['version' => '6.8', 'lessThanOrEqual' => '*', 'status' => 'unaffected', 'versionType' => 'semver'],
        ]]],
    ]]];
    $vuln = sf123CveSearch([sf123Json(['results' => [$record], 'total_count' => 1])])->queryPackage(sf123Widget())[0];

    expect(VersionRange::isVulnerable('5.15.100', VersionRange::relevantTo($vuln->affectedRanges, 'widget')))->not->toBeFalse();
});

it('treats a CVE-Search 200 body without a results list as a failed request', function (string $body) {
    $cache = new ArrayCache;
    expect(fn () => sf123CveSearch([new Response(200, [], $body)], cache: $cache)->queryPackage(sf123Widget()))
        ->toThrow(RuntimeException::class);
})->with([
    'error object' => ['{"message":"Too many requests, slow down"}'],
    'null results' => ['{"results":null,"error":"backend timeout"}'],
]);

it('still accepts a genuinely empty CVE-Search result', function (string $body) {
    expect(sf123CveSearch([new Response(200, [], $body)])->queryPackage(sf123Widget()))->toBe([]);
})->with([
    'wrapped list' => ['{"results":[]}'],
    'bare list' => ['[]'],
    'empty per-feed object' => ['{"results":{}}'],
]);

it('warns and does not cache when a CVE-Search page comes back empty before total_count', function () {
    $cache = new ArrayCache;
    $row = fn (int $i) => ['id' => "CVE-2031-{$i}", 'summary' => 'x'];
    $source = sf123CveSearch([
        sf123Json(['results' => [$row(1), $row(2)], 'total_count' => 5]),
        sf123Json(['results' => [], 'total_count' => 5]),
    ], options: ['page_size' => 2], cache: $cache);

    $results = $source->queryBatch(['pkg' => sf123Widget()]);

    expect($results['pkg'])->toHaveCount(2)
        ->and($source->incompleteKeys())->toBe(['pkg']);

    $history = [];
    sf123CveSearch([sf123Json(['results' => [], 'total_count' => 0])], $history, ['page_size' => 2], $cache)->queryBatch(['pkg' => sf123Widget()]);
    expect($history)->toHaveCount(1); // asked again: the partial answer was not cached
});

it('drops a CVE-Search record bound to another language runtime, and keeps it for that runtime', function () {
    $record = ['id' => 'CVE-2026-54522', 'summary' => 'msgpack for Ruby',
        'configurations' => sf123RubyMsgpackCve()['cve']['configurations']];
    $body = fn () => sf123Json(['results' => [$record], 'total_count' => 1]);
    $cpe = 'cpe:2.3:a:msgpack:messagepack:*:*:*:*:*:*:*:*';

    $results = (new VulnerabilityLookupSource(new CpeResolver, null, sf123Client([$body()], options: ['base_uri' => 'https://vl.test/api/'])))->queryBatch([
        'pypi' => new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'pip', cpe23: $cpe),
        'gem' => new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'gem', cpe23: $cpe),
    ]);

    expect($results['pypi'])->toBe([])
        ->and($results['gem'])->toHaveCount(1);
});

it('tags CVE 5 affected entries whose cpes carry a target_sw with that platform', function () {
    $record = ['cveMetadata' => ['cveId' => 'CVE-2031-10'], 'containers' => ['cna' => [
        'descriptions' => [['lang' => 'en', 'value' => 'x']],
        'affected' => [['vendor' => 'msgpack', 'product' => 'messagepack',
            'cpes' => ['cpe:2.3:a:msgpack:messagepack:*:*:*:*:*:ruby:*:*'],
            'versions' => [['version' => '0', 'lessThan' => '1.8.2', 'status' => 'affected']]]],
    ]]];
    $cpe = 'cpe:2.3:a:msgpack:messagepack:*:*:*:*:*:*:*:*';
    $results = sf123CveSearch([sf123Json(['results' => [$record], 'total_count' => 1])])->queryBatch([
        'pypi' => new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'pip', cpe23: $cpe),
        'gem' => new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'gem', cpe23: $cpe),
    ]);

    expect($results['pypi'])->toBe([])
        ->and($results['gem'][0]->affectedRanges[0]['platform'] ?? null)->toBe('ruby');
});

// ---------------------------------------------------------- Shodan (4, 15)

it('treats a Shodan CVEDB 200 body without a cves list as a failed request, and keeps an empty list valid', function () {
    $pkg = [new PackageData(name: 'openssl', version: '1.0.0', ecosystem: 'generic')];

    expect(fn () => (new ShodanCvedbSource(sf123Client([new Response(200, [], '{"detail":"rate limit exceeded"}')])))->queryBatch($pkg))
        ->toThrow(RuntimeException::class, 'rate limit exceeded')
        ->and((new ShodanCvedbSource(sf123Client([sf123Json(['cves' => []])])))->queryBatch($pkg))->toBe([[]]);
});

it('trims the id before building the by-id request path', function () {
    $history = [];
    (new ShodanCvedbSource(sf123Client([sf123Json(['cve_id' => 'CVE-2024-1'])], $history)))->fetchById(" CVE-2024-1\n");
    $nvdHistory = [];
    (new NvdSource(new CpeResolver, null, sf123Client([sf123Json(['vulnerabilities' => []])], $nvdHistory), ['rate_limit_max' => 1000]))->fetchById(' CVE-2024-1 ');

    expect((string) $history[0]['request']->getUri())->toEndWith('cve/CVE-2024-1');
    parse_str($nvdHistory[0]['request']->getUri()->getQuery(), $query);
    expect($query['cveId'])->toBe('CVE-2024-1');
});

// ---------------------------------------------------------- NVD (5, 6, 7, 14)

function sf123NvdPage(array $ids, int $total): Response
{
    return sf123Json(['totalResults' => $total, 'vulnerabilities' => array_map(fn ($id) => ['cve' => ['id' => $id]], $ids)]);
}

function sf123Nvd(array $responses, array $options = [], ?ArrayCache $cache = null): NvdSource
{
    return new NvdSource(new CpeResolver, null, sf123Client($responses), $options + ['rate_limit_max' => 1000], null, $cache);
}

it('attributes an NVD max_pages truncation to the package key', function () {
    $source = sf123Nvd([sf123NvdPage(['CVE-2024-1'], 3)], ['max_pages' => 1]);
    $source->queryBatch(['k1' => new PackageData(name: 'symfony/http-kernel', version: '5.4.0', ecosystem: 'composer')]);

    expect($source->incompleteKeys())->toBe(['k1']);
});

it('warns and does not cache when an NVD page comes back empty before totalResults', function () {
    $cache = new ArrayCache;
    $pkg = ['k1' => new PackageData(name: 'symfony/http-kernel', version: '5.4.0', ecosystem: 'composer')];
    $source = sf123Nvd([sf123NvdPage(['CVE-2024-1'], 3), sf123NvdPage([], 3)], cache: $cache);

    expect($source->queryBatch($pkg)['k1'])->toHaveCount(1)
        ->and($source->incompleteKeys())->toBe(['k1']);

    // Not cached: a second lookup goes to NVD again (and sees the new answer).
    expect(sf123Nvd([sf123NvdPage([], 0)], cache: $cache)->queryBatch($pkg)['k1'])->toBe([]);
});

it('keeps the other packages of an NVD batch when one lookup fails, and fails only that one', function () {
    $source = sf123Nvd([sf123NvdPage(['CVE-2024-1'], 1), new Response(500)], ['retry' => 0]);

    $results = $source->queryBatch([
        'a' => new PackageData(name: 'symfony/http-kernel', version: '5.4.0', ecosystem: 'composer'),
        'b' => new PackageData(name: 'guzzlehttp/guzzle', version: '7.0.0', ecosystem: 'composer'),
    ]);

    expect($results['a'])->toHaveCount(1)
        ->and($results['b'])->toBe([])
        ->and($source->incompleteKeys())->toBe(['b']);
});

it('still throws when every NVD lookup of a batch failed', function () {
    expect(fn () => sf123Nvd([new Response(500), new Response(500)], ['retry' => 0])->queryBatch([
        'a' => new PackageData(name: 'symfony/http-kernel', version: '5.4.0', ecosystem: 'composer'),
        'b' => new PackageData(name: 'guzzlehttp/guzzle', version: '7.0.0', ecosystem: 'composer'),
    ]))->toThrow(RuntimeException::class);
});

it('treats an NVD 200 body without a vulnerabilities list as a failure', function () {
    expect(fn () => sf123Nvd([sf123Json(['message' => 'rate limited'])])->queryBatch([
        new PackageData(name: 'symfony/http-kernel', version: '5.4.0', ecosystem: 'composer'),
    ]))->toThrow(RuntimeException::class);
});

it('drops an NVD record bound to another language runtime, and keeps it for that runtime', function () {
    $cpe = 'cpe:2.3:a:msgpack:messagepack:1.0.0:*:*:*:*:*:*:*';
    $page = fn () => sf123Json(['totalResults' => 1, 'vulnerabilities' => [sf123RubyMsgpackCve()]]);

    $pypi = sf123Nvd([$page()])->queryPackage(new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'pip', cpe23: $cpe));
    $pypiUnversioned = sf123Nvd([$page()])->queryPackage(new PackageData(name: 'msgpack', version: null, ecosystem: 'pip', cpe23: $cpe));
    $gem = sf123Nvd([$page()])->queryPackage(new PackageData(name: 'msgpack', version: '1.0.0', ecosystem: 'gem', cpe23: $cpe));

    expect($pypi)->toBe([])
        ->and($pypiUnversioned)->toBe([])
        ->and(array_map(fn ($v) => $v->vulnId, $gem))->toBe(['CVE-2026-54522']);
});

// ---------------------------------------------------------- Snyk (8)

it('marks the packages still paging when Snyk hits max_pages as incomplete', function () {
    $page = fn (int $i) => sf123Json(['data' => [], 'links' => ['next' => "/rest/orgs/o/next?p={$i}"]]);
    $source = new SnykSource(new PurlBuilder, null, ['handler' => HandlerStack::create(new MockHandler([$page(0), $page(1), $page(2)])),
        'enabled' => true, 'api_token' => 't', 'org_id' => 'o', 'max_pages' => 2]);

    $source->queryBatch(['a' => new PackageData(name: 'lodash', version: '4.17.0', ecosystem: 'npm')]);

    expect($source->incompleteKeys())->toBe(['a'])
        ->and($source->warnings()[0])->toContain('truncated');
});

// ---------------------------------------------------------- OSS Index (9)

function sf123OssIndex(array $responses, ?array &$history = null): OssIndexSource
{
    $history ??= [];
    $stack = HandlerStack::create(new MockHandler($responses));
    $stack->push(Middleware::history($history));

    return new OssIndexSource(new PurlBuilder, null, ['handler' => $stack]);
}

it('gives every OSS Index input behind one normalised coordinate the report', function () {
    $history = [];
    $vuln = ['id' => 'x', 'cve' => 'CVE-2024-1', 'title' => 't', 'cvssScore' => 9.8];
    $source = sf123OssIndex([sf123Json([['coordinates' => 'pkg:deb/debian/openssl@1.1.1', 'vulnerabilities' => [$vuln]]])], $history);

    $results = $source->queryBatch([
        'a' => new PackageData(name: 'openssl', version: '1.1.1', ecosystem: 'deb', purl: 'pkg:deb/debian/openssl@1.1.1?arch=amd64'),
        'b' => new PackageData(name: 'openssl', version: '1.1.1', ecosystem: 'deb', purl: 'pkg:deb/debian/openssl@1.1.1?arch=arm64'),
    ]);

    expect($results['a'])->toHaveCount(1)
        ->and($results['b'])->toHaveCount(1)
        ->and(json_decode((string) $history[0]['request']->getBody(), true)['coordinates'])->toHaveCount(1)
        ->and($source->warnings())->toBe([]);
});

it('matches an OSS Index echo leniently and warns for coordinates the report never answers', function () {
    $vuln = ['id' => 'x', 'cve' => 'CVE-2024-1', 'title' => 't', 'cvssScore' => 9.8];
    $gin = new PackageData(name: 'github.com/gin-gonic/gin', version: 'v1.10.0', ecosystem: 'go');

    $echoed = sf123OssIndex([sf123Json([['coordinates' => 'pkg:golang/github.com/gin-gonic/gin@1.10.0', 'vulnerabilities' => [$vuln]]])]);
    $silent = sf123OssIndex([sf123Json([])]);

    expect($echoed->queryBatch(['a' => $gin])['a'])->toHaveCount(1)
        ->and($echoed->incompleteKeys())->toBe([])
        ->and($silent->queryBatch(['a' => $gin])['a'])->toBe([])
        ->and($silent->incompleteKeys())->toBe(['a']);
});

// ---------------------------------------------------------- OSV (10, 11, 12)

it('fails the OSV queries a querybatch answer leaves unanswered', function () {
    $source = new OsvSource(null, ['handler' => HandlerStack::create(new MockHandler([sf123Json(['results' => [[]]])]))]);
    $source->queryBatch([
        'a' => new PackageData(name: 'lodash', version: '4.17.0', ecosystem: 'npm'),
        'b' => new PackageData(name: 'x', version: '1.0.0', ecosystem: 'npm'),
    ]);

    expect($source->incompleteKeys())->toBe(['b']);

    $noList = new OsvSource(null, ['handler' => HandlerStack::create(new MockHandler([sf123Json([])]))]);
    expect(fn () => $noList->queryBatch(['a' => new PackageData(name: 'lodash', version: '4.17.0', ecosystem: 'npm')]))
        ->toThrow(RuntimeException::class);
});

it('asks OSV without a version for versions that are no release at all', function (string $version, bool $versionless) {
    $history = [];
    $stack = HandlerStack::create(new MockHandler([sf123Json(['results' => [[]]])]));
    $stack->push(Middleware::history($history));
    (new OsvSource(null, ['handler' => $stack]))->queryBatch([new PackageData(name: 'laravel/framework', version: $version, ecosystem: 'composer')]);

    $query = json_decode((string) $history[0]['request']->getBody(), true)['queries'][0];
    expect(array_key_exists('version', $query))->toBe(! $versionless);
})->with([
    'dev branch' => ['dev-master', true],
    'branch alias' => ['1.x-dev', true],
    'tag' => ['latest', true],
    'commit' => ['a1b2c3d4e5f6', true],
    'release' => ['10.48.2', false],
    'maven-style release' => ['5.3.0.RELEASE', false],
    'letter release' => ['1.1.1k', false],
]);

it('reports CocoaPods as not covered by OSV and GitHub instead of mapping it to a wrong ecosystem', function () {
    $pod = new PackageData(name: 'AFNetworking', version: '4.0.0', ecosystem: 'cocoapods');

    expect((new OsvSource)->supports($pod))->toBeFalse()
        ->and((new GitHubAdvisorySource(null, ['token' => 't']))->supports($pod))->toBeFalse();
});

// ---------------------------------------------------------- GitHub (13)

it('groups the GitHub nodes of one advisory into a single record with every range', function () {
    $advisory = ['ghsaId' => 'GHSA-aaaa-bbbb-cccc', 'identifiers' => [['type' => 'CVE', 'value' => 'CVE-2024-9']], 'severity' => 'HIGH'];
    $page = fn (array $nodes, bool $more) => sf123Json(['data' => ['securityVulnerabilities' => [
        'pageInfo' => ['hasNextPage' => $more, 'endCursor' => $more ? 'c1' : null], 'nodes' => $nodes,
    ]]]);
    $source = new GitHubAdvisorySource(null, ['token' => 't', 'handler' => HandlerStack::create(new MockHandler([
        $page([['vulnerableVersionRange' => '< 1.2.5', 'firstPatchedVersion' => ['identifier' => '1.2.5'], 'advisory' => $advisory]], true),
        $page([['vulnerableVersionRange' => '>= 2.0.0, < 2.0.3', 'firstPatchedVersion' => ['identifier' => '2.0.3'], 'advisory' => $advisory]], false),
    ]))]);

    $records = $source->queryBatch(['a' => new PackageData(name: 'foo/bar', version: '2.0.1', ecosystem: 'composer')])['a'];

    expect($records)->toHaveCount(1)
        ->and(array_column($records[0]->affectedRanges, 'range'))->toBe(['< 1.2.5', '>= 2.0.0, < 2.0.3'])
        ->and($records[0]->fixedVersions)->toBe(['1.2.5', '2.0.3'])
        ->and(VersionRange::isVulnerable('2.0.1', $records[0]->affectedRanges))->toBeTrue();
});
