<?php

/*
 * 1.23.2: the CLI never reports "no vulnerabilities" for packages no source
 * looked at, the install check sees the errors of the search it ran, and the
 * audit offers each package its own fix.
 */

use Gumslone\Vulns\Console\AuditCommand;
use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Testing\FakeSource;
use Gumslone\Vulns\VulnSearch;
use Illuminate\Support\Facades\Artisan;

function ofLock(): string
{
    $dir = sys_get_temp_dir().'/vulns-of123-'.bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents($lock = "{$dir}/composer.lock", json_encode([
        'packages' => [['name' => 'guzzlehttp/guzzle', 'version' => 'v7.4.0']],
        'packages-dev' => [],
    ]));

    return $lock;
}

it('exits inconclusive and names the packages when no source looked them up', function () {
    $lock = ofLock();
    app()->instance(VulnSearch::class, new VulnSearch([new FakeSource('osv'), new FakeSource('snyk', [], enabled: false)]));

    expect(Artisan::call('vulns:audit', ['--lock' => [$lock], '--source' => ['snyk']]))->toBe(AuditCommand::INCONCLUSIVE)
        ->and($output = Artisan::output())->toContain('guzzlehttp/guzzle@7.4.0')
        ->and($output)->not->toContain('No known vulnerabilities')
        // --ignore-errors accepts a failed source, not a package nobody looked at.
        ->and(Artisan::call('vulns:audit', ['--lock' => [$lock], '--source' => ['snyk'], '--ignore-errors' => true]))->toBe(AuditCommand::INCONCLUSIVE)
        ->and(Artisan::call('vulns:audit', ['--lock' => [$lock], '--source' => ['snyk'], '--format' => 'json']))->toBe(AuditCommand::INCONCLUSIVE)
        ->and(json_decode(Artisan::output(), true)['inconclusive'])->toBe(['guzzlehttp/guzzle'])
        ->and(Artisan::call('vulns:audit', ['--lock' => [$lock], '--source' => ['osv']]))->toBe(0);
});

it('fails vulns:search when no source could look the query up', function () {
    app()->instance(VulnSearch::class, new VulnSearch([new FakeSource('osv'), new FakeSource('snyk', [], enabled: false)]));

    expect(Artisan::call('vulns:search', ['query' => 'pkg:npm/lodash@4.17.20', '--source' => ['snyk']]))->toBe(1)
        ->and(Artisan::output())->toContain('inconclusive')
        ->and(Artisan::call('vulns:search', ['query' => 'pkg:npm/lodash@4.17.20', '--source' => ['snyk'], '--json' => true]))->toBe(1)
        ->and(json_decode(Artisan::output(), true)['inconclusive'])->toBeTrue()
        ->and(Artisan::call('vulns:search', ['query' => 'pkg:npm/lodash@4.17.20', '--source' => ['osv']]))->toBe(0);
});

it('shows a down source as failed in vulns:install --check', function () {
    $envFile = sys_get_temp_dir().'/vulns-of123-'.uniqid().'.env';
    file_put_contents($envFile, "APP_NAME=demo\n");
    app()->loadEnvironmentFrom(basename($envFile));
    app()->useEnvironmentPath(dirname($envFile));
    app()->instance(VulnSearch::class, new VulnSearch([(new FakeSource('osv'))->failing('503 down')]));

    $this->artisan('vulns:install', ['--check' => true])
        ->expectsConfirmation('Configure source credentials now?', 'no')
        ->expectsConfirmation('Enable the built-in search UI at /vulns? (enable only behind auth in production)', 'no')
        ->expectsOutputToContain('503 down')
        ->assertFailed();

    @unlink($envFile);
});

it('offers each audited package its own fix, not a sibling package\'s', function () {
    $lock = ofLock();
    $vuln = new VulnerabilityData('GHSA-aaaa-bbbb-cccc', 'osv', severity: 'high', fixedVersions: ['7.9.9', '7.4.5'], affectedRanges: [
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '7.4.5']], 'product' => 'guzzlehttp/guzzle'],
        ['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '7.9.9']], 'product' => 'guzzlehttp/psr7'],
    ]);
    app()->instance(VulnSearch::class, new VulnSearch([new FakeSource('osv', ['guzzlehttp/guzzle' => [$vuln]])]));

    expect(Artisan::call('vulns:audit', ['--lock' => [$lock]]))->toBe(1)
        ->and($output = Artisan::output())->toContain('7.4.5')
        ->and($output)->not->toContain('7.9.9');
});
