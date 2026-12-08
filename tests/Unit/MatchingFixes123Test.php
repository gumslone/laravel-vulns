<?php

declare(strict_types=1);

use Gumslone\Vulns\Support\BuildsCpeRanges;
use Gumslone\Vulns\Support\LockfileReader;
use Gumslone\Vulns\Support\Version;
use Gumslone\Vulns\Support\VersionRange;
use Gumslone\Vulns\Support\VersionSet;

/*
 * 1.23.2 regression tests for the version-matching review: each case below
 * was a probe that answered "not affected" (or misread a package) before.
 */

function cpeRangesOf(array $configurations): array
{
    $builder = new class
    {
        use BuildsCpeRanges;

        public function name(): string
        {
            return 'nvd';
        }

        public function ranges(array $configurations): array
        {
            return $this->configurationRanges($configurations);
        }
    };

    return $builder->ranges($configurations);
}

it('does not strip a Debian/Ubuntu revision as semver build metadata', function () {
    $events = [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '2.9.13+dfsg-1ubuntu0.3']]]];

    expect(Version::order('2.9.13+dfsg-1ubuntu0.1', '2.9.13+dfsg-1ubuntu0.3'))->toBeNull()
        ->and(Version::isOrderable('2.9.13+dfsg-1ubuntu0.1'))->toBeFalse()
        ->and(Version::order('2.9.13+dfsg', '2.9.13+dfsg1'))->toBeNull()          // dpkg orders these
        ->and(VersionRange::isVulnerable('2.9.13+dfsg-1ubuntu0.1', $events))->toBeNull()
        ->and(VersionRange::isVulnerable('2.9.13+dfsg', ['< 2.9.13+dfsg1']))->toBeNull()
        ->and(VersionRange::isPastAllFixes('2.9.13+dfsg-1ubuntu0.1', ['2.9.13+dfsg-1ubuntu0.3']))->toBeFalse()
        ->and(VersionRange::isPastAllFixes('2.9.13+dfsg', ['2.9.13+dfsg1']))->toBeFalse()
        // semver build metadata is still ignored
        ->and(Version::order('1.0.0+build.5', '1.0.0'))->toBe(0)
        ->and(Version::order('1.0.0-beta+exp.sha.5114f85', '1.0.0-beta'))->toBe(0)
        ->and(VersionRange::isVulnerable('1.0.0+build.5', ['= 1.0.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.0.0+build.5', ['< 1.0.1']))->toBeTrue();
});

it('does not order pre-release tags that semver and Composer / PEP 440 order differently', function () {
    expect(Version::order('1.0.0-dev.1', '1.0.0-alpha'))->toBeNull()   // npm: alpha < dev; composer: dev < alpha
        ->and(Version::order('1.0.0-beta.1', '1.0.0-canary.5'))->toBeNull()
        ->and(Version::order('1.0.0-rc.1', '1.0.0-cr.1'))->toBeNull()
        ->and(Version::order('1.0.0-RC.1', '1.0.0-beta.1'))->toBeNull()     // npm compares ASCII: "RC" < "beta"
        ->and(Version::order('1.0.0-pre.1', '1.0.0-rc.1'))->toBeNull()      // PEP 440: pre = rc
        ->and(VersionRange::isVulnerable('1.0.0-dev.1', ['>= 1.0.0-alpha, < 1.0.0']))->toBeNull()
        ->and(VersionRange::isVulnerable('1.0.0-beta.1', ['< 1.0.0-canary.5']))->toBeNull()
        ->and(VersionRange::isPastAllFixes('1.0.0-dev.1', ['1.0.0-alpha']))->toBeFalse()
        ->and(VersionRange::isVulnerable('1.0.0-dev.1', [['type' => 'SEMVER', 'events' => [['introduced' => '1.0.0-alpha'], ['fixed' => '1.0.0']]]]))->toBeNull()
        // what every ecosystem agrees on still orders
        ->and(Version::order('1.0.0-alpha.1', '1.0.0-beta.1'))->toBe(-1)
        ->and(Version::order('1.0.0-beta.2', '1.0.0-rc.1'))->toBe(-1)
        ->and(Version::order('1.0.0-dev', '1.0.0-rc.1'))->toBe(-1)
        ->and(Version::order('1.0.0-dev', '1.0.0'))->toBe(-1)
        ->and(Version::order('1.0.0-rc.1', '1.0.0-rc.2'))->toBe(-1)
        ->and(VersionRange::isVulnerable('1.0.0-beta.1', ['>= 1.0.0-alpha, < 1.0.0']))->toBeTrue();
});

it('reads "|" / "||" alternatives instead of AND-ing their clauses', function () {
    expect(VersionRange::isVulnerable('5.5.3', ['>=6,<6.1|>=5.5,<5.5.21']))->toBeTrue()
        ->and(VersionRange::isVulnerable('3.0.5', ['< 2.1.0, >= 2.0.0 || >= 3.0.0, < 3.1.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('3.1.0', ['< 2.1.0, >= 2.0.0 || >= 3.0.0, < 3.1.0']))->toBeFalse()
        ->and(VersionRange::isVulnerable('5.5.21', ['>=6,<6.1|>=5.5,<5.5.21']))->toBeFalse();
});

it('never turns an equality it cannot read into "not equal"', function () {
    expect(VersionRange::isVulnerable('1.1', ['= 1.0 || = 1.1']))->toBeTrue()
        ->and(VersionRange::isVulnerable('5.5.3', ['== 5.5.*']))->toBeTrue()
        ->and(VersionRange::isVulnerable('0.9', ['=< 1.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('2.0', ['=> 1.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.0', ['=== 1.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.0rc1', ['= 1.0.0rc1']))->toBeNull()
        ->and(VersionRange::isVulnerable('2.0.0beta2', ['= 2.0.0-beta2']))->toBeNull()
        // provable answers stay
        ->and(VersionRange::isVulnerable('1.1.0a', ['= 1.1.0a']))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.1.0b', ['= 1.1.0a']))->toBeFalse()
        ->and(VersionRange::isVulnerable('1.1.1w', ['= 1.1.0a', '= 1.1.1k']))->toBeFalse()
        ->and(VersionRange::isVulnerable('1.0.0', ['= 1.0']))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.0.1', ['= 1.0.0']))->toBeFalse();
});

it('reads a partial version among alternatives as its whole line', function () {
    expect(VersionRange::isVulnerable('5.5.3', ['5.4 || 5.5']))->toBeTrue()
        ->and(VersionRange::isVulnerable('5.6.0', ['5.4 || 5.5']))->toBeFalse()
        ->and(VersionSet::contains((array) VersionSet::parse('= 1.0 || = 1.1'), '1.1.9'))->toBeTrue()
        // three segments stay exact
        ->and(VersionRange::isVulnerable('5.5.3', ['5.4.0 || 5.5.0']))->toBeFalse();
});

it('reads an advisory\'s bare version the same way for an installed constraint as for an exact version', function () {
    expect(VersionRange::isVulnerable('5.5.3', ['5.5']))->toBeNull()
        ->and(VersionRange::isVulnerable('^5.5.3', ['5.5']))->toBeNull()
        ->and(VersionRange::isVulnerable('^5.5.3', ['>= 5.5, < 5.6']))->toBeTrue();
});

it('reads OSV introduced and closing events at the same version', function () {
    $osv = fn (array $events) => [['type' => 'ECOSYSTEM', 'events' => $events]];
    $only = $osv([['introduced' => '1.0.0'], ['last_affected' => '1.0.0']]);
    $empty = $osv([['introduced' => '1.0.0'], ['fixed' => '1.0.0']]);
    $reopened = $osv([['introduced' => '0'], ['fixed' => '1.0'], ['introduced' => '1.0'], ['fixed' => '1.5']]);

    expect(VersionRange::isVulnerable('1.0.0', $only))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.0.1', $only))->toBeFalse()
        ->and(VersionRange::isVulnerable('2.0.0', $only))->toBeFalse()
        ->and(VersionRange::isVulnerable('0.9.0', $only))->toBeFalse()
        ->and(VersionRange::isVulnerable('1.0.0', $empty))->toBeFalse()
        ->and(VersionRange::isVulnerable('3.0.0', $empty))->toBeFalse()
        ->and(VersionSet::fromEvents([['introduced' => '1.0.0'], ['last_affected' => '1.0.0']]))->toBe([['1.0.0', true, '1.0.0', true]])
        ->and(VersionRange::isVulnerable('^2.0', $only))->toBeFalse()
        // the re-introduced window still reads as one
        ->and(VersionRange::isVulnerable('1.0', $reopened))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.2', $reopened))->toBeTrue()
        ->and(VersionRange::isVulnerable('1.5', $reopened))->toBeFalse();
});

it('spells a CPE update component the way installed pre-releases are spelled', function () {
    $config = fn (string $criteria) => [['nodes' => [['cpeMatch' => [['vulnerable' => true, 'criteria' => $criteria]]]]]];
    $range = fn (string $criteria) => cpeRangesOf($config($criteria))[0]['range'];

    expect($range('cpe:2.3:a:acme:widget:2.0.0:beta2:*:*:*:*:*:*'))->toBe('= 2.0.0-beta2')
        ->and($range('cpe:2.3:a:acme:widget:2.0.0:rc.1:*:*:*:*:*:*'))->toBe('= 2.0.0-rc.1')
        ->and($range('cpe:2.3:a:openssl:openssl:1.1.1:k:*:*:*:*:*:*'))->toBe('= 1.1.1k')
        ->and($range('cpe:2.3:a:acme:widget:2.0.0:-:*:*:*:*:*:*'))->toBe('= 2.0.0')
        ->and(VersionRange::isVulnerable('2.0.0-beta2', [$range('cpe:2.3:a:acme:widget:2.0.0:beta2:*:*:*:*:*:*')]))->toBeTrue()
        ->and(VersionRange::isVulnerable('2.0.0-rc.1', [$range('cpe:2.3:a:acme:widget:2.0.0:rc.1:*:*:*:*:*:*')]))->toBeTrue()
        // a spelling it cannot reconcile is "can't tell", never "not affected"
        ->and(VersionRange::isVulnerable('1.8.0_45', [$range('cpe:2.3:a:oracle:jdk:1.8.0:update_45:*:*:*:*:*:*')]))->toBeNull()
        ->and(VersionRange::isVulnerable('1.1.1k', [$range('cpe:2.3:a:openssl:openssl:1.1.1:k:*:*:*:*:*:*')]))->toBeTrue();
});

it('lets an exact product match displace only fuzzy matches of the same vendor', function () {
    $ranges = [
        ['range' => '< 14.0.0', 'product' => 'vercel:next.js'],
        ['range' => '= 1.0.0', 'product' => 'other:next'],
    ];
    $boost = [
        ['range' => '= 1.33', 'product' => 'boost:boost'],
        ['range' => '= 1.34', 'product' => 'boost:boost'],
        ['range' => '*', 'product' => 'boost:boost_regex_library'],
    ];

    expect(VersionRange::relevantTo($ranges, 'next'))->toBe($ranges)
        ->and(VersionRange::isVulnerable('13.0.0', VersionRange::relevantTo($ranges, 'next')))->toBeTrue()
        ->and(VersionRange::relevantTo($boost, 'boost'))->toBe(array_slice($boost, 0, 2))
        ->and(VersionRange::isVulnerable('1.80.0', VersionRange::relevantTo($boost, 'boost')))->toBeFalse();
});

it('treats "+" as part of a product name', function () {
    expect(VersionRange::exactProduct('vite+', 'vite'))->toBeFalse()
        ->and(VersionRange::sameProduct('vite+', 'vite'))->toBeFalse()
        ->and(VersionRange::sameProduct('vite', 'vite+'))->toBeFalse()
        ->and(VersionRange::exactProduct('vite+', 'vite+'))->toBeTrue()
        ->and(VersionRange::sameProduct('acme:c++', 'c'))->toBeFalse()
        ->and(VersionRange::sameProduct('vite', 'vite-plugin'))->toBeTrue()
        ->and(VersionRange::sameProduct('apache:log4j', 'log4j-core'))->toBeTrue()
        ->and(VersionRange::exactProduct('tiny_file_manager', 'tinyfilemanager'))->toBeTrue();
});

it('narrows thousands of tagged ranges quickly and keeps every untagged one', function () {
    $ranges = [];
    for ($i = 0; $i < 5000; $i++) {
        $ranges[] = ['range' => "= 5.{$i}", 'product' => $i % 2 ? 'linux:linux_kernel' : 'other:thing'];
    }
    $ranges[] = '< 1.0';

    $started = microtime(true);
    $own = VersionRange::relevantTo($ranges, 'linux_kernel');

    expect(count($own))->toBe(2501)
        ->and(end($own))->toBe('< 1.0')
        ->and(microtime(true) - $started)->toBeLessThan(1.0);
});

it('reads an npm alias under the real package name', function () {
    $dir = sys_get_temp_dir().'/vulns-alias-'.uniqid();
    mkdir($dir);
    file_put_contents("{$dir}/v3.json", json_encode(['lockfileVersion' => 3, 'packages' => [
        '' => ['name' => 'app'],
        'node_modules/str' => ['name' => 'string-width', 'version' => '4.2.3'],
        'node_modules/lodash' => ['version' => '4.17.21'],
    ]]));
    file_put_contents("{$dir}/v1.json", json_encode(['lockfileVersion' => 1, 'dependencies' => [
        'str' => ['version' => 'npm:string-width@4.2.3'],
        'scoped' => ['version' => 'npm:@scope/pkg@1.0.0'],
    ]]));

    expect(array_keys(LockfileReader::read("{$dir}/v3.json")))->toBe(['npm:string-width@4.2.3', 'npm:lodash@4.17.21'])
        ->and(array_keys(LockfileReader::read("{$dir}/v1.json")))->toBe(['npm:string-width@4.2.3', 'npm:@scope/pkg@1.0.0']);

    array_map('unlink', glob("{$dir}/*") ?: []);
    rmdir($dir);
});
