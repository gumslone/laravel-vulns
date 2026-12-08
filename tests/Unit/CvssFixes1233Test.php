<?php

use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Severity;
use Gumslone\Vulns\Support\Cvss2;
use Gumslone\Vulns\Support\Cvss4;
use Gumslone\Vulns\Support\CvssCalculator;
use Gumslone\Vulns\Support\CvssVector;
use Gumslone\Vulns\Support\CvssVectorTable;

// Regression tests for the CVSS / severity fixes of 1.23.3. Expected scores
// come from exact rational arithmetic (v2, v3) and FIRST's v4.0 reference
// calculator.

const FIX1233_V3 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const FIX1233_V4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
const FIX1233_V2 = 'AV:N/AC:L/Au:N/C:C/I:C/A:C';

// Bug 1 — the v4 score → vector table used base SI:S / SA:S.
it('ships only legal v4 base vectors, each scoring exactly its key', function () {
    foreach (CvssVectorTable::V4 as $score => $vector) {
        $parsed = CvssVector::parse($vector);
        expect($parsed)->not->toBeNull("v4 {$score}: {$vector}")
            ->and($parsed?->metric('SI'))->not->toBe('S')
            ->and($parsed?->metric('SA'))->not->toBe('S')
            ->and($parsed?->toString())->toBe($vector)
            ->and(Cvss4::baseScore($vector))->toBe((float) $score, "v4 {$score}: {$vector}")
            ->and(CvssVector::fromScore(4, (float) $score)?->baseScore())->toBe((float) $score);
    }
});

it('covers exactly the scores legal v4 base vectors can produce', function () {
    $scores = [];
    foreach (['N', 'A', 'L', 'P'] as $av) {
        foreach (['L', 'H'] as $ac) {
            foreach (['N', 'P'] as $at) {
                foreach (['N', 'L', 'H'] as $pr) {
                    foreach (['N', 'P', 'A'] as $ui) {
                        foreach (['H', 'L', 'N'] as $vc) {
                            foreach (['H', 'L', 'N'] as $vi) {
                                foreach (['H', 'L', 'N'] as $va) {
                                    foreach (['H', 'L', 'N'] as $sc) {
                                        foreach (['H', 'L', 'N'] as $si) {
                                            foreach (['H', 'L', 'N'] as $sa) {
                                                $score = Cvss4::baseScore("CVSS:4.0/AV:{$av}/AC:{$ac}/AT:{$at}/PR:{$pr}/UI:{$ui}/VC:{$vc}/VI:{$vi}/VA:{$va}/SC:{$sc}/SI:{$si}/SA:{$sa}");
                                                $scores[number_format((float) $score, 1, '.', '')] = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ksort($scores, SORT_NUMERIC);
    $keys = array_keys(CvssVectorTable::V4);
    sort($keys, SORT_NUMERIC);

    expect(array_map('strval', array_keys($scores)))->toBe(array_map('strval', $keys));
});

it('maps v4 scores no legal base vector produces to the nearest legal one, keeping the record score', function () {
    // 2.5 / 2.7 / 6.6 / 8.0 were only "reachable" through the illegal base SI:S / SA:S.
    foreach ([[2.5, 2.4], [2.7, 2.4], [6.6, 6.7], [8.0, 8.1]] as [$score, $nearest]) {
        $vector = CvssVectorTable::vectorFor(4, $score);
        expect(CvssVectorTable::isExact(4, $score))->toBeFalse()
            ->and($vector)->not->toBeNull()
            ->and(CvssVector::parse((string) $vector))->not->toBeNull()
            ->and(Cvss4::baseScore((string) $vector))->toBe($nearest);
    }

    // The record keeps the reported score; only the representative vector is approximate (and flagged).
    $record = new VulnerabilityData('CVE-2024-0001', 'euvd', cvssV4Score: 8.0);
    $again = VulnerabilityData::fromArray($record->toArray());
    expect($record->cvssV4Score)->toBe(8.0)
        ->and($record->isInferred('cvss_v4_vector'))->toBeTrue()
        ->and($record->severity)->toBe(Severity::High)
        ->and($again->cvssV4Score)->toBe(8.0)
        ->and($again->cvssV4Vector)->toBe($record->cvssV4Vector);
});

// Bug 2 — base SI:S / SA:S accepted and scored.
it('rejects a base SI:S or SA:S on every v4 entry point, keeping MSI:S / MSA:S', function () {
    $calc = new CvssCalculator;
    foreach ([
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N',
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:S',
        'cvss:4.0/av:n/ac:l/at:n/pr:n/ui:n/vc:h/vi:h/va:h/sc:n/si:s/sa:n',
    ] as $illegal) {
        expect(CvssVector::parse($illegal))->toBeNull()
            ->and(Cvss4::baseScore($illegal))->toBeNull()
            ->and(Cvss4::vectorScore($illegal))->toBeNull()
            ->and(Cvss4::environmental($illegal, ['MAV' => 'L']))->toBeNull()
            ->and($calc->baseScore($illegal))->toBeNull()
            ->and($calc->temporalScore($illegal, ['E' => 'P']))->toBeNull()
            ->and($calc->environmental($illegal, ['MAV' => 'L']))->toBeNull();
    }
    expect(CvssVector::legalValues('4.0')['SI'])->toBe(['H', 'L', 'N'])
        ->and(CvssVector::legalValues('4.0')['SA'])->toBe(['H', 'L', 'N'])
        ->and(CvssVector::legalValues('4.0')['MSI'])->toContain('S')
        ->and(CvssVector::legalValues('4.0')['MSA'])->toContain('S');

    // Safety is expressed through the modified metrics (FIRST reference: 8.6 / 10.0).
    $safety = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H/MSI:S/MSA:S';
    expect(Cvss4::vectorScore($safety))->toBe(8.6)
        ->and(CvssVector::parse($safety)?->score())->toBe(8.6)
        ->and(Cvss4::environmental(FIX1233_V4, ['MSI' => 'S'])['score'] ?? null)->toBe(10.0)
        ->and(fn () => CvssVector::parse(FIX1233_V4)?->with(['SI' => 'S']))->toThrow(InvalidArgumentException::class);

    // A record carrying an illegal vector gets no computed score from it.
    $record = new VulnerabilityData('CVE-2024-0002', 'osv', cvssV4Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N');
    expect($record->cvssV4Score)->toBeNull();
});

// Bug 3 — v2 temporal / environmental rounding on PHP 8.4.
it('rounds v2 temporal and environmental scores half up on the decimal value', function () {
    $calc = new CvssCalculator;

    // 7.0 × 0.95 = 6.65 on paper, 6.6499999999999995 in binary.
    expect(Cvss2::baseScore('AV:N/AC:M/Au:S/C:P/I:N/A:C'))->toBe(7.0)
        ->and(Cvss2::temporalScore('AV:N/AC:M/Au:S/C:P/I:N/A:C', ['RC' => 'UR']))->toBe(6.7)
        ->and(CvssVector::parse('AV:N/AC:M/Au:S/C:P/I:N/A:C/RC:UR')?->temporalScore())->toBe(6.7)
        ->and($calc->temporalScore('AV:N/AC:M/Au:S/C:P/I:N/A:C', ['RC' => 'UR']))->toBe(6.7)
        // 9.0 × 0.95 = 8.55.
        ->and(Cvss2::temporalScore('AV:N/AC:L/Au:S/C:C/I:C/A:C', ['E' => 'F']))->toBe(8.6)
        ->and(Cvss2::temporalScore('AV:A/AC:M/Au:S/C:P/I:C/A:C', ['E' => 'F', 'RL' => 'U', 'RC' => 'C']))->toBe(6.7)
        // Environmental: the adjusted temporal and the final step round the same way.
        ->and(Cvss2::environmental('AV:N/AC:M/Au:S/C:C/I:P/A:C', ['E' => 'H', 'RL' => 'OF', 'TD' => 'M', 'AR' => 'L'])['score'] ?? null)->toBe(5.0)
        ->and(CvssVector::parse('AV:N/AC:M/Au:S/C:C/I:P/A:C/E:H/RL:OF/TD:M/AR:L')?->environmentalScore())->toBe(5.0)
        ->and(Cvss2::environmental('AV:L/AC:H/Au:S/C:C/I:N/A:P', ['E' => 'U', 'RC' => 'UC', 'TD' => 'M', 'CR' => 'H', 'AR' => 'H'])['score'] ?? null)->toBe(3.5)
        ->and(Cvss2::environmental('AV:A/AC:M/Au:M/C:C/I:C/A:N', ['E' => 'H', 'RL' => 'W', 'CDP' => 'H', 'TD' => 'H', 'CR' => 'L', 'IR' => 'H'])['score'] ?? null)->toBe(8.4)
        ->and(Cvss2::environmental('AV:A/AC:M/Au:M/C:C/I:P/A:P', ['RL' => 'U', 'RC' => 'UR', 'CDP' => 'L', 'TD' => 'H', 'CR' => 'H', 'IR' => 'L', 'AR' => 'L'])['score'] ?? null)->toBe(7.0);

    // Base scores are unchanged.
    expect(Cvss2::baseScore(FIX1233_V2))->toBe(10.0)
        ->and(Cvss2::baseScore('AV:N/AC:L/Au:N/C:P/I:P/A:P'))->toBe(7.5)
        ->and(Cvss2::baseScore('AV:N/AC:M/Au:N/C:N/I:P/A:N'))->toBe(4.3)
        ->and(Cvss2::baseScore('AV:L/AC:H/Au:M/C:P/I:N/A:N'))->toBe(0.8)
        ->and(Cvss2::baseScore('AV:N/AC:L/Au:N/C:N/I:N/A:N'))->toBe(0.0)
        ->and(Cvss2::temporalScore('AV:N/AC:L/Au:N/C:N/I:N/A:N', ['E' => 'U']))->toBe(0.0);
});

// Bug 4 — a v2 score of 9.0+ was rated Critical.
it('rates a v2-only score on the v2 scale, which has no Critical band', function () {
    $v2Only = new VulnerabilityData('CVE-2008-0001', 'nvd', cvssV2Vector: FIX1233_V2);
    $v2Score = new VulnerabilityData('CVE-2008-0002', 'nvd', cvssV2Score: 9.3);
    $both = new VulnerabilityData('CVE-2008-0003', 'nvd', cvssV3Score: 9.8, cvssV2Score: 10.0);
    $stated = new VulnerabilityData('CVE-2008-0004', 'nvd', severity: 'critical', cvssV2Score: 10.0);

    expect($v2Only->cvssV2Score)->toBe(10.0)
        ->and($v2Only->severity)->toBe(Severity::High)
        ->and($v2Only->isInferred('severity'))->toBeTrue()
        ->and(VulnerabilityData::fromArray($v2Only->toArray())->severity)->toBe(Severity::High)
        ->and($v2Score->severity)->toBe(Severity::High)
        ->and($both->severity)->toBe(Severity::Critical)        // v3 score rates it
        ->and($stated->severity)->toBe(Severity::Critical)      // a source's own label is kept
        ->and(Severity::fromCvssScore(10.0, 2))->toBe(Severity::High)
        ->and(Severity::fromCvssScore(6.9, 2))->toBe(Severity::Medium)
        ->and(Severity::fromCvssScore(3.9, 2))->toBe(Severity::Low)
        // v3 / v4 bands unchanged (and the default).
        ->and(Severity::fromCvssScore(9.0))->toBe(Severity::Critical)
        ->and(Severity::fromCvssScore(9.0, 3))->toBe(Severity::Critical)
        ->and(Severity::fromCvssScore(9.0, 4))->toBe(Severity::Critical)
        ->and(Severity::fromCvssScore(8.9))->toBe(Severity::High)
        // v3/v4 "None" (0.0) has no case of its own: it stays Unknown.
        ->and(Severity::fromCvssScore(0.0))->toBe(Severity::Unknown);
});

// Bug 5 — v3 ignored the input vector's own temporal / environmental metrics.
it('applies the vector\'s own temporal and environmental metrics on v2, v3 and v4 alike', function () {
    $calc = new CvssCalculator;

    expect($calc->temporalScore(FIX1233_V3.'/E:U'))->toBe(9.0)
        ->and($calc->temporalScore(FIX1233_V3.'/E:U', ['E' => 'H']))->toBe(9.8) // explicit modifier overrides
        ->and($calc->temporalScore(FIX1233_V3.'/E:U', ['E' => 'X']))->toBe(9.0) // X is a no-op, as on v2 / v4
        ->and($calc->temporalScore(FIX1233_V3.'/E:U/MAV:P'))->toBe(9.0)         // environmental left out
        ->and($calc->temporalScore('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O'))->toBe(8.8);

    $env = $calc->environmental(FIX1233_V3.'/E:U', ['CR' => 'H']);
    expect($env['score'] ?? null)->toBe(9.0)
        ->and($env['vector'] ?? null)->toBe(FIX1233_V3.'/E:U/CR:H');

    $env = $calc->environmental(FIX1233_V3.'/MAV:P/CR:L', ['CR' => 'H']);
    expect($env['score'] ?? null)->toBe(6.8)
        ->and($env['vector'] ?? null)->toBe(FIX1233_V3.'/MAV:P/CR:H');

    // Same answer whichever way the metrics arrive, on every version, and
    // the same as CvssVector's scores for the vector as written.
    foreach ([
        [FIX1233_V2, ['E' => 'U', 'RL' => 'OF'], ['CDP' => 'LM', 'TD' => 'M', 'CR' => 'H']],
        [FIX1233_V3, ['E' => 'U', 'RL' => 'O'], ['MAV' => 'L', 'CR' => 'L', 'MC' => 'L']],
        [FIX1233_V4, ['E' => 'U'], ['MAV' => 'P', 'CR' => 'L']],
    ] as [$base, $temporal, $environmental]) {
        $suffix = fn (array $m) => implode('', array_map(fn ($k, $v) => "/{$k}:{$v}", array_keys($m), $m));
        $written = $base.$suffix($temporal).$suffix($environmental);
        $vector = CvssVector::parse($written);

        expect($calc->temporalScore($base.$suffix($temporal)))->toBe($calc->temporalScore($base, $temporal), $written)
            ->and($calc->temporalScore($written))->toBe($calc->temporalScore($base, $temporal), $written)
            ->and($calc->temporalScore($written))->toBe($vector?->temporalScore(), $written)
            ->and($calc->environmental($written, [])['score'] ?? null)->toBe($calc->environmental($base, $temporal + $environmental)['score'] ?? null, $written)
            ->and($calc->environmental($written, [])['score'] ?? null)->toBe($vector?->environmentalScore(), $written)
            ->and(CvssVector::parse($calc->environmental($written, [])['vector'] ?? '')?->toString())->toBe($vector?->toString(), $written);
    }

    // v4 temporal (threat) score: base + E only, as documented — an
    // environmental MAV:P in the vector does not lower it.
    expect($calc->temporalScore(FIX1233_V4.'/MAV:P', ['E' => 'A']))->toBe(9.3)
        ->and($calc->temporalScore(FIX1233_V4.'/E:U/MAV:P'))->toBe(8.1)
        ->and(CvssVector::parse(FIX1233_V4.'/E:U/MAV:P')?->temporalScore())->toBe(8.1)
        ->and($calc->environmental(FIX1233_V4.'/E:U/MAV:P', [])['score'] ?? null)->toBe(Cvss4::vectorScore(FIX1233_V4.'/E:U/MAV:P'));
});

// Bug 6 — lowercase / parenthesised v4 vectors fell through to the v3 parser.
it('routes environmental() for v4 vectors exactly like baseScore()', function () {
    $calc = new CvssCalculator;
    foreach ([strtolower(FIX1233_V4), '('.FIX1233_V4.')', ' '.FIX1233_V4.' '] as $vector) {
        $result = $calc->environmental($vector, ['E' => 'U']);
        expect($calc->baseScore($vector))->toBe(9.3)
            ->and($result['score'] ?? null)->toBe(8.1)
            ->and($result['vector'] ?? null)->toBe(FIX1233_V4.'/E:U')
            ->and($calc->temporalScore($vector, ['E' => 'U']))->toBe(8.1);
    }
});

// Bug 7 — a lowercase metric already in the vector was duplicated.
it('replaces a metric the v4 vector already carries in any casing', function () {
    $result = Cvss4::environmental(FIX1233_V4.'/e:A/cr:m', ['E' => 'U', 'CR' => 'H']);

    expect($result['score'] ?? null)->toBe(8.1)
        ->and($result['vector'] ?? null)->toBe(FIX1233_V4.'/E:U/CR:H')
        ->and(Cvss4::vectorScore($result['vector'] ?? ''))->toBe(8.1)
        ->and(substr_count(strtoupper($result['vector'] ?? ''), '/E:'))->toBe(1)
        ->and((new CvssCalculator)->environmental(FIX1233_V4.'/e:A', ['E' => 'U'])['vector'] ?? null)->toBe(FIX1233_V4.'/E:U')
        // The vector's own metrics stay when not overridden; supplemental ones pass through.
        ->and(Cvss4::environmental(FIX1233_V4.'/E:P/S:P', ['MAV' => 'L'])['vector'] ?? null)->toBe(FIX1233_V4.'/E:P/MAV:L/S:P');
});

// Bug 8 — an empty value was "not defined" for CvssVector only.
it('rejects an empty metric value on every parser alike', function () {
    $calc = new CvssCalculator;
    foreach ([FIX1233_V3.'/E:', FIX1233_V3.'/MAV:', FIX1233_V4.'/E:', FIX1233_V4.'/MSI:', FIX1233_V2.'/E:', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:/A:H'] as $vector) {
        expect(CvssVector::parse($vector))->toBeNull($vector)
            ->and($calc->baseScore($vector))->toBeNull($vector)
            ->and($calc->environmental($vector, []))->toBeNull($vector);
    }
    expect($calc->parse(FIX1233_V3.'/E:'))->toBeNull()
        ->and(Cvss4::vectorScore(FIX1233_V4.'/E:'))->toBeNull()
        ->and(Cvss2::parse(FIX1233_V2.'/E:'))->toBeNull()
        // X stays the spelling of "not defined", and an unknown key is still ignored.
        ->and(CvssVector::parse(FIX1233_V3.'/E:X')?->toString())->toBe(FIX1233_V3)
        ->and(CvssVector::parse(FIX1233_V3.'/FOO:')?->toString())->toBe(FIX1233_V3);
});

// Bug 9 — modifiers on an inferred vector were lost on a rebuild.
it('keeps modifiers applied to an inferred vector through toArray() / fromArray() and copies', function () {
    $record = (new VulnerabilityData('CVE-2024-0003', 'x', cvssV3Score: 7.5))->withCvssModifiers(['E' => 'U']);
    $again = VulnerabilityData::fromArray(json_decode((string) json_encode($record->toArray()), true));
    $enriched = $record->withThreatSignals(0.4, 0.9, true);

    expect($record->cvssV3Vector)->toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:U')
        ->and($record->isInferred('cvss_v3_vector'))->toBeTrue()
        ->and($again->toArray())->toBe($record->toArray())
        ->and($again->isInferred('cvss_v3_vector'))->toBeTrue()          // the base is still representative
        ->and($again->reported('cvss_v3_vector'))->toBeNull()
        ->and($again->adjustedCvssScore())->toBe($record->adjustedCvssScore())
        ->and($enriched->cvssV3Vector)->toBe($record->cvssV3Vector)
        ->and($enriched->isInferred('cvss_v3_vector'))->toBeTrue();

    // v4 with threat, environmental and supplemental metrics alike.
    $v4 = (new VulnerabilityData('CVE-2024-0004', 'x', cvssV4Score: 9.3))->withCvssModifiers(['E' => 'P', 'MAV' => 'L', 'S' => 'P']);
    expect(VulnerabilityData::fromArray($v4->toArray())->cvssV4Vector)->toBe($v4->cvssV4Vector)
        ->and($v4->cvssV4Vector)->toBe(FIX1233_V4.'/E:P/MAV:L/S:P');

    // A record whose score changes re-infers its vector, the modifiers kept on the new base.
    $rescored = VulnerabilityData::fromArray(['cvss_v3_score' => 9.8] + $record->toArray());
    expect($rescored->cvssV3Vector)->toBe(FIX1233_V3.'/E:U')
        ->and($rescored->isInferred('cvss_v3_vector'))->toBeTrue();
});
