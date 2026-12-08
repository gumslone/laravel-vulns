<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Support;

/**
 * CVSS v3.0 / v3.1 score calculator (base and environmental metric groups);
 * v2.0 and v4.0 vectors are routed to Cvss2 / Cvss4 so every public method
 * accepts any version. CvssVector wraps all three behind one value object.
 *
 * Implements the FIRST.org specification so an assessor can recompute a
 * vulnerability's score for their specific environment — e.g. lowering the
 * attack vector for an air-gapped deployment, or raising confidentiality
 * requirements for a system handling sensitive data.
 *
 * @see https://www.first.org/cvss/v3.1/specification-document
 */
class CvssCalculator
{
    private const AV = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2];

    private const AC = ['L' => 0.77, 'H' => 0.44];

    private const PR_UNCHANGED = ['N' => 0.85, 'L' => 0.62, 'H' => 0.27];

    private const PR_CHANGED = ['N' => 0.85, 'L' => 0.68, 'H' => 0.5];

    private const UI = ['N' => 0.85, 'R' => 0.62];

    private const CIA = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];

    private const REQUIREMENT = ['H' => 1.5, 'M' => 1.0, 'L' => 0.5, 'X' => 1.0];

    // Temporal metric groups
    private const E = ['X' => 1.0, 'H' => 1.0, 'F' => 0.97, 'P' => 0.94, 'U' => 0.91];

    private const RL = ['X' => 1.0, 'U' => 1.0, 'W' => 0.97, 'T' => 0.96, 'O' => 0.95];

    private const RC = ['X' => 1.0, 'C' => 1.0, 'R' => 0.96, 'U' => 0.92];

    /** Base metrics required in a valid vector. */
    private const BASE_METRICS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

    /**
     * Parse a CVSS v3.x vector string into its metric map.
     *
     * @return array<string, string>|null null when the vector is malformed
     */
    public function parse(string $vector): ?array
    {
        $vector = rtrim(trim($vector, " \t()"), '/');
        $parts = explode('/', $vector);

        // Optional prefix — but only a 3.x one: "CVSS:3.2" does not exist and
        // must not score as if it were 3.1.
        if ($parts && stripos($parts[0], 'CVSS:') === 0) {
            if (! preg_match('/^CVSS:3\.[01]$/i', $parts[0])) {
                return null;
            }
            array_shift($parts);
        }

        // One table for every parser (CvssVector's): base metrics must be
        // present, every known metric must carry a legal value ("C:Z" or
        // "E:Z" yields null, not a silently mis-scored vector), and a
        // repeated metric is malformed rather than "last one wins".
        $legal = CvssVector::legalValues('3.x');
        $metrics = [];
        foreach ($parts as $part) {
            if (! str_contains($part, ':')) {
                return null;
            }
            [$key, $value] = explode(':', $part, 2);
            $key = strtoupper(trim($key));
            $value = strtoupper(trim($value));
            if (isset($metrics[$key])) {
                return null;
            }
            if (isset($legal[$key]) && $value !== 'X' && ! in_array($value, $legal[$key], true)) {
                return null;
            }
            $metrics[$key] = $value;
        }

        foreach (self::BASE_METRICS as $key) {
            if (! isset($metrics[$key]) || $metrics[$key] === 'X') {
                return null;
            }
        }

        return $metrics;
    }

    /**
     * Base score for a vector string, or null when it can't be parsed.
     */
    public function baseScore(string $vector): ?float
    {
        // v4.0 and v2.0 use different equations entirely — route them to
        // their calculators so callers can stay version-agnostic.
        return match (CvssVector::majorVersionOf($vector)) {
            4 => Cvss4::baseScore($vector),
            2 => Cvss2::baseScore($vector),
            default => ($m = $this->parse($vector)) ? $this->computeBase($m) : null,
        };
    }

    /** '2.0' | '3.0' | '3.1' | '4.0' | null — see CvssVector::versionOf(). */
    public function version(string $vector): ?string
    {
        return CvssVector::versionOf($vector);
    }

    /**
     * Temporal score — base × the temporal group: E / RL / RC for v2 and v3,
     * the Threat metric (E) for v4. Temporal metrics the vector already
     * carries apply, and $modifiers override them ('X' / null / '' are
     * no-ops, as on every path). Environmental metrics — in the vector or in
     * $modifiers — are not part of a temporal score and are left out on
     * every version; use environmental() for the full score. Null on a parse
     * error or an illegal modifier value.
     *
     * @param  array<string, string>  $modifiers  e.g. ['E' => 'F', 'RL' => 'O']
     */
    public function temporalScore(string $baseVector, array $modifiers = []): ?float
    {
        switch (CvssVector::majorVersionOf($baseVector)) {
            case 4: // v4 has a single threat metric; the MacroVector scores it natively
                $threat = CvssVector::parse($baseVector)?->withoutEnvironmental();

                return $threat === null ? null : (Cvss4::environmental($threat->toString(), array_intersect_key(
                    array_change_key_case($modifiers, CASE_UPPER), ['E' => true],
                ))['score'] ?? null);
            case 2:
                return Cvss2::temporalScore($baseVector, $modifiers);
        }

        $metrics = $this->parse($baseVector);
        $modifiers = $this->modifiers($modifiers);
        if ($metrics === null || $modifiers === null) {
            return null;
        }

        return $this->roundUp($this->computeBase($metrics) * $this->temporalFactor($modifiers + $this->ownModifiers($metrics)));
    }

    /**
     * Recompute the environmental score after applying modified base metrics,
     * security requirements, and the temporal group. Temporal and
     * environmental metrics the vector already carries apply; $modifiers
     * override them, and the returned vector carries both. Metrics set
     * nowhere (or 'X') fall back to the corresponding base value. Same
     * semantics for v2, v3 and v4 vectors.
     *
     * @param  array<string, string>  $modifiers  e.g. ['MAV' => 'L', 'CR' => 'H', 'E' => 'F']
     * @return array{score: float, vector: string}|null
     */
    public function environmental(string $baseVector, array $modifiers): ?array
    {
        // v4.0 recalculation is native to the MacroVector algorithm — route
        // there so assessors can adjust v4-only advisories too. v4 modifier
        // keys differ (MVC/MVI/MVA/MSC/MSI/MSA/MAT instead of MC/MI/MA/MS).
        // Routed exactly as baseScore() routes, so a lowercase or
        // parenthesised v4 vector reaches the v4 calculator here too.
        switch (CvssVector::majorVersionOf($baseVector)) {
            case 4:
                return Cvss4::environmental($baseVector, $modifiers);
            case 2:
                return Cvss2::environmental($baseVector, $modifiers);
        }

        $base = $this->parse($baseVector);
        if (! $base) {
            return null;
        }
        $version = CvssVector::versionOf($baseVector) ?? '3.1';

        $modifiers = $this->modifiers($modifiers);
        if ($modifiers === null) {
            return null;
        }
        $modifiers += $this->ownModifiers($base);

        $get = fn (string $modified, string $baseKey) => (($modifiers[$modified] ?? 'X') !== 'X')
            ? $modifiers[$modified]
            : $base[$baseKey];

        $mav = $get('MAV', 'AV');
        $mac = $get('MAC', 'AC');
        $mui = $get('MUI', 'UI');
        $ms = $get('MS', 'S');
        $mpr = $get('MPR', 'PR');
        $mc = $get('MC', 'C');
        $mi = $get('MI', 'I');
        $ma = $get('MA', 'A');

        $cr = $modifiers['CR'] ?? 'X';
        $ir = $modifiers['IR'] ?? 'X';
        $ar = $modifiers['AR'] ?? 'X';

        $scopeChanged = $ms === 'C';

        $miss = min(
            1 - (
                (1 - self::REQUIREMENT[$cr] * self::CIA[$mc])
                * (1 - self::REQUIREMENT[$ir] * self::CIA[$mi])
                * (1 - self::REQUIREMENT[$ar] * self::CIA[$ma])
            ),
            0.915,
        );

        // v3.1 changed the scope-changed ModifiedImpact term (3.0 reused the
        // base equation's (MISS − 0.02)^15); a 3.0 vector must score as 3.0.
        $modifiedImpact = match (true) {
            ! $scopeChanged => 6.42 * $miss,
            $version === '3.0' => 7.52 * ($miss - 0.029) - 3.25 * (($miss - 0.02) ** 15),
            default => 7.52 * ($miss - 0.029) - 3.25 * (($miss * 0.9731 - 0.02) ** 13),
        };

        $prTable = $scopeChanged ? self::PR_CHANGED : self::PR_UNCHANGED;
        $modifiedExploitability = 8.22 * self::AV[$mav] * self::AC[$mac] * $prTable[$mpr] * self::UI[$mui];

        if ($modifiedImpact <= 0) {
            $score = 0.0;
        } else {
            $raw = $scopeChanged
                ? 1.08 * ($modifiedImpact + $modifiedExploitability)
                : $modifiedImpact + $modifiedExploitability;
            $score = $this->roundUp($this->roundUp(min($raw, 10)) * $this->temporalFactor($modifiers));
        }

        return [
            'score' => $score,
            'vector' => $this->buildEnvironmentalVector($base, $modifiers, $version),
        ];
    }

    /**
     * Uppercased, validated v3 modifier map: "not defined" (null / '' / X)
     * and unknown keys are dropped, and an illegal value makes the whole
     * request invalid — a typo like E:Z must never score as "none", and a
     * lowercase key behaves the same as on the v2 and v4 paths.
     *
     * @return array<string, string>|null
     */
    private function modifiers(array $modifiers): ?array
    {
        $legal = CvssVector::legalValues('3.x');
        $applied = [];
        foreach ($modifiers as $key => $value) {
            if ($value === null) {
                continue;
            }
            if (! is_scalar($value)) {
                return null;
            }
            $key = strtoupper((string) $key);
            $value = strtoupper(trim((string) $value));
            if ($value === '' || $value === 'X' || ! isset($legal[$key]) || in_array($key, self::BASE_METRICS, true)) {
                continue;
            }
            if (! in_array($value, $legal[$key], true)) {
                return null;
            }
            $applied[$key] = $value;
        }

        return $applied;
    }

    /**
     * The temporal / environmental metrics a parsed vector itself carries
     * ("X" dropped) — applied under any explicitly passed modifier.
     *
     * @param  array<string, string>  $metrics  parse() output
     * @return array<string, string>
     */
    private function ownModifiers(array $metrics): array
    {
        return $this->modifiers($metrics) ?? [];
    }

    /**
     * Combined temporal multiplier E × RL × RC.
     *
     * @param  array<string, string>  $modifiers
     */
    private function temporalFactor(array $modifiers): float
    {
        return self::E[$modifiers['E'] ?? 'X']
            * self::RL[$modifiers['RL'] ?? 'X']
            * self::RC[$modifiers['RC'] ?? 'X'];
    }

    private function computeBase(array $m): float
    {
        $scopeChanged = ($m['S'] ?? 'U') === 'C';

        $iss = 1 - ((1 - self::CIA[$m['C']]) * (1 - self::CIA[$m['I']]) * (1 - self::CIA[$m['A']]));

        $impact = $scopeChanged
            ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15)
            : 6.42 * $iss;

        $prTable = $scopeChanged ? self::PR_CHANGED : self::PR_UNCHANGED;
        $exploitability = 8.22 * self::AV[$m['AV']] * self::AC[$m['AC']] * $prTable[$m['PR']] * self::UI[$m['UI']];

        if ($impact <= 0) {
            return 0.0;
        }

        $raw = $scopeChanged ? 1.08 * ($impact + $exploitability) : $impact + $exploitability;

        return $this->roundUp(min($raw, 10));
    }

    /**
     * CVSS v3.1 "Roundup": round up to one decimal place.
     */
    private function roundUp(float $value): float
    {
        $scaled = (int) round($value * 100000);

        if ($scaled % 10000 === 0) {
            return $scaled / 100000;
        }

        return (floor($scaled / 10000) + 1) / 10;
    }

    /**
     * @param  array<string, string>  $base
     * @param  array<string, string>  $modifiers
     */
    private function buildEnvironmentalVector(array $base, array $modifiers, string $version = '3.1'): string
    {
        $order = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
        $parts = ["CVSS:{$version}"];

        foreach ($order as $key) {
            $parts[] = "{$key}:{$base[$key]}";
        }

        foreach (['E', 'RL', 'RC', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA', 'CR', 'IR', 'AR'] as $key) {
            if (isset($modifiers[$key]) && $modifiers[$key] !== 'X') {
                $parts[] = "{$key}:{$modifiers[$key]}";
            }
        }

        return implode('/', $parts);
    }

    /**
     * Qualitative severity label for a numeric score.
     */
    public function severityLabel(float $score): string
    {
        return match (true) {
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0.0 => 'low',
            default => 'none',
        };
    }
}
