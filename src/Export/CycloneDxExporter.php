<?php

declare(strict_types=1);

namespace Gumslone\Vulns\Export;

use Gumslone\Vulns\Data\VulnerabilityData;
use Gumslone\Vulns\Severity;

/** A record as a CycloneDX 1.6 `vulnerabilities[]` entry (SBOM / VDR / VEX documents). */
final class CycloneDxExporter
{
    /** CycloneDX 1.6 `analysis.state` values. */
    public const STATES = ['resolved', 'resolved_with_pedigree', 'exploitable', 'in_triage', 'false_positive', 'not_affected'];

    /** CycloneDX 1.6 `analysis.justification` values. */
    public const JUSTIFICATIONS = [
        'code_not_present', 'code_not_reachable', 'requires_configuration', 'requires_dependency',
        'requires_environment', 'protected_by_compiler', 'protected_at_runtime', 'protected_at_perimeter',
        'protected_by_mitigating_control',
    ];

    /** CycloneDX 1.6 `analysis.response` values. */
    public const RESPONSES = ['can_not_fix', 'will_not_fix', 'update', 'rollback', 'workaround_available'];

    /** OpenVEX statuses (OpenVexExporter::STATUSES) => CycloneDX states. */
    public const OPENVEX_STATES = [
        'not_affected' => 'not_affected',
        'affected' => 'exploitable',
        'fixed' => 'resolved',
        'under_investigation' => 'in_triage',
    ];

    /**
     * OpenVEX justifications (OpenVexExporter::JUSTIFICATIONS) with a
     * CycloneDX equivalent. "vulnerable_code_cannot_be_controlled_by_adversary"
     * has none and is left out rather than guessed.
     */
    public const OPENVEX_JUSTIFICATIONS = [
        'component_not_present' => 'code_not_present',
        'vulnerable_code_not_present' => 'code_not_present',
        'vulnerable_code_not_in_execute_path' => 'code_not_reachable',
        'inline_mitigations_already_exist' => 'protected_by_mitigating_control',
    ];

    /**
     * VEX analysis accepts OpenVEX vocabulary too ("affected",
     * "under_investigation", …), mapped to CycloneDX's; values neither knows
     * are dropped rather than emitted as invalid CycloneDX.
     *
     * @param  string[]  $bomRefs  bom-refs (usually purls) of the components it affects
     * @param  array{state?: string, justification?: string, response?: string[], detail?: string}  $analysis  optional VEX analysis
     * @return array<string, mixed>
     */
    public static function export(VulnerabilityData $vuln, array $bomRefs = [], array $analysis = []): array
    {
        $ratings = [];
        foreach ([4 => 'CVSSv4', 3 => null, 2 => 'CVSSv2'] as $version => $method) {
            $score = $vuln->{"cvssV{$version}Score"};
            if ($score === null) {
                continue;
            }
            $vector = $vuln->{"cvssV{$version}Vector"};
            $ratings[] = array_filter([
                'source' => ['name' => $vuln->source],
                'score' => $score,
                'severity' => Severity::fromCvssScore($score, $version === 2 ? 2 : null)->value,
                'method' => $method ?? (str_starts_with((string) $vector, 'CVSS:3.0') ? 'CVSSv3' : 'CVSSv31'),
                'vector' => $vuln->isInferred("cvss_v{$version}_vector") ? null : $vector,
            ], fn ($v) => $v !== null);
        }
        if ($ratings === [] && $vuln->severity->value !== 'unknown') {
            $ratings[] = ['source' => ['name' => $vuln->source], 'severity' => $vuln->severity->value, 'method' => 'other'];
        }

        return array_filter([
            'bom-ref' => 'vuln-'.$vuln->vulnId,
            'id' => $vuln->vulnId,
            'source' => ['name' => $vuln->source, 'url' => $vuln->sourceUrl],
            'references' => array_map(fn (string $id) => ['id' => $id, 'source' => ['name' => explode('-', $id)[0]]], $vuln->aliases),
            'ratings' => $ratings,
            'cwes' => array_values(array_filter(array_map(
                fn ($cwe) => preg_match('/(\d+)/', (string) $cwe, $m) ? (int) $m[1] : null,
                $vuln->cwes,
            ))),
            'description' => $vuln->summary,
            'detail' => $vuln->details,
            'recommendation' => $vuln->remediationAdvice ?? ($vuln->fixedVersions !== [] ? 'Upgrade to '.implode(' or ', array_slice($vuln->fixedVersions, 0, 3)).'.' : null),
            'advisories' => array_values(array_filter(array_map(
                fn ($ref) => ($url = is_array($ref) ? ($ref['url'] ?? '') : (string) $ref) !== '' ? ['url' => $url] : null,
                $vuln->references,
            ))),
            'published' => $vuln->sourcePublishedAt?->format(DATE_ATOM),
            'updated' => $vuln->sourceModifiedAt?->format(DATE_ATOM),
            'rejected' => $vuln->isWithdrawn ? $vuln->sourceModifiedAt?->format(DATE_ATOM) : null,
            'analysis' => self::analysis($analysis),
            'affects' => array_map(fn (string $ref) => ['ref' => $ref], array_values($bomRefs)),
        ], fn ($v) => $v !== null && $v !== []);
    }

    /**
     * @param  array<string, mixed>  $analysis
     * @return array<string, mixed>
     */
    private static function analysis(array $analysis): array
    {
        $normalize = fn (mixed $v): string => is_string($v) ? strtolower(str_replace('-', '_', trim($v))) : '';

        $state = $normalize($analysis['state'] ?? null);
        $state = in_array($state, self::STATES, true) ? $state : (self::OPENVEX_STATES[$state] ?? null);

        $justification = $normalize($analysis['justification'] ?? null);
        $justification = in_array($justification, self::JUSTIFICATIONS, true)
            ? $justification
            : (self::OPENVEX_JUSTIFICATIONS[$justification] ?? null);

        $response = array_values(array_unique(array_filter(
            array_map($normalize, (array) ($analysis['response'] ?? [])),
            fn (string $r) => in_array($r, self::RESPONSES, true),
        )));

        $detail = $analysis['detail'] ?? null;

        return array_filter([
            'state' => $state,
            'justification' => $justification,
            'response' => $response,
            'detail' => is_string($detail) && trim($detail) !== '' ? $detail : null,
        ], fn ($v) => $v !== null && $v !== []);
    }
}
