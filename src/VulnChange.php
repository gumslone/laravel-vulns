<?php

declare(strict_types=1);

namespace Gumslone\Vulns;

use Gumslone\Vulns\Data\VulnerabilityData;

/**
 * The classified difference between two snapshots of the same advisory —
 * what a re-query changed and how much it matters. Build one with
 * VulnChange::between($previous, $current) after refreshing a stored
 * vulnerability, then route on ->impact(): major changes (rescores in either
 * direction, severity shifts, range edits, a fix appearing) should reopen
 * triage; minor ones (wording, references) can update silently.
 */
final class VulnChange
{
    /**
     * @param  ChangeType[]  $changes
     * @param  array<string, array{0: mixed, 1: mixed}>  $details  field => [from, to]
     */
    private function __construct(
        public readonly string $vulnId,
        public readonly array $changes,
        public readonly array $details,
        public readonly VulnerabilityData $previous,
        public readonly VulnerabilityData $current,
    ) {}

    public static function between(VulnerabilityData $previous, VulnerabilityData $current): self
    {
        $changes = [];
        $details = [];

        // Compare like with like: v4-to-v4 when both snapshots carry v4,
        // else v3-to-v3 — never a v4 score against a v3 one, the scales are
        // calibrated differently. The primary version also classifies a
        // first-time score (null → value).
        $primary = $previous->cvssV4Score !== null && $current->cvssV4Score !== null ? 4 : 3;
        foreach (array_unique([$primary, 4, 3, 2]) as $version) {
            $oldScore = $previous->{"cvssV{$version}Score"};
            $newScore = $current->{"cvssV{$version}Score"};
            // A source dropping its score (value → null) is data loss
            // upstream, not a rescore. Beyond the primary version only
            // value-to-value moves count: a v3 9.8 → 5.3 downgrade must not
            // hide behind an unchanged v4 score.
            if ($newScore === null || $newScore === $oldScore || ($oldScore === null && $version !== $primary)) {
                continue;
            }
            $type = $oldScore === null || $newScore > $oldScore ? ChangeType::ScoreIncreased : ChangeType::ScoreDecreased;
            if (! in_array($type, $changes, true)) {
                $changes[] = $type;
            }
            $details["cvss_v{$version}_score"] = [$oldScore, $newScore];
        }

        if ($current->severity !== Severity::Unknown && $current->severity !== $previous->severity) {
            $changes[] = $previous->severity === Severity::Unknown
                || $current->severity->weight() > $previous->severity->weight()
                ? ChangeType::SeverityRaised
                : ChangeType::SeverityLowered;
            $details['severity'] = [$previous->severity->value, $current->severity->value];
        }

        // Order-insensitive: a feed re-emitting the same ranges in another
        // order (or with keys reordered) has not changed what is affected.
        if ($current->affectedRanges !== [] && self::rangesChanged($previous->affectedRanges, $current->affectedRanges)) {
            $changes[] = ChangeType::RangesChanged;
        }

        $newFixes = array_diff($current->fixedVersions, $previous->fixedVersions);
        if (($current->isFixed && ! $previous->isFixed) || $newFixes !== []) {
            $changes[] = ChangeType::FixAvailable;
            if ($newFixes !== []) {
                $details['fixed_versions'] = [$previous->fixedVersions, $current->fixedVersions];
            }
        }

        // KEV listing or CISA's SSVC "exploitation: active" — both are
        // confirmed in-the-wild exploitation.
        if ($current->isActivelyExploited() && ! $previous->isActivelyExploited()) {
            $changes[] = ChangeType::KnownExploited;
        }

        // Public exploit code appearing (or escalating PoC → weaponized) is
        // a re-triage trigger for anything previously deferred.
        if ($current->exploitMaturity()->weight() > $previous->exploitMaturity()->weight()) {
            $changes[] = ChangeType::ExploitPublished;
            $details['exploit_maturity'] = [$previous->exploitMaturity()->value, $current->exploitMaturity()->value];
        }

        if ($current->isWithdrawn && ! $previous->isWithdrawn) {
            $changes[] = ChangeType::Withdrawn;
        } elseif ($previous->isWithdrawn && ! $current->isWithdrawn) {
            // Reinstated: a triage closed on "withdrawn" must reopen.
            $changes[] = ChangeType::Reinstated;
        }

        if ($current->isDisputed !== $previous->isDisputed) {
            $changes[] = $current->isDisputed ? ChangeType::DisputeRaised : ChangeType::DisputeLifted;
        }

        if ($current->epssScore !== null && $previous->epssScore !== null
            && abs($current->epssScore - $previous->epssScore) >= 0.01) {
            // Crossing the common 0.1 triage threshold upward is major; any
            // other movement is informational.
            $changes[] = $current->epssScore >= 0.1 && $previous->epssScore < 0.1
                ? ChangeType::ExploitationLikely
                : ChangeType::EpssChanged;
            $details['epss_score'] = [$previous->epssScore, $current->epssScore];
        } elseif ($current->epssScore !== null && $previous->epssScore === null
            && $current->epssScore >= 0.1) {
            // The FIRST EPSS score for a stored advisory already above the
            // threshold fires too — like KEV listing does on first appearance.
            $changes[] = ChangeType::ExploitationLikely;
            $details['epss_score'] = [null, $current->epssScore];
        }

        if (self::textChanged($previous->summary, $current->summary)
            || self::textChanged($previous->details, $current->details)) {
            $changes[] = ChangeType::DescriptionUpdated;
        }

        if ($current->references !== [] && self::setChanged($previous->references, $current->references)) {
            $changes[] = ChangeType::ReferencesUpdated;
        }

        if (self::setChanged($previous->aliases, $current->aliases)) {
            $changes[] = ChangeType::AliasesUpdated;
        }

        if ($current->cwes !== [] && self::setChanged($previous->cwes, $current->cwes)) {
            $changes[] = ChangeType::MetadataUpdated;
        }

        return new self($current->vulnId, $changes, $details, $previous, $current);
    }

    /** The heaviest impact among all detected changes. */
    public function impact(): ChangeImpact
    {
        $impact = ChangeImpact::None;
        foreach ($this->changes as $change) {
            if ($change->impact()->weight() > $impact->weight()) {
                $impact = $change->impact();
            }
        }

        return $impact;
    }

    public function hasChanges(): bool
    {
        return $this->changes !== [];
    }

    public function isMajor(): bool
    {
        return $this->impact() === ChangeImpact::Major;
    }

    public function has(ChangeType $type): bool
    {
        return in_array($type, $this->changes, true);
    }

    /**
     * Human-readable one-liner for logs and notifications, e.g.
     * "score increased (5.0 → 8.1), description updated".
     */
    public function summary(): string
    {
        if ($this->changes === []) {
            return 'no changes';
        }

        return implode(', ', array_map(function (ChangeType $change): string {
            $label = str_replace('_', ' ', $change->value);

            // The version whose move matches this direction (v4, then v3, v2).
            $score = null;
            foreach (['cvss_v4_score', 'cvss_v3_score', 'cvss_v2_score'] as $key) {
                [$from, $to] = $this->details[$key] ?? [null, null];
                if ($to !== null && ($change === ChangeType::ScoreIncreased) === ($from === null || $to > $from)) {
                    $score = [$from, $to];
                    break;
                }
            }

            return match ($change) {
                ChangeType::ScoreIncreased, ChangeType::ScoreDecreased => sprintf(
                    '%s (%s → %s)', $label, $score[0] ?? '—', $score[1] ?? '—',
                ),
                ChangeType::SeverityRaised, ChangeType::SeverityLowered => sprintf(
                    '%s (%s → %s)', $label,
                    $this->details['severity'][0] ?? '—', $this->details['severity'][1] ?? '—',
                ),
                default => $label,
            };
        }, $this->changes));
    }

    private static function textChanged(?string $old, ?string $new): bool
    {
        return $new !== null && trim($new) !== trim($old ?? '');
    }

    /**
     * Order-insensitive comparison of range lists: each entry normalised
     * (object keys sorted, recursively), then the lists compared as sets.
     *
     * @param  array<int, mixed>  $old
     * @param  array<int, mixed>  $new
     */
    private static function rangesChanged(array $old, array $new): bool
    {
        $normalize = function (array $ranges): array {
            $out = array_map(fn ($r) => is_array($r) ? (string) json_encode(self::sortedKeys($r)) : 's:'.(is_scalar($r) ? (string) $r : ''), $ranges);
            sort($out);

            return array_values(array_unique($out));
        };

        return $normalize($old) !== $normalize($new);
    }

    /**
     * @param  array<array-key, mixed>  $value
     * @return array<array-key, mixed>
     */
    private static function sortedKeys(array $value): array
    {
        if (! array_is_list($value)) {
            ksort($value);
        }

        return array_map(fn ($v) => is_array($v) ? self::sortedKeys($v) : $v, $value);
    }

    /** Order-insensitive comparison for list fields sources emit unordered. */
    private static function setChanged(array $old, array $new): bool
    {
        $normalize = function (array $items): array {
            $out = array_map(fn ($i) => is_scalar($i) ? (string) $i : json_encode($i), $items);
            sort($out);

            return $out;
        };

        return $normalize($old) !== $normalize($new);
    }
}
