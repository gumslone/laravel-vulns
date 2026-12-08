<?php

declare(strict_types=1);

namespace Gumslone\Vulns;

/**
 * Normalized severity across all sources. Mirrors the CVSS qualitative
 * rating scale; `Unknown` is for advisories with neither a score nor a label.
 */
enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case Unknown = 'unknown';

    /**
     * The qualitative rating for a CVSS score. v3.x / v4.0 bands (the
     * default): 9.0–10.0 Critical, 7.0–8.9 High, 4.0–6.9 Medium, 0.1–3.9
     * Low. CVSS v2 has no Critical band — pass $cvssVersion 2 for a v2 score
     * and 7.0–10.0 is High (NVD's v2 scale: 0–3.9 Low, 4.0–6.9 Medium,
     * 7.0–10.0 High).
     *
     * A score of 0.0 is "None" in v3/v4; this enum has no None case (adding
     * one would break consumers' exhaustive matches), so it maps to Unknown,
     * as does a null score.
     */
    public static function fromCvssScore(?float $score, ?int $cvssVersion = null): self
    {
        return match (true) {
            $score === null => self::Unknown,
            $score >= 9.0 && $cvssVersion !== 2 => self::Critical,
            $score >= 7.0 => self::High,
            $score >= 4.0 => self::Medium,
            $score > 0.0 => self::Low,
            default => self::Unknown,
        };
    }

    /** Case-insensitive label mapping ("MODERATE", "important", …). */
    public static function fromLabel(?string $label): self
    {
        return match (strtolower(trim((string) $label))) {
            'critical' => self::Critical,
            'high', 'important' => self::High,
            'medium', 'moderate' => self::Medium,
            'low', 'minor' => self::Low,
            default => self::Unknown,
        };
    }

    /** Numeric weight for ordering (critical highest). */
    public function weight(): int
    {
        return match ($this) {
            self::Critical => 4,
            self::High => 3,
            self::Medium => 2,
            self::Low => 1,
            self::Unknown => 0,
        };
    }
}
