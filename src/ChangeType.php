<?php

declare(strict_types=1);

namespace Gumslone\Vulns;

/**
 * What specifically changed between two snapshots of the same advisory.
 * A downgrade is deliberately as major as an upgrade: it can release an
 * SLA-tracked assessment, which is a decision someone should look at —
 * not something to slip through unnoticed.
 */
enum ChangeType: string
{
    case ScoreIncreased = 'score_increased';
    case ScoreDecreased = 'score_decreased';
    case SeverityRaised = 'severity_raised';
    case SeverityLowered = 'severity_lowered';
    case RangesChanged = 'ranges_changed';
    case FixAvailable = 'fix_available';
    case KnownExploited = 'known_exploited';
    case ExploitationLikely = 'exploitation_likely';
    case ExploitPublished = 'exploit_published';
    case Withdrawn = 'withdrawn';
    /** A withdrawn advisory is live again — triage closed on "withdrawn" must reopen. */
    case Reinstated = 'reinstated';
    /** The advisory is now marked disputed (the vendor or CNA contests it). */
    case DisputeRaised = 'dispute_raised';
    /** A dispute was resolved and the finding is no longer contested. */
    case DisputeLifted = 'dispute_lifted';
    case EpssChanged = 'epss_changed';
    case DescriptionUpdated = 'description_updated';
    case ReferencesUpdated = 'references_updated';
    case AliasesUpdated = 'aliases_updated';
    case MetadataUpdated = 'metadata_updated';

    public function impact(): ChangeImpact
    {
        return match ($this) {
            self::ScoreIncreased,
            self::ScoreDecreased,
            self::SeverityRaised,
            self::SeverityLowered,
            self::RangesChanged,
            self::FixAvailable,
            // Landing in CISA KEV, exploit code appearing, EPSS crossing the
            // 0.1 triage threshold, or the advisory being retracted all
            // change what "this can wait" means.
            self::KnownExploited,
            self::ExploitationLikely,
            self::ExploitPublished,
            self::Withdrawn,
            // Reopened risk: a reinstated advisory, or a dispute resolved
            // against the "not a real vulnerability" reading, invalidates a
            // triage that was closed or deferred on that basis.
            self::Reinstated,
            self::DisputeLifted => ChangeImpact::Major,
            // A dispute being raised removes no risk — the advisory is still
            // reported — so it informs but must not auto-release anything.
            default => ChangeImpact::Minor,
        };
    }
}
