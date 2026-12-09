<?php

declare(strict_types=1);

require_once __DIR__ . '/UrlInspector.php';

/**
 * Rule-based scam message and URL analyzer.
 *
 * Evaluates text against weighted SQLite rules and inspects embedded URLs,
 * returning a capped risk score, a conservative risk level (never claiming "safe"),
 * plain-English red flags, defanged URL details, and a guessed scam category.
 */
final class Analyzer
{
    public const LEVEL_LOW = 'Low signals';
    public const LEVEL_SUSPICIOUS = 'Suspicious';
    public const LEVEL_LIKELY_SCAM = 'Likely scam';

    private const OFFICIAL_CHANNEL_REMINDER =
        'Always verify directly through an official website, app, or phone number you look up yourself—never use links or numbers inside an unexpected message.';

    private PDO $pdo;
    private UrlInspector $urlInspector;

    public function __construct(PDO $pdo, ?UrlInspector $urlInspector = null)
    {
        $this->pdo = $pdo;
        $this->urlInspector = $urlInspector ?? new UrlInspector($pdo);
    }

    /**
     * Analyze pasted text and any embedded links for common scam red flags.
     *
     * @return array{
     *     score: int,
     *     level: string,
     *     summary: string,
     *     reminder: string,
     *     red_flags: array<int, array{name: string, category: string, weight: int, explanation: string}>,
     *     urls: array<int, array{
     *         defanged_url: string,
     *         host: string,
     *         flags: array<int, array{name: string, category: string, weight: int, explanation: string}>,
     *         impersonated_brand: ?string
     *     }>,
     *     guessed_scam_type: ?string
     * }
     */
    public function analyze(string $text): array
    {
        $normalized = trim($text);
        if ($normalized === '') {
            return [
                'score' => 0,
                'level' => self::LEVEL_LOW,
                'summary' => 'Low signals found',
                'reminder' => self::OFFICIAL_CHANNEL_REMINDER,
                'red_flags' => [],
                'urls' => [],
                'guessed_scam_type' => null,
            ];
        }

        // Prepared statement to load all detection rules from SQLite.
        $stmt = $this->pdo->prepare(
            'SELECT id, name, category, pattern, weight, explanation FROM rules ORDER BY id ASC'
        );
        $stmt->execute();
        $rules = $stmt->fetchAll();

        $redFlags = [];
        $rawScore = 0;
        $categoryScores = [];
        $matchedRuleNames = [];

        foreach ($rules as $rule) {
            $pattern = $this->buildRegex((string) $rule['pattern']);

            // Suppress warnings on malformed regexes so one bad DB row never breaks analysis.
            $matched = @preg_match($pattern, $normalized);
            if ($matched === 1) {
                $weight = max(0, (int) $rule['weight']);
                $category = (string) $rule['category'];
                $name = (string) $rule['name'];

                $rawScore += $weight;
                $categoryScores[$category] = ($categoryScores[$category] ?? 0) + $weight;
                $matchedRuleNames[] = $name;

                $redFlags[] = [
                    'name' => $name,
                    'category' => $category,
                    'weight' => $weight,
                    'explanation' => (string) $rule['explanation'],
                ];
            }
        }

        // Inspect embedded URLs and merge their flags and weights into the total score.
        $urlReport = $this->urlInspector->inspect($normalized);
        foreach ($urlReport['flags'] as $linkFlag) {
            $redFlags[] = $linkFlag;
            $category = $linkFlag['category'];
            $categoryScores[$category] = ($categoryScores[$category] ?? 0) + $linkFlag['weight'];
        }
        $rawScore += $urlReport['score'];

        // Cap the final score at 100.
        $score = min(100, $rawScore);
        $level = $this->mapLevel($score);

        if ($redFlags === []) {
            $summary = 'Low signals found';
        } elseif ($level === self::LEVEL_LOW) {
            $summary = 'Low signals found (' . count($redFlags) . ' minor flag detected)';
        } elseif ($level === self::LEVEL_SUSPICIOUS) {
            $summary = 'Suspicious signals found (' . count($redFlags) . ' red flags detected)';
        } else {
            $summary = 'Multiple strong scam red flags found (' . count($redFlags) . ' red flags detected)';
        }

        return [
            'score' => $score,
            'level' => $level,
            'summary' => $summary,
            'reminder' => self::OFFICIAL_CHANNEL_REMINDER,
            'red_flags' => $redFlags,
            'urls' => $urlReport['urls'],
            'guessed_scam_type' => $this->guessScamType(
                $normalized,
                $categoryScores,
                $matchedRuleNames,
                $urlReport['impersonated_brands']
            ),
        ];
    }

    /**
     * Wrap a raw pattern body in delimiters with case-insensitive Unicode flags.
     */
    private function buildRegex(string $rawPattern): string
    {
        $escaped = str_replace('#', '\\#', $rawPattern);
        return '#' . $escaped . '#iu';
    }

    /**
     * Convert numeric score (0-100) into a user-facing risk level.
     */
    private function mapLevel(int $score): string
    {
        if ($score >= 55) {
            return self::LEVEL_LIKELY_SCAM;
        }

        if ($score >= 25) {
            return self::LEVEL_SUSPICIOUS;
        }

        return self::LEVEL_LOW;
    }

    /**
     * Infer the most likely scam category slug/label based on matched signals and URLs.
     *
     * @param array<string, int> $categoryScores
     * @param array<int, string> $matchedRuleNames
     * @param array<int, string> $impersonatedBrands
     */
    private function guessScamType(
        string $text,
        array $categoryScores,
        array $matchedRuleNames,
        array $impersonatedBrands
    ): ?string {
        if ($categoryScores === []) {
            return null;
        }

        if (in_array('Delivery or Toll Agency Impersonation', $matchedRuleNames, true)) {
            if (preg_match('#\b(?:e-?zpass|sunpass|fastrak|unpaid\s+toll)\b#i', $text) === 1) {
                return 'unpaid-toll-scam';
            }
            return 'package-delivery';
        }

        foreach ($impersonatedBrands as $brand) {
            if (in_array($brand, ['USPS', 'UPS', 'FedEx'], true)) {
                return 'package-delivery';
            }
            if (in_array($brand, ['IRS', 'Social Security'], true)) {
                return 'government-impersonation';
            }
        }

        if (
            in_array('US Government Agency Impersonation', $matchedRuleNames, true)
            || in_array('Arrest or Police Warrant Threat', $matchedRuleNames, true)
        ) {
            return 'government-impersonation';
        }

        if (in_array('Gift Card Payment Request', $matchedRuleNames, true)) {
            return 'gift-card-scam';
        }

        if (
            in_array('Cryptocurrency Payment Request', $matchedRuleNames, true)
            || in_array('Guaranteed High Investment Returns', $matchedRuleNames, true)
        ) {
            return 'crypto-investment-scam';
        }

        if (in_array('Easy High-Pay Remote Job Offer', $matchedRuleNames, true)) {
            return 'job-scam';
        }

        if (in_array('Lottery, Prize, or Unclaimed Grant', $matchedRuleNames, true)) {
            return 'prize-lottery-scam';
        }

        if (isset($categoryScores['credential_request'])) {
            return 'credential-phishing';
        }

        if (
            in_array('Major Brand or Bank Alert Impersonation', $matchedRuleNames, true)
            || $impersonatedBrands !== []
        ) {
            return 'brand-impersonation';
        }

        if (isset($categoryScores['payment_request'])) {
            return 'payment-scam';
        }

        return 'general-suspicious';
    }
}
