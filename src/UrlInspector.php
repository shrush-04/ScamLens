<?php

declare(strict_types=1);

/**
 * Extracts, inspects, and defangs URLs found in pasted user text.
 *
 * URLs are never rendered as clickable links; every inspected URL is returned
 * in defanged form (http -> hxxp, . -> [.]) alongside plain-English flags.
 */
final class UrlInspector
{
    /** @var array<int, string> */
    private const SHORTENERS = [
        'bit.ly',
        'tinyurl.com',
        't.co',
        'goo.gl',
        'ow.ly',
        'is.gd',
        'buff.ly',
        'rb.gy',
        'cutt.ly',
        'shorturl.at',
        'rebrand.ly',
        'tiny.cc',
        'lnkd.in',
        'clk.im',
        's.id',
        't.ly',
    ];

    /** @var array<int, string> */
    private const SUSPICIOUS_TLDS = [
        'top',
        'xyz',
        'click',
        'icu',
        'buzz',
        'work',
        'tk',
        'ml',
        'ga',
        'cf',
        'gq',
        'loan',
        'win',
        'bid',
        'cfd',
        'sbs',
        'rest',
        'monster',
        'cam',
        'vip',
    ];

    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * Extract and inspect all URLs in the provided text.
     *
     * @return array{
     *     urls: array<int, array{
     *         defanged_url: string,
     *         host: string,
     *         flags: array<int, array{name: string, category: string, weight: int, explanation: string}>,
     *         impersonated_brand: ?string
     *     }>,
     *     flags: array<int, array{name: string, category: string, weight: int, explanation: string}>,
     *     score: int,
     *     impersonated_brands: array<int, string>
     * }
     */
    public function inspect(string $text): array
    {
        $rawUrls = $this->extractUrls($text);
        if ($rawUrls === []) {
            return [
                'urls' => [],
                'flags' => [],
                'score' => 0,
                'impersonated_brands' => [],
            ];
        }

        $brands = $this->loadBrands();
        $inspectedUrls = [];
        $uniqueFlags = [];
        $impersonatedBrands = [];

        foreach ($rawUrls as $rawUrl) {
            $parsed = $this->parseUrlParts($rawUrl);
            $host = $parsed['host'];
            $hasExplicitHttp = $parsed['explicit_http'];

            $urlFlags = [];
            $impersonatedBrand = null;

            if ($host !== '') {
                // 1. Known URL shortener.
                if ($this->isShortener($host)) {
                    $urlFlags[] = [
                        'name' => 'URL Shortener Used',
                        'category' => 'suspicious_link',
                        'weight' => 25,
                        'explanation' => 'Uses a link shortener (' . $this->defang($host) . ') that hides the real destination.',
                    ];
                }

                // 2. Suspicious top-level domain (TLD).
                $tld = $this->extractTld($host);
                if ($tld !== '' && in_array($tld, self::SUSPICIOUS_TLDS, true)) {
                    $urlFlags[] = [
                        'name' => 'Suspicious Top-Level Domain',
                        'category' => 'suspicious_link',
                        'weight' => 25,
                        'explanation' => 'Uses the .' . $tld . ' domain extension, which is frequently abused in phishing campaigns.',
                    ];
                }

                // 3. Raw IP address instead of a domain name.
                if ($this->isIpAddress($host)) {
                    $urlFlags[] = [
                        'name' => 'IP Address Link',
                        'category' => 'suspicious_link',
                        'weight' => 35,
                        'explanation' => 'Points directly to a numeric IP address instead of an organization domain name.',
                    ];
                } else {
                    // 4. Excessive hyphens or subdomains (only meaningful for domain names).
                    if ($this->hasManyHyphensOrSubdomains($host)) {
                        $urlFlags[] = [
                            'name' => 'Unusually Complex Domain',
                            'category' => 'suspicious_link',
                            'weight' => 25,
                            'explanation' => 'The web address contains many hyphens or nested subdomains, a common trick to mimic trusted sites.',
                        ];
                    }

                    // 5. Brand impersonation on a non-official domain.
                    $matchedBrand = $this->findImpersonatedBrand($host, $brands);
                    if ($matchedBrand !== null) {
                        $impersonatedBrand = $matchedBrand['name'];
                        $impersonatedBrands[] = $impersonatedBrand;
                        $urlFlags[] = [
                            'name' => 'Possible Brand Impersonation in Link',
                            'category' => 'brand_impersonation',
                            'weight' => 40,
                            'explanation' => sprintf(
                                'Mentions "%s" in a web address that does not belong to the official domain (%s).',
                                $matchedBrand['name'],
                                $this->defang($matchedBrand['official_domain'])
                            ),
                        ];
                    }
                }
            }

            // 6. Explicit unencrypted http:// scheme.
            if ($hasExplicitHttp) {
                $urlFlags[] = [
                    'name' => 'Insecure HTTP Link',
                    'category' => 'suspicious_link',
                    'weight' => 15,
                    'explanation' => 'Uses unencrypted http:// instead of https://, so traffic is not protected in transit.',
                ];
            }

            $inspectedUrls[] = [
                'defanged_url' => $this->defang($rawUrl),
                'host' => $host !== '' ? $this->defang($host) : '',
                'flags' => $urlFlags,
                'impersonated_brand' => $impersonatedBrand,
            ];

            // Deduplicate identical flag names across multiple URLs so one repeated link doesn't inflate the score.
            foreach ($urlFlags as $flag) {
                $key = $flag['name'] . '|' . $flag['explanation'];
                if (!isset($uniqueFlags[$key])) {
                    $uniqueFlags[$key] = $flag;
                }
            }
        }

        $aggregatedFlags = array_values($uniqueFlags);
        $score = 0;
        foreach ($aggregatedFlags as $flag) {
            $score += $flag['weight'];
        }

        return [
            'urls' => $inspectedUrls,
            'flags' => $aggregatedFlags,
            'score' => $score,
            'impersonated_brands' => array_values(array_unique($impersonatedBrands)),
        ];
    }

    /**
     * Extract unique URLs (full http/https URLs, www. links, or bare domain links) from text.
     *
     * @return array<int, string>
     */
    public function extractUrls(string $text): array
    {
        $pattern = '#'
            . '(?:https?://[^\s<>"\'\)\]]+)'
            . '|(?:(?<![a-z0-9@./-])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s<>"\'\)\]]*)?)'
            . '|(?:(?<![a-z0-9@./-])(?:[a-z0-9-]+\.)+(?:com|net|org|gov|edu|io|co|us|info|biz|top|xyz|click|icu|buzz|work|tk|ml|ga|cf|gq|loan|win|bid|cfd|sbs|rest|monster|cam|vip|ly|me|cc|tv|app|link|live|online|site)(?:/[^\s<>"\'\)\]]*)?(?![a-z0-9-]))'
            . '#iu';

        if (preg_match_all($pattern, $text, $matches) < 1) {
            return [];
        }

        $urls = [];
        foreach ($matches[0] as $candidate) {
            // Trim trailing sentence punctuation such as periods, commas, or closing quotes.
            $cleaned = rtrim($candidate, ".,!?;:)\"'");
            if ($cleaned !== '' && !in_array($cleaned, $urls, true)) {
                $urls[] = $cleaned;
            }
        }

        return $urls;
    }

    /**
     * Defang a URL or domain so it cannot be accidentally clicked in HTML or text.
     */
    public function defang(string $url): string
    {
        $defangedScheme = str_ireplace('http', 'hxxp', $url);
        return str_replace('.', '[.]', $defangedScheme);
    }

    /**
     * @return array<int, array{name: string, official_domain: string}>
     */
    private function loadBrands(): array
    {
        $stmt = $this->pdo->prepare('SELECT name, official_domain FROM brands ORDER BY id ASC');
        $stmt->execute();
        return $stmt->fetchAll();
    }

    /**
     * @return array{host: string, explicit_http: bool}
     */
    private function parseUrlParts(string $rawUrl): array
    {
        $explicitHttp = preg_match('#^http://#i', $rawUrl) === 1;
        $hasScheme = preg_match('#^https?://#i', $rawUrl) === 1;

        $urlToParse = $hasScheme ? $rawUrl : 'http://' . $rawUrl;
        $host = parse_url($urlToParse, PHP_URL_HOST);

        return [
            'host' => is_string($host) ? strtolower(trim($host, '.')) : '',
            'explicit_http' => $explicitHttp,
        ];
    }

    private function isShortener(string $host): bool
    {
        foreach (self::SHORTENERS as $shortener) {
            if ($host === $shortener || str_ends_with($host, '.' . $shortener)) {
                return true;
            }
        }

        return false;
    }

    private function extractTld(string $host): string
    {
        $parts = explode('.', $host);
        if (count($parts) < 2) {
            return '';
        }

        return strtolower((string) end($parts));
    }

    private function isIpAddress(string $host): bool
    {
        $trimmed = trim($host, '[]');
        return filter_var($trimmed, FILTER_VALIDATE_IP) !== false;
    }

    private function hasManyHyphensOrSubdomains(string $host): bool
    {
        if (substr_count($host, '-') >= 3) {
            return true;
        }

        // 5+ labels (e.g. a.b.c.example.com) means 3+ subdomains beyond domain + TLD.
        $labels = array_values(array_filter(explode('.', $host), static fn (string $label): bool => $label !== ''));
        return count($labels) >= 5;
    }

    /**
     * Check if a known brand appears in a host that is NOT its official domain/subdomain.
     *
     * @param array<int, array{name: string, official_domain: string}> $brands
     * @return array{name: string, official_domain: string}|null
     */
    private function findImpersonatedBrand(string $host, array $brands): ?array
    {
        $hostTokens = preg_split('/[.-]+/', $host) ?: [];
        $compactHost = str_replace(['.', '-'], '', $host);

        foreach ($brands as $brand) {
            $officialDomain = strtolower(trim($brand['official_domain']));
            if ($officialDomain === '') {
                continue;
            }

            // Allow the official root domain and any legitimate subdomain (e.g. smile.amazon.com).
            if ($host === $officialDomain || str_ends_with($host, '.' . $officialDomain)) {
                continue;
            }

            $compactBrand = strtolower((string) preg_replace('/[^a-z0-9]/i', '', $brand['name']));
            if ($compactBrand === '') {
                continue;
            }

            // Short names (<= 3 chars like 'ups', 'irs') require a whole dot/hyphen token
            // so normal words like 'startups.io' or 'firstbank.com' are not falsely flagged.
            if (strlen($compactBrand) <= 3) {
                if (in_array($compactBrand, $hostTokens, true)) {
                    return $brand;
                }
                continue;
            }

            if (str_contains($compactHost, $compactBrand)) {
                return $brand;
            }
        }

        return null;
    }
}
