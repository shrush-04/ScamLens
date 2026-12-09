<?php

declare(strict_types=1);

/**
 * ScamLens Front Controller
 *
 * All HTTP requests are routed through this entry point.
 */

// Production-safe error settings: never leak stack traces or file paths to users.
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');

$logDir = dirname(__DIR__) . '/data/logs';
if (!is_dir($logDir)) {
    @mkdir($logDir, 0750, true);
}
ini_set('error_log', $logDir . '/php_errors.log');

set_exception_handler(static function (Throwable $e): void {
    error_log(sprintf(
        '[ScamLens Uncaught %s] %s in %s:%d',
        get_class($e),
        $e->getMessage(),
        $e->getFile(),
        $e->getLine()
    ));

    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/html; charset=UTF-8');
    }

    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Server Error | ScamLens</title></head>'
        . '<body style="font-family:system-ui,sans-serif;max-width:600px;margin:4rem auto;padding:1rem;">'
        . '<h1>Something went wrong</h1>'
        . '<p>We hit an unexpected error while processing your request. Please try again shortly.</p>'
        . '<p><a href="/">Return to ScamLens home</a></p>'
        . '</body></html>';
});

// Strict security headers compatible with Bootstrap 5 CDN (no 'unsafe-inline' required).
$cspDirectives = [
    "default-src 'self'",
    "script-src 'self' https://cdn.jsdelivr.net",
    "style-src 'self' https://cdn.jsdelivr.net",
    "img-src 'self' data:",
    "font-src 'self' https://cdn.jsdelivr.net",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
];
header('Content-Security-Policy: ' . implode('; ', $cspDirectives));
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

require_once dirname(__DIR__) . '/src/Database.php';
require_once dirname(__DIR__) . '/src/Router.php';
require_once dirname(__DIR__) . '/src/Csrf.php';
require_once dirname(__DIR__) . '/src/RateLimiter.php';
require_once dirname(__DIR__) . '/src/Analyzer.php';

/**
 * Escape dynamic output for HTML contexts to prevent XSS.
 */
function e(?string $value): string
{
    return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Build a validated base URL (prevents Host-header injection).
 */
function getBaseUrl(): string
{
    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $scheme = $isHttps ? 'https' : 'http';

    $rawHost = $_SERVER['HTTP_HOST'] ?? 'localhost:8000';
    $host = is_string($rawHost) && preg_match('/^[a-zA-Z0-9.-]+(?::\d{1,5})?$/', $rawHost) === 1
        ? $rawHost
        : 'localhost:8000';

    return $scheme . '://' . $host;
}

/**
 * Render a template file inside the shared Bootstrap layout.
 *
 * @param array<string, mixed> $data
 */
function render(string $template, array $data = []): void
{
    // Restrict template names to safe single-segment identifiers to prevent path traversal.
    if (preg_match('/^[a-z0-9-]+$/', $template) !== 1) {
        http_response_code(500);
        echo 'Invalid template.';
        return;
    }

    $templatesDir = realpath(dirname(__DIR__) . '/templates');
    $templatePath = $templatesDir !== false ? realpath($templatesDir . '/' . $template . '.php') : false;
    $layoutPath = $templatesDir !== false ? realpath($templatesDir . '/layout.php') : false;

    if (
        $templatesDir === false
        || $templatePath === false
        || $layoutPath === false
        || !str_starts_with($templatePath, $templatesDir . DIRECTORY_SEPARATOR)
    ) {
        http_response_code(500);
        echo 'Template not found.';
        return;
    }

    if (!isset($data['canonicalUrl']) && isset($data['currentPath'])) {
        $path = (string) $data['currentPath'];
        $cleanPath = '/' . trim($path, '/');
        $cleanPath = $cleanPath === '/' ? '/' : $cleanPath;
        $data['canonicalUrl'] = getBaseUrl() . $cleanPath;
    }

    // Make view variables available in template scope without overwriting existing symbols.
    extract($data, EXTR_SKIP);

    ob_start();
    require $templatePath;
    $content = (string) ob_get_clean();

    require $layoutPath;
}

/**
 * Resolve the direct client IP from REMOTE_ADDR (do not trust spoofable headers).
 */
function getClientIp(): string
{
    $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '';
    return is_string($remoteAddr) && $remoteAddr !== '' ? $remoteAddr : '0.0.0.0';
}

// Start session early so GET pages can render CSRF tokens cleanly.
Csrf::startSession();

$rawPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$rawPath = is_string($rawPath) && $rawPath !== '' ? $rawPath : '/';

// Redirect redundant trailing slashes on GET requests to enforce clean canonical URLs.
if (
    strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET'
    && $rawPath !== '/'
    && str_ends_with($rawPath, '/')
) {
    $cleanTarget = '/' . trim($rawPath, '/');
    header('Location: ' . $cleanTarget, true, 301);
    exit;
}

$currentPath = '/' . trim($rawPath, '/');
$currentPath = $currentPath === '/' ? '/' : $currentPath;

$router = new Router();

// Home page: paste-and-check form.
$router->get('/', function () use ($currentPath): void {
    render('home', [
        'pageTitle' => 'Check a Suspicious Message',
        'metaDescription' => 'Paste a suspicious text, email, or link to spot common US scam red flags in plain English without storing your message.',
        'currentPath' => $currentPath,
        'errorMessage' => null,
        'oldMessage' => '',
    ]);
});

// Check submission: CSRF -> input validation -> DB rate limit -> Analyzer (no message storage).
$router->post('/check', function () use ($currentPath): void {
    $submittedToken = isset($_POST['_csrf_token']) && is_string($_POST['_csrf_token'])
        ? $_POST['_csrf_token']
        : null;

    if (!Csrf::verify($submittedToken)) {
        http_response_code(403);
        render('home', [
            'pageTitle' => 'Check a Suspicious Message',
            'metaDescription' => 'Paste a suspicious text, email, or link to spot common US scam red flags in plain English.',
            'currentPath' => '/',
            'robotsMeta' => 'noindex, nofollow',
            'errorMessage' => 'Your form session expired or was invalid. Please try submitting again.',
            'oldMessage' => '',
        ]);
        return;
    }

    $rawMessage = $_POST['message'] ?? '';
    $message = is_string($rawMessage) ? trim($rawMessage) : '';

    if ($message === '') {
        http_response_code(400);
        render('home', [
            'pageTitle' => 'Check a Suspicious Message',
            'metaDescription' => 'Paste a suspicious text, email, or link to spot common US scam red flags in plain English.',
            'currentPath' => '/',
            'robotsMeta' => 'noindex, nofollow',
            'errorMessage' => 'Please paste a suspicious text, email, or link before checking.',
            'oldMessage' => '',
        ]);
        return;
    }

    if (mb_strlen($message, 'UTF-8') > 5000) {
        http_response_code(400);
        render('home', [
            'pageTitle' => 'Check a Suspicious Message',
            'metaDescription' => 'Paste a suspicious text, email, or link to spot common US scam red flags in plain English.',
            'currentPath' => '/',
            'robotsMeta' => 'noindex, nofollow',
            'errorMessage' => 'Message is too long. Please limit your paste to 5,000 characters or fewer.',
            'oldMessage' => mb_substr($message, 0, 5000, 'UTF-8'),
        ]);
        return;
    }

    $pdo = Database::getConnection();
    $rateLimiter = new RateLimiter($pdo);
    $rateStatus = $rateLimiter->checkAndIncrement(getClientIp());

    if (!$rateStatus['allowed']) {
        http_response_code(429);
        header('Retry-After: ' . $rateStatus['retry_after']);
        $minutes = max(1, (int) ceil($rateStatus['retry_after'] / 60));

        render('home', [
            'pageTitle' => 'Rate Limit Reached',
            'metaDescription' => 'Rate limit notice for ScamLens message checks.',
            'currentPath' => '/',
            'robotsMeta' => 'noindex, nofollow',
            'errorMessage' => "Too many checks from your connection (max {$rateStatus['limit']} per 10 minutes). Please wait about {$minutes} minute(s) and try again.",
            'oldMessage' => $message,
        ]);
        return;
    }

    // Run analysis strictly in memory; $message is never persisted or logged.
    $analyzer = new Analyzer($pdo);
    $result = $analyzer->analyze($message);

    render('result', [
        'pageTitle' => 'Analysis Result',
        'metaDescription' => 'Plain-English scam red-flag analysis results and safe verification steps.',
        'currentPath' => $currentPath,
        'canonicalUrl' => getBaseUrl() . '/',
        'robotsMeta' => 'noindex, nofollow',
        'result' => $result,
    ]);
});

// Educational scam directory routes.
$router->get('/scams', function () use ($currentPath): void {
    $pdo = Database::getConnection();
    $stmt = $pdo->prepare('SELECT id, slug, title, summary FROM scam_types ORDER BY id ASC');
    $stmt->execute();
    $scamTypes = $stmt->fetchAll();

    $faqSchema = [
        '@context' => 'https://schema.org',
        '@type' => 'FAQPage',
        'mainEntity' => [
            [
                '@type' => 'Question',
                'name' => 'How can I tell if a text or email is a scam?',
                'acceptedAnswer' => [
                    '@type' => 'Answer',
                    'text' => 'Watch for urgent deadlines, threats of arrest or account suspension, requests for gift cards, wire transfers, or one-time passcodes, and unfamiliar lookalike web links.',
                ],
            ],
            [
                '@type' => 'Question',
                'name' => 'Where should I report a scam in the United States?',
                'acceptedAnswer' => [
                    '@type' => 'Answer',
                    'text' => 'Report fraud to the Federal Trade Commission at ftc.gov/reportfraud and forward suspicious spam texts to 7726.',
                ],
            ],
        ],
    ];

    render('scam-list', [
        'pageTitle' => 'Common US Scams Guide',
        'metaDescription' => 'Browse 20 common US text, email, and phone scams—how they work, red flags to spot, and what to do if you clicked.',
        'currentPath' => $currentPath,
        'scamTypes' => $scamTypes,
        'structuredData' => $faqSchema,
    ]);
});

$router->get('/scams/{slug}', function (array $params) use ($currentPath): void {
    $slug = trim((string) ($params['slug'] ?? ''));

    $pdo = Database::getConnection();
    $stmt = $pdo->prepare(
        'SELECT id, slug, title, summary, how_it_works, common_red_flags, what_to_do, report_url
         FROM scam_types
         WHERE slug = :slug
         LIMIT 1'
    );
    $stmt->execute([':slug' => $slug]);
    $scam = $stmt->fetch();

    if ($scam === false) {
        http_response_code(404);
        render('placeholder', [
            'pageTitle' => 'Scam Guide Not Found',
            'metaDescription' => 'The requested scam guide could not be found.',
            'robotsMeta' => 'noindex',
            'heading' => '404 — Scam Guide Not Found',
            'description' => 'We could not find a guide for that scam type. Browse all guides on /scams.',
            'currentPath' => $currentPath,
        ]);
        return;
    }

    $redFlagsText = str_replace("\n", '; ', trim((string) $scam['common_red_flags']));
    $whatToDoText = str_replace("\n", ' ', trim((string) $scam['what_to_do']));

    $faqSchema = [
        '@context' => 'https://schema.org',
        '@type' => 'FAQPage',
        'mainEntity' => [
            [
                '@type' => 'Question',
                'name' => 'How does the ' . $scam['title'] . ' work?',
                'acceptedAnswer' => [
                    '@type' => 'Answer',
                    'text' => (string) $scam['how_it_works'],
                ],
            ],
            [
                '@type' => 'Question',
                'name' => 'What are common red flags of a ' . $scam['title'] . '?',
                'acceptedAnswer' => [
                    '@type' => 'Answer',
                    'text' => $redFlagsText !== '' ? $redFlagsText : (string) $scam['summary'],
                ],
            ],
            [
                '@type' => 'Question',
                'name' => 'What should I do if I clicked a ' . $scam['title'] . ' link?',
                'acceptedAnswer' => [
                    '@type' => 'Answer',
                    'text' => $whatToDoText,
                ],
            ],
        ],
    ];

    render('scam-type', [
        'pageTitle' => (string) $scam['title'],
        'metaDescription' => (string) $scam['summary'],
        'ogType' => 'article',
        'currentPath' => $currentPath,
        'scam' => $scam,
        'structuredData' => $faqSchema,
    ]);
});

// Legal & informational pages.
$router->get('/privacy', function () use ($currentPath): void {
    render('privacy', [
        'pageTitle' => 'Privacy Policy',
        'metaDescription' => 'ScamLens Privacy Policy: we never store pasted messages, use minimal CSRF cookies, and explain Google AdSense cookies clearly.',
        'currentPath' => $currentPath,
    ]);
});

$router->get('/terms', function () use ($currentPath): void {
    render('terms', [
        'pageTitle' => 'Terms of Use',
        'metaDescription' => 'Terms of Use for ScamLens educational scam-checking tools and guides.',
        'currentPath' => $currentPath,
    ]);
});

$router->get('/about', function () use ($currentPath): void {
    render('about', [
        'pageTitle' => 'About ScamLens',
        'metaDescription' => 'Learn how ScamLens helps US users spot common text, email, and link red flags without storing pasted messages.',
        'currentPath' => $currentPath,
    ]);
});

$router->get('/disclaimer', function () use ($currentPath): void {
    render('disclaimer', [
        'pageTitle' => 'Disclaimer',
        'metaDescription' => 'ScamLens identifies common red flags for educational use only and cannot guarantee a message is safe.',
        'currentPath' => $currentPath,
    ]);
});

// Contact / feedback form (GET + POST with CSRF & rate limiting).
$router->get('/contact', function () use ($currentPath): void {
    $topicParam = $_GET['topic'] ?? 'general';
    $allowedTopics = ['wrong-result', 'scam-suggestion', 'general'];
    $topic = is_string($topicParam) && in_array($topicParam, $allowedTopics, true)
        ? $topicParam
        : 'general';

    render('contact', [
        'pageTitle' => 'Contact & Feedback',
        'metaDescription' => 'Report an inaccurate red-flag result, suggest a new scam guide, or contact the ScamLens team.',
        'currentPath' => $currentPath,
        'topic' => $topic,
    ]);
});

$router->post('/contact', function () use ($currentPath): void {
    $submittedToken = isset($_POST['_csrf_token']) && is_string($_POST['_csrf_token'])
        ? $_POST['_csrf_token']
        : null;

    $allowedTopics = ['wrong-result', 'scam-suggestion', 'general'];
    $rawTopic = $_POST['topic'] ?? 'general';
    $topic = is_string($rawTopic) && in_array($rawTopic, $allowedTopics, true) ? $rawTopic : 'general';
    $email = is_string($_POST['email'] ?? null) ? trim($_POST['email']) : '';
    $feedback = is_string($_POST['feedback'] ?? null) ? trim($_POST['feedback']) : '';

    if (!Csrf::verify($submittedToken)) {
        http_response_code(403);
        render('contact', [
            'pageTitle' => 'Contact & Feedback',
            'metaDescription' => 'Report an inaccurate red-flag result or contact the ScamLens team.',
            'currentPath' => $currentPath,
            'robotsMeta' => 'noindex, nofollow',
            'topic' => $topic,
            'oldEmail' => $email,
            'oldFeedback' => $feedback,
            'errorMessage' => 'Your form session expired or was invalid. Please reload and try again.',
        ]);
        return;
    }

    if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        http_response_code(400);
        render('contact', [
            'pageTitle' => 'Contact & Feedback',
            'metaDescription' => 'Report an inaccurate red-flag result or contact the ScamLens team.',
            'currentPath' => $currentPath,
            'robotsMeta' => 'noindex, nofollow',
            'topic' => $topic,
            'oldEmail' => $email,
            'oldFeedback' => $feedback,
            'errorMessage' => 'Please enter a valid email address or leave the email field blank.',
        ]);
        return;
    }

    if ($feedback === '' || mb_strlen($feedback, 'UTF-8') > 2000) {
        http_response_code(400);
        render('contact', [
            'pageTitle' => 'Contact & Feedback',
            'metaDescription' => 'Report an inaccurate red-flag result or contact the ScamLens team.',
            'currentPath' => $currentPath,
            'robotsMeta' => 'noindex, nofollow',
            'topic' => $topic,
            'oldEmail' => $email,
            'oldFeedback' => mb_substr($feedback, 0, 2000, 'UTF-8'),
            'errorMessage' => 'Please enter feedback between 1 and 2,000 characters.',
        ]);
        return;
    }

    $pdo = Database::getConnection();
    $rateLimiter = new RateLimiter($pdo, 5, 600);
    $rateStatus = $rateLimiter->checkAndIncrement('contact:' . getClientIp());

    if (!$rateStatus['allowed']) {
        http_response_code(429);
        header('Retry-After: ' . $rateStatus['retry_after']);
        render('contact', [
            'pageTitle' => 'Contact & Feedback',
            'metaDescription' => 'Report an inaccurate red-flag result or contact the ScamLens team.',
            'currentPath' => $currentPath,
            'robotsMeta' => 'noindex, nofollow',
            'topic' => $topic,
            'oldEmail' => $email,
            'oldFeedback' => $feedback,
            'errorMessage' => 'Too many feedback submissions in a short time. Please wait a few minutes and try again.',
        ]);
        return;
    }

    render('contact', [
        'pageTitle' => 'Contact & Feedback',
        'metaDescription' => 'Report an inaccurate red-flag result or contact the ScamLens team.',
        'currentPath' => $currentPath,
        'robotsMeta' => 'noindex, nofollow',
        'topic' => 'general',
        'successMessage' => 'Thank you for your feedback! We appreciate you helping improve ScamLens red-flag guides.',
    ]);
});

// Dynamic robots.txt and XML sitemap.
$router->get('/robots.txt', function (): void {
    header('Content-Type: text/plain; charset=UTF-8');
    $baseUrl = getBaseUrl();

    echo "User-agent: *\n";
    echo "Allow: /\n";
    echo "Disallow: /check\n\n";
    echo "Sitemap: {$baseUrl}/sitemap.xml\n";
});

$router->get('/sitemap.xml', function (): void {
    header('Content-Type: application/xml; charset=UTF-8');
    $baseUrl = getBaseUrl();

    $staticPaths = [
        ['path' => '/', 'priority' => '1.0'],
        ['path' => '/scams', 'priority' => '0.9'],
        ['path' => '/about', 'priority' => '0.6'],
        ['path' => '/contact', 'priority' => '0.5'],
        ['path' => '/privacy', 'priority' => '0.4'],
        ['path' => '/terms', 'priority' => '0.4'],
        ['path' => '/disclaimer', 'priority' => '0.4'],
    ];

    $pdo = Database::getConnection();
    $stmt = $pdo->prepare('SELECT slug FROM scam_types ORDER BY id ASC');
    $stmt->execute();
    $slugs = $stmt->fetchAll(PDO::FETCH_COLUMN);

    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n";

    foreach ($staticPaths as $entry) {
        $loc = htmlspecialchars($baseUrl . $entry['path'], ENT_XML1 | ENT_QUOTES, 'UTF-8');
        echo "  <url>\n";
        echo "    <loc>{$loc}</loc>\n";
        echo "    <priority>{$entry['priority']}</priority>\n";
        echo "  </url>\n";
    }

    foreach ($slugs as $slug) {
        if (!is_string($slug) || $slug === '') {
            continue;
        }
        $loc = htmlspecialchars($baseUrl . '/scams/' . rawurlencode($slug), ENT_XML1 | ENT_QUOTES, 'UTF-8');
        echo "  <url>\n";
        echo "    <loc>{$loc}</loc>\n";
        echo "    <priority>0.8</priority>\n";
        echo "  </url>\n";
    }

    echo '</urlset>' . "\n";
});

$router->setNotFoundHandler(function () use ($currentPath): void {
    render('placeholder', [
        'pageTitle' => 'Page Not Found',
        'metaDescription' => 'The requested page could not be found on ScamLens.',
        'robotsMeta' => 'noindex',
        'heading' => '404 — Page Not Found',
        'description' => 'The page you requested could not be found.',
        'currentPath' => $currentPath,
    ]);
});

$router->setMethodNotAllowedHandler(function (array $allowed) use ($currentPath): void {
    render('placeholder', [
        'pageTitle' => 'Method Not Allowed',
        'metaDescription' => 'HTTP method not allowed for this ScamLens route.',
        'robotsMeta' => 'noindex',
        'heading' => '405 — Method Not Allowed',
        'description' => 'Allowed HTTP method(s) for this URL: ' . implode(', ', $allowed),
        'currentPath' => $currentPath,
    ]);
});

$router->dispatch($_SERVER['REQUEST_METHOD'] ?? 'GET', $_SERVER['REQUEST_URI'] ?? '/');
