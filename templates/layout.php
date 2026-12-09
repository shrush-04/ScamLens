<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle ?? 'ScamLens') ?> | ScamLens</title>
    <meta name="description" content="<?= e($metaDescription ?? 'Check suspicious texts, emails, and links for common US scam red flags in plain English.') ?>">
    <?php if (!empty($robotsMeta)): ?>
        <meta name="robots" content="<?= e((string) $robotsMeta) ?>">
    <?php endif; ?>
    <?php if (!empty($canonicalUrl)): ?>
        <link rel="canonical" href="<?= e((string) $canonicalUrl) ?>">
    <?php endif; ?>
    <meta property="og:type" content="<?= e($ogType ?? 'website') ?>">
    <meta property="og:site_name" content="ScamLens">
    <meta property="og:title" content="<?= e(($pageTitle ?? 'ScamLens') . ' | ScamLens') ?>">
    <meta property="og:description" content="<?= e($metaDescription ?? 'Check suspicious texts, emails, and links for common US scam red flags in plain English.') ?>">
    <?php if (!empty($canonicalUrl)): ?>
        <meta property="og:url" content="<?= e((string) $canonicalUrl) ?>">
    <?php endif; ?>
    <?php if (!empty($structuredData) && is_array($structuredData)): ?>
        <script type="application/ld+json">
<?= json_encode($structuredData, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) ?>
        </script>
    <?php endif; ?>
    <link
        href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
        rel="stylesheet"
        crossorigin="anonymous"
    >
    <link rel="stylesheet" href="/assets/css/styles.css">
</head>
<body class="d-flex flex-column min-vh-100 bg-light">
    <a class="visually-hidden-focusable btn btn-primary btn-sm m-2 position-absolute top-0 start-0 z-3" href="#main-content">
        Skip to main content
    </a>

    <nav class="navbar navbar-expand-lg navbar-dark bg-dark border-bottom border-secondary-subtle">
        <div class="container">
            <a class="navbar-brand fw-bold d-flex align-items-center gap-2" href="/">
                <span class="badge bg-primary">SL</span>
                <span>ScamLens</span>
            </a>
            <button
                class="navbar-toggler"
                type="button"
                data-bs-toggle="collapse"
                data-bs-target="#mainNav"
                aria-controls="mainNav"
                aria-expanded="false"
                aria-label="Toggle navigation"
            >
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="mainNav">
                <ul class="navbar-nav ms-auto mb-2 mb-lg-0">
                    <li class="nav-item">
                        <a class="nav-link <?= ($currentPath ?? '') === '/' ? 'active' : '' ?>" href="/">
                            Check a Message
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link <?= str_starts_with($currentPath ?? '', '/scams') ? 'active' : '' ?>" href="/scams">
                            Common Scams
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link <?= ($currentPath ?? '') === '/about' ? 'active' : '' ?>" href="/about">
                            About
                        </a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>

    <main id="main-content" tabindex="-1" class="flex-grow-1 py-4 py-md-5">
        <div class="container">
            <?= $content ?? '' ?>
        </div>
    </main>

    <!-- AdSense Placeholder: Stays intentionally empty until Google AdSense approval. No ad scripts are loaded. -->
    <aside class="container" aria-label="Advertisement slot" data-adsense-status="awaiting-approval"></aside>

    <footer class="bg-white border-top py-4 mt-auto">
        <div class="container">
            <div class="row gy-3 align-items-center">
                <div class="col-md-7">
                    <p class="small text-muted mb-1">
                        <strong>Disclaimer:</strong> ScamLens checks pasted text and links for common scam red flags for educational use only.
                        No automated check is 100% accurate, and fewer red flags do not guarantee a message is safe.
                    </p>
                    <p class="small text-muted mb-0">
                        We never store messages you paste. &copy; <?= date('Y') ?> ScamLens.
                    </p>
                </div>
                <div class="col-md-5 text-md-end">
                    <ul class="list-inline mb-0 small">
                        <li class="list-inline-item"><a class="footer-link" href="/about">About</a></li>
                        <li class="list-inline-item"><a class="footer-link" href="/contact">Contact</a></li>
                        <li class="list-inline-item"><a class="footer-link" href="/privacy">Privacy</a></li>
                        <li class="list-inline-item"><a class="footer-link" href="/terms">Terms</a></li>
                        <li class="list-inline-item"><a class="footer-link" href="/disclaimer">Disclaimer</a></li>
                    </ul>
                </div>
            </div>
        </div>
    </footer>

    <script
        src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"
        crossorigin="anonymous"
    ></script>
    <script src="/assets/js/app.js"></script>
</body>
</html>
