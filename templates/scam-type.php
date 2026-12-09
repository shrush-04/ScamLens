<?php
$redFlagLines = array_values(array_filter(
    array_map('trim', explode("\n", (string) ($scam['common_red_flags'] ?? ''))),
    static fn (string $line): bool => $line !== ''
));

$whatToDoLines = array_values(array_filter(
    array_map('trim', explode("\n", (string) ($scam['what_to_do'] ?? ''))),
    static fn (string $line): bool => $line !== ''
));

$reportUrl = (string) ($scam['report_url'] ?? 'https://ftc.gov/reportfraud');
?>

<div class="row justify-content-center">
    <div class="col-lg-9">
        <nav aria-label="breadcrumb" class="mb-3">
            <ol class="breadcrumb small">
                <li class="breadcrumb-item"><a href="/">Home</a></li>
                <li class="breadcrumb-item"><a href="/scams">Common Scams</a></li>
                <li class="breadcrumb-item active" aria-current="page"><?= e((string) $scam['title']) ?></li>
            </ol>
        </nav>

        <div class="card shadow-sm border-0 mb-4">
            <div class="card-body p-4">
                <span class="badge text-bg-light border text-dark mb-2">US Scam Guide</span>
                <h1 class="h2 fw-bold mb-3"><?= e((string) $scam['title']) ?></h1>
                <p class="lead text-muted mb-4"><?= e((string) $scam['summary']) ?></p>

                <div class="d-flex flex-wrap gap-2">
                    <a href="/" class="btn btn-primary">
                        Check a suspicious message
                    </a>
                    <a
                        href="<?= e($reportUrl) ?>"
                        target="_blank"
                        rel="noopener noreferrer"
                        class="btn btn-outline-danger"
                    >
                        Report at ftc.gov/reportfraud<span class="visually-hidden"> (opens in a new tab)</span>
                    </a>
                </div>
            </div>
        </div>

        <div class="card shadow-sm border-0 mb-4">
            <div class="card-header bg-white py-3">
                <h2 class="h5 mb-0">How it works</h2>
            </div>
            <div class="card-body">
                <p class="mb-0"><?= e((string) $scam['how_it_works']) ?></p>
            </div>
        </div>

        <div class="card shadow-sm border-0 mb-4">
            <div class="card-header bg-white py-3">
                <h2 class="h5 mb-0">Common red flags</h2>
            </div>
            <div class="card-body">
                <?php if ($redFlagLines === []): ?>
                    <p class="text-muted mb-0">Watch for urgency, unfamiliar links, or requests for sensitive details.</p>
                <?php else: ?>
                    <ul class="mb-0">
                        <?php foreach ($redFlagLines as $flagLine): ?>
                            <li class="mb-2"><?= e($flagLine) ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>
        </div>

        <div class="card shadow-sm border-primary-subtle mb-4">
            <div class="card-header bg-primary-subtle text-primary-emphasis py-3">
                <h2 class="h5 mb-0">What to do if you clicked or replied</h2>
            </div>
            <div class="card-body">
                <?php if ($whatToDoLines === []): ?>
                    <p class="mb-3">Verify independently through an official app or website and contact your bank if you shared payment info.</p>
                <?php else: ?>
                    <ol class="mb-3">
                        <?php foreach ($whatToDoLines as $step): ?>
                            <li class="mb-2"><?= e($step) ?></li>
                        <?php endforeach; ?>
                    </ol>
                <?php endif; ?>

                <div class="border-top pt-3 d-flex flex-wrap justify-content-between align-items-center gap-2">
                    <a
                        href="<?= e($reportUrl) ?>"
                        target="_blank"
                        rel="noopener noreferrer"
                        class="btn btn-danger btn-sm"
                    >
                        Report this scam at ftc.gov/reportfraud<span class="visually-hidden"> (opens in a new tab)</span>
                    </a>
                    <a href="/scams" class="small text-decoration-none">
                        &larr; Back to all common scams
                    </a>
                </div>
            </div>
        </div>
    </div>
</div>
