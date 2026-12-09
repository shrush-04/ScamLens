<?php
$score = max(0, min(100, (int) ($result['score'] ?? 0)));
$scoreStep = (int) (round($score / 5) * 5);
$level = (string) ($result['level'] ?? 'Low signals');
$summary = (string) ($result['summary'] ?? 'Low signals found');
$reminder = (string) ($result['reminder'] ?? '');
$redFlags = is_array($result['red_flags'] ?? null) ? $result['red_flags'] : [];
$urls = is_array($result['urls'] ?? null) ? $result['urls'] : [];
$guessedType = $result['guessed_scam_type'] ?? null;

$badgeClass = 'text-bg-success';
$barClass = 'bg-success';
$alertClass = 'alert-info';

if ($level === Analyzer::LEVEL_SUSPICIOUS) {
    $badgeClass = 'text-bg-warning';
    $barClass = 'bg-warning';
    $alertClass = 'alert-warning';
} elseif ($level === Analyzer::LEVEL_LIKELY_SCAM) {
    $badgeClass = 'text-bg-danger';
    $barClass = 'bg-danger';
    $alertClass = 'alert-danger';
}
?>

<div class="row justify-content-center">
    <div class="col-lg-9">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
            <h1 class="h3 mb-0">Analysis Result</h1>
            <a href="/" class="btn btn-outline-primary btn-sm">Check another message</a>
        </div>

        <!-- Score & Risk Level Summary -->
        <div class="card shadow-sm border-0 mb-4">
            <div class="card-body p-4">
                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                    <div>
                        <div class="small text-uppercase text-muted fw-semibold mb-1">Risk Level</div>
                        <span class="badge fs-6 px-3 py-2 <?= e($badgeClass) ?>">
                            <?= e($level) ?>
                        </span>
                    </div>
                    <div class="text-md-end">
                        <div class="small text-uppercase text-muted fw-semibold mb-1">Red-Flag Score</div>
                        <div class="fs-4 fw-bold"><?= $score ?> / 100</div>
                    </div>
                </div>

                <div
                    class="progress score-progress mb-3"
                    role="progressbar"
                    aria-label="Scam red-flag score"
                    aria-valuenow="<?= $score ?>"
                    aria-valuemin="0"
                    aria-valuemax="100"
                >
                    <div
                        class="progress-bar <?= e($barClass) ?> score-pct-<?= $scoreStep ?>"
                    ></div>
                </div>

                <p class="fw-semibold mb-2"><?= e($summary) ?></p>

                <?php if (is_string($guessedType) && $guessedType !== ''): ?>
                    <p class="small text-muted mb-2">
                        Closest pattern match:
                        <span class="badge text-bg-light border text-dark"><?= e($guessedType) ?></span>
                    </p>
                <?php endif; ?>

                <div class="alert <?= e($alertClass) ?> mb-0 small" role="note">
                    <strong>Important:</strong> <?= e($reminder) ?>
                    No automated check is 100% accurate—a low-signal result does not guarantee a message is safe.
                </div>
            </div>
        </div>

        <!-- Red Flags List -->
        <div class="card shadow-sm border-0 mb-4">
            <div class="card-header bg-white py-3">
                <h2 class="h5 mb-0">Red flags found (<?= count($redFlags) ?>)</h2>
            </div>
            <div class="card-body">
                <?php if ($redFlags === []): ?>
                    <p class="mb-0 text-muted">
                        <strong>Low signals found.</strong> None of our common text or link red-flag patterns matched this message.
                        If the request still feels unexpected, verify it independently through an official app, website, or phone number you look up yourself.
                    </p>
                <?php else: ?>
                    <ul class="list-group list-group-flush">
                        <?php foreach ($redFlags as $flag): ?>
                            <li class="list-group-item px-0">
                                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
                                    <span class="fw-semibold"><?= e((string) $flag['name']) ?></span>
                                    <div class="d-flex gap-2">
                                        <span class="badge text-bg-light border text-dark">
                                            <?= e(str_replace('_', ' ', (string) $flag['category'])) ?>
                                        </span>
                                        <span class="badge text-bg-secondary">
                                            +<?= (int) $flag['weight'] ?>
                                        </span>
                                    </div>
                                </div>
                                <p class="small text-muted mb-0"><?= e((string) $flag['explanation']) ?></p>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>
        </div>

        <!-- Defanged Links Section -->
        <div class="card shadow-sm border-0 mb-4">
            <div class="card-header bg-white py-3">
                <h2 class="h5 mb-0">Links inspected (defanged for safety)</h2>
            </div>
            <div class="card-body">
                <?php if ($urls === []): ?>
                    <p class="text-muted mb-0 small">No web links were detected in the message you pasted.</p>
                <?php else: ?>
                    <p class="small text-muted">
                        Links below are intentionally non-clickable (<code>hxxp</code> and <code>[.]</code>) so they cannot be opened accidentally.
                    </p>
                    <div class="list-group">
                        <?php foreach ($urls as $urlItem): ?>
                            <div class="list-group-item">
                                <div class="mb-1">
                                    <code class="defanged-url text-dark"><?= e((string) $urlItem['defanged_url']) ?></code>
                                </div>
                                <?php if (empty($urlItem['flags'])): ?>
                                    <div class="small text-muted">No link-specific red flags found for this address.</div>
                                <?php else: ?>
                                    <ul class="small text-danger mb-0 ps-3">
                                        <?php foreach ($urlItem['flags'] as $uFlag): ?>
                                            <li>
                                                <strong><?= e((string) $uFlag['name']) ?>:</strong>
                                                <?= e((string) $uFlag['explanation']) ?>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <!-- What To Do Now Box -->
        <div class="card shadow-sm border-primary-subtle mb-4">
            <div class="card-header bg-primary-subtle text-primary-emphasis py-3">
                <h2 class="h5 mb-0">What to do now</h2>
            </div>
            <div class="card-body">
                <ul class="mb-3">
                    <li><strong>Do not click links or call numbers</strong> listed inside the suspicious message.</li>
                    <li><strong>Verify independently:</strong> Open a separate browser tab or official app, or call the number on the back of your card or official statement.</li>
                    <li><strong>Never share</strong> one-time codes (OTPs), passwords, SSNs, or gift card PINs.</li>
                    <li><strong>Already replied or paid?</strong> Contact your bank or card issuer right away, freeze affected cards, change reused passwords, and turn on two-factor authentication.</li>
                    <li><strong>Report in the US:</strong> Forward spam texts to <code>7726</code> (SPAM) and report fraud at <code>ReportFraud.ftc.gov</code> (or <code>ic3.gov</code> for online financial crime).</li>
                </ul>

                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 border-top pt-3">
                    <button
                        type="button"
                        class="btn btn-outline-danger"
                        data-bs-toggle="modal"
                        data-bs-target="#reportScamModal"
                    >
                        Report this scam
                    </button>
                    <a href="/contact?topic=wrong-result" class="small link-secondary">
                        Was this result wrong?
                    </a>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Report Scam Info Modal (anonymous counter endpoint added in upcoming part) -->
<div class="modal fade" id="reportScamModal" tabindex="-1" aria-labelledby="reportScamModalLabel" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h2 class="modal-title fs-5" id="reportScamModalLabel">Report this scam</h2>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <p class="small mb-2">
                    ScamLens never stores messages you paste. Official US agencies track active scam campaigns when you report them:
                </p>
                <ul class="small mb-3">
                    <li><strong>Suspicious text messages:</strong> Forward the text to <code>7726</code> (SPAM) on most US carriers.</li>
                    <li><strong>General scams &amp; impersonation:</strong> File a report at <code>ReportFraud.ftc.gov</code>.</li>
                    <li><strong>Online fraud / wire / crypto loss:</strong> File with the FBI at <code>ic3.gov</code>.</li>
                </ul>
                <p class="small text-muted mb-0">
                    Tip: You can also explore our <a href="/scams">Common US Scams</a> guide for category-specific recovery steps.
                </p>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-secondary btn-sm" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>
