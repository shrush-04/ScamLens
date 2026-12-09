<div class="row justify-content-center">
    <div class="col-lg-9">
        <div class="text-center mb-4">
            <span class="badge text-bg-primary-subtle text-primary border border-primary-subtle mb-2">
                Free US Scam Red-Flag Checker
            </span>
            <h1 class="display-6 fw-bold mb-2">Spot scam red flags before you click or reply</h1>
            <p class="lead text-muted mb-2">
                Paste a suspicious text message, email, or web link below to get a plain-English breakdown of warning signs and safe next steps.
            </p>
            <p class="small text-muted mb-0">
                <strong>Privacy first:</strong> Messages you paste are checked in memory and are never stored.
            </p>
        </div>

        <?php if (!empty($errorMessage)): ?>
            <div class="alert alert-danger" role="alert">
                <?= e((string) $errorMessage) ?>
            </div>
        <?php endif; ?>

        <div class="card shadow-sm border-0 mb-5">
            <div class="card-body p-4">
                <form method="POST" action="/check" id="checkForm">
                    <?= Csrf::field() ?>

                    <div class="mb-3">
                        <label for="message" class="form-label fw-semibold">
                            Paste suspicious text, email, or link
                        </label>
                        <textarea
                            class="form-control"
                            id="message"
                            name="message"
                            rows="7"
                            maxlength="5000"
                            aria-describedby="messageHelp"
                            required
                            placeholder="Example: USPS: Your package has an incomplete address. Pay a $3.00 redelivery fee within 24 hours at hxxp://example[.]top..."
                        ><?= e($oldMessage ?? '') ?></textarea>
                        <div id="messageHelp" class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-2 small text-muted">
                            <span>Do not include passwords or sensitive numbers you haven't already received.</span>
                            <span id="charCounter" aria-live="polite">0 / 5,000</span>
                        </div>
                    </div>

                    <div class="d-grid d-sm-flex gap-2 justify-content-sm-between align-items-sm-center">
                        <button type="submit" class="btn btn-primary btn-lg px-4">
                            Check message
                        </button>
                        <button type="button" class="btn btn-outline-secondary btn-sm" id="clearMessageBtn">
                            Clear text
                        </button>
                    </div>
                </form>
            </div>
        </div>

        <h2 class="h5 fw-semibold text-center mb-3">How ScamLens works</h2>
        <div class="row g-3">
            <div class="col-md-4">
                <div class="card h-100 border-0 shadow-sm how-card">
                    <div class="card-body">
                        <div class="badge text-bg-primary mb-2">1</div>
                        <h3 class="h6 fw-bold">Paste any message</h3>
                        <p class="small text-muted mb-0">
                            Drop in a text, email, or link up to 5,000 characters. Nothing you paste is saved to a database.
                        </p>
                    </div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card h-100 border-0 shadow-sm how-card">
                    <div class="card-body">
                        <div class="badge text-bg-primary mb-2">2</div>
                        <h3 class="h6 fw-bold">See plain-English flags</h3>
                        <p class="small text-muted mb-0">
                            We check for urgency, payment traps, credential requests, and lookalike links (shown defanged so you can't click them).
                        </p>
                    </div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card h-100 border-0 shadow-sm how-card">
                    <div class="card-body">
                        <div class="badge text-bg-primary mb-2">3</div>
                        <h3 class="h6 fw-bold">Verify &amp; act safely</h3>
                        <p class="small text-muted mb-0">
                            Get clear next steps to verify independently through official channels—never rely on links inside an unexpected message.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>
