<div class="row justify-content-center">
    <div class="col-lg-10">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-4">
            <div>
                <h1 class="h2 fw-bold mb-1">Common US Scams</h1>
                <p class="text-muted mb-0">
                    Learn how popular text, email, and phone scams work, what red flags to watch for, and what to do if you clicked.
                </p>
            </div>
            <a href="/" class="btn btn-primary">
                Check a suspicious message
            </a>
        </div>

        <?php if (empty($scamTypes)): ?>
            <div class="alert alert-info">
                No scam guides are loaded yet. Run <code>php data/seed_db.php</code> to populate the directory.
            </div>
        <?php else: ?>
            <div class="row g-3 mb-5">
                <?php foreach ($scamTypes as $scam): ?>
                    <div class="col-md-6">
                        <div class="card h-100 shadow-sm border-0 how-card">
                            <div class="card-body d-flex flex-column">
                                <h2 class="h5 fw-semibold mb-2">
                                    <a
                                        href="/scams/<?= e((string) $scam['slug']) ?>"
                                        class="text-decoration-none text-dark stretched-link"
                                    >
                                        <?= e((string) $scam['title']) ?>
                                    </a>
                                </h2>
                                <p class="small text-muted mb-3 flex-grow-1">
                                    <?= e((string) $scam['summary']) ?>
                                </p>
                                <div class="small fw-semibold text-primary">
                                    Read guide &amp; recovery steps &rarr;
                                </div>
                            </div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <!-- Brief Visible FAQ matching JSON-LD schema -->
        <div class="card border-0 shadow-sm">
            <div class="card-header bg-white py-3">
                <h2 class="h5 mb-0">Frequently Asked Questions</h2>
            </div>
            <div class="card-body">
                <div class="mb-3">
                    <h3 class="h6 fw-bold mb-1">How can I tell if a text or email is a scam?</h3>
                    <p class="small text-muted mb-0">
                        Watch for urgent deadlines, threats of arrest or account suspension, requests for gift cards, wire transfers, or one-time passcodes, and unfamiliar lookalike web links.
                    </p>
                </div>
                <div>
                    <h3 class="h6 fw-bold mb-1">Where should I report a scam in the United States?</h3>
                    <p class="small text-muted mb-0">
                        You can report fraud to the Federal Trade Commission at
                        <a href="https://ftc.gov/reportfraud" target="_blank" rel="noopener noreferrer">ftc.gov/reportfraud<span class="visually-hidden"> (opens in a new tab)</span></a>
                        and forward suspicious spam texts to <code>7726</code>.
                    </p>
                </div>
            </div>
        </div>
    </div>
</div>
