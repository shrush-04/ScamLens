<div class="row justify-content-center">
    <div class="col-lg-8">
        <div class="card shadow-sm border-0">
            <div class="card-body p-4 p-md-5">
                <h1 class="h2 fw-bold mb-2">Privacy Policy</h1>
                <p class="small text-muted mb-4">Last updated: <?= date('F Y') ?></p>

                <h2 class="h5 fw-semibold mt-4">1. We Do Not Store Messages You Paste</h2>
                <p>
                    When you paste a text message, email, or link into ScamLens, the content is analyzed strictly in memory
                    during your request and is discarded as soon as your result page is sent. We do not save, log, sell,
                    or share the messages you check.
                </p>

                <h2 class="h5 fw-semibold mt-4">2. Rate Limiting &amp; Technical Abuse Prevention</h2>
                <p>
                    To keep ScamLens fast and prevent automated abuse, we limit message checks to 20 per connection every
                    10 minutes. For this check, we store a one-way cryptographic hash (SHA-256) of your IP address along
                    with a request counter for that short window, then automatically remove expired records.
                </p>

                <h2 class="h5 fw-semibold mt-4">3. Cookies We Use</h2>
                <p>
                    ScamLens uses a single strictly necessary session cookie to protect forms against Cross-Site Request
                    Forgery (CSRF). This cookie does not track you across other websites.
                </p>

                <h2 class="h5 fw-semibold mt-4">4. Google AdSense &amp; Advertising Cookies</h2>
                <p>
                    To keep ScamLens free, we plan to display ads through <strong>Google AdSense</strong> once approved.
                    Currently, no ad scripts are active on this site. When Google AdSense is enabled in the future, Google
                    and its partners may use cookies or similar technologies to show ads based on your visits to this or
                    other websites. You will be able to manage or opt out of personalized advertising through Google&apos;s
                    Ad Settings or your browser cookie controls.
                </p>

                <h2 class="h5 fw-semibold mt-4">5. Contact Form</h2>
                <p class="mb-0">
                    If you submit feedback through our <a href="/contact">Contact page</a>, please avoid including
                    passwords, Social Security numbers, or sensitive personal data.
                </p>
            </div>
        </div>
    </div>
</div>
