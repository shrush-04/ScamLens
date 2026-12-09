<?php
$selectedTopic = (string) ($topic ?? 'general');
?>

<div class="row justify-content-center">
    <div class="col-lg-8">
        <div class="card shadow-sm border-0">
            <div class="card-body p-4 p-md-5">
                <h1 class="h2 fw-bold mb-2">Contact &amp; Feedback</h1>
                <p class="text-muted mb-4">
                    Spot a bug, think a result missed a scam or flagged a real message by mistake, or want to suggest a
                    new US scam guide? Let us know below.
                </p>

                <?php if (!empty($successMessage)): ?>
                    <div class="alert alert-success" role="status">
                        <?= e((string) $successMessage) ?>
                    </div>
                <?php endif; ?>

                <?php if (!empty($errorMessage)): ?>
                    <div class="alert alert-danger" role="alert">
                        <?= e((string) $errorMessage) ?>
                    </div>
                <?php endif; ?>

                <form method="POST" action="/contact">
                    <?= Csrf::field() ?>

                    <div class="mb-3">
                        <label for="topic" class="form-label fw-semibold">Topic</label>
                        <select class="form-select" id="topic" name="topic">
                            <option value="wrong-result" <?= $selectedTopic === 'wrong-result' ? 'selected' : '' ?>>
                                Was a result wrong? (False positive / missed scam)
                            </option>
                            <option value="scam-suggestion" <?= $selectedTopic === 'scam-suggestion' ? 'selected' : '' ?>>
                                Suggest a new scam pattern or guide
                            </option>
                            <option value="general" <?= $selectedTopic === 'general' ? 'selected' : '' ?>>
                                General question or feedback
                            </option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="email" class="form-label fw-semibold">
                            Your email <span class="text-muted fw-normal">(optional)</span>
                        </label>
                        <input
                            type="email"
                            class="form-control"
                            id="email"
                            name="email"
                            maxlength="200"
                            value="<?= e((string) ($oldEmail ?? '')) ?>"
                            placeholder="you@example.com"
                        >
                    </div>

                    <div class="mb-3">
                        <label for="feedback" class="form-label fw-semibold">Feedback details</label>
                        <textarea
                            class="form-control"
                            id="feedback"
                            name="feedback"
                            rows="5"
                            maxlength="2000"
                            aria-describedby="feedbackHelp"
                            required
                            placeholder="Describe what happened without including passwords, SSNs, or private account numbers."
                        ><?= e((string) ($oldFeedback ?? '')) ?></textarea>
                        <div id="feedbackHelp" class="form-text">
                            Please do not include sensitive personal information. Max 2,000 characters.
                        </div>
                    </div>

                    <button type="submit" class="btn btn-primary">Send feedback</button>
                </form>
            </div>
        </div>
    </div>
</div>
