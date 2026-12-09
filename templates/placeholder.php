<div class="row justify-content-center">
    <div class="col-lg-8">
        <div class="card shadow-sm border-0">
            <div class="card-body p-4">
                <span class="badge text-bg-secondary mb-2">Foundation Route Active</span>
                <h1 class="h3 mb-3"><?= e($heading ?? 'ScamLens') ?></h1>
                <p class="text-muted mb-3"><?= e($description ?? 'This route is wired and ready.') ?></p>
                <div class="small text-muted border-top pt-3">
                    Current path: <code><?= e($currentPath ?? '/') ?></code>
                </div>
            </div>
        </div>
    </div>
</div>
