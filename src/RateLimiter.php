<?php

declare(strict_types=1);

/**
 * SQLite-backed fixed-window rate limiter.
 *
 * Enforces a maximum number of checks per hashed client IP within a 10-minute window.
 */
final class RateLimiter
{
    public const DEFAULT_MAX_REQUESTS = 20;
    public const DEFAULT_WINDOW_SECONDS = 600; // 10 minutes

    private PDO $pdo;
    private int $maxRequests;
    private int $windowSeconds;

    public function __construct(
        PDO $pdo,
        int $maxRequests = self::DEFAULT_MAX_REQUESTS,
        int $windowSeconds = self::DEFAULT_WINDOW_SECONDS
    ) {
        $this->pdo = $pdo;
        $this->maxRequests = $maxRequests;
        $this->windowSeconds = $windowSeconds;
    }

    /**
     * Check whether the IP is within its quota and record the request if allowed.
     *
     * @return array{allowed: bool, remaining: int, retry_after: int, limit: int}
     */
    public function checkAndIncrement(string $clientIp): array
    {
        $normalizedIp = trim($clientIp) !== '' ? trim($clientIp) : 'unknown';
        // Store a SHA-256 hash instead of the raw IP address for privacy.
        $ipHash = hash('sha256', $normalizedIp);

        $now = time();
        $windowStart = intdiv($now, $this->windowSeconds) * $this->windowSeconds;
        $retryAfter = max(1, ($windowStart + $this->windowSeconds) - $now);

        $this->pdo->beginTransaction();

        try {
            // Remove expired rate-limit windows so the table stays small.
            $cleanupStmt = $this->pdo->prepare(
                'DELETE FROM rate_limits WHERE window_start < :expired_before'
            );
            $cleanupStmt->execute([
                ':expired_before' => $windowStart - $this->windowSeconds,
            ]);

            $selectStmt = $this->pdo->prepare(
                'SELECT request_count FROM rate_limits WHERE ip_hash = :ip_hash AND window_start = :window_start'
            );
            $selectStmt->execute([
                ':ip_hash' => $ipHash,
                ':window_start' => $windowStart,
            ]);

            $existing = $selectStmt->fetchColumn();
            $currentCount = $existing !== false ? (int) $existing : 0;

            if ($currentCount >= $this->maxRequests) {
                $this->pdo->commit();
                return [
                    'allowed' => false,
                    'remaining' => 0,
                    'retry_after' => $retryAfter,
                    'limit' => $this->maxRequests,
                ];
            }

            $upsertStmt = $this->pdo->prepare(
                'INSERT INTO rate_limits (ip_hash, window_start, request_count)
                 VALUES (:ip_hash, :window_start, 1)
                 ON CONFLICT(ip_hash, window_start)
                 DO UPDATE SET request_count = request_count + 1'
            );
            $upsertStmt->execute([
                ':ip_hash' => $ipHash,
                ':window_start' => $windowStart,
            ]);

            $this->pdo->commit();

            return [
                'allowed' => true,
                'remaining' => max(0, $this->maxRequests - ($currentCount + 1)),
                'retry_after' => $retryAfter,
                'limit' => $this->maxRequests,
            ];
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }
}
