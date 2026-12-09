<?php

declare(strict_types=1);

/**
 * CLI script to load seed.sql into data/scamlens.sqlite.
 *
 * Usage: php data/seed_db.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script can only be run from the command line.');
}

require_once dirname(__DIR__) . '/src/Database.php';

$seedPath = __DIR__ . '/seed.sql';
$dbPath = __DIR__ . '/scamlens.sqlite';

if (!is_file($seedPath)) {
    fwrite(STDERR, "Error: seed.sql not found at {$seedPath}\n");
    exit(1);
}

$seedSql = file_get_contents($seedPath);
if ($seedSql === false || trim($seedSql) === '') {
    fwrite(STDERR, "Error: Unable to read seed.sql\n");
    exit(1);
}

try {
    $pdo = Database::getConnection($dbPath);
    $pdo->beginTransaction();
    $pdo->exec($seedSql);
    $pdo->commit();

    $rulesCount = (int) $pdo->query('SELECT COUNT(*) FROM rules')->fetchColumn();
    $brandsCount = (int) $pdo->query('SELECT COUNT(*) FROM brands')->fetchColumn();
    $scamsCount = (int) $pdo->query('SELECT COUNT(*) FROM scam_types')->fetchColumn();
    echo "Seed completed successfully. Rules: {$rulesCount}, Brands: {$brandsCount}, Scam types: {$scamsCount}\n";
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    fwrite(STDERR, 'Database seeding failed: ' . $e->getMessage() . "\n");
    exit(1);
}
