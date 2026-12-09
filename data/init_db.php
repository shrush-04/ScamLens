<?php

declare(strict_types=1);

/**
 * CLI script to create/initialize the SQLite database from schema.sql.
 *
 * Usage: php data/init_db.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script can only be run from the command line.');
}

require_once dirname(__DIR__) . '/src/Database.php';

$schemaPath = __DIR__ . '/schema.sql';
$dbPath = __DIR__ . '/scamlens.sqlite';

if (!is_file($schemaPath)) {
    fwrite(STDERR, "Error: schema.sql not found at {$schemaPath}\n");
    exit(1);
}

$schemaSql = file_get_contents($schemaPath);
if ($schemaSql === false || trim($schemaSql) === '') {
    fwrite(STDERR, "Error: Unable to read schema.sql\n");
    exit(1);
}

try {
    $pdo = Database::getConnection($dbPath);
    $pdo->exec($schemaSql);

    // Upgrade existing SQLite databases created before common_red_flags was added.
    $columns = $pdo->query('PRAGMA table_info(scam_types)')->fetchAll();
    $columnNames = array_column($columns, 'name');
    if (!in_array('common_red_flags', $columnNames, true)) {
        $pdo->exec("ALTER TABLE scam_types ADD COLUMN common_red_flags TEXT NOT NULL DEFAULT ''");
    }

    // Query sqlite_master to confirm which tables exist after initialization.
    $stmt = $pdo->query(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    );
    $tables = $stmt->fetchAll(PDO::FETCH_COLUMN);

    echo "Database initialized successfully at: {$dbPath}\n";
    echo 'Tables: ' . implode(', ', $tables) . "\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Database initialization failed: ' . $e->getMessage() . "\n");
    exit(1);
}
