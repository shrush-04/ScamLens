<?php

declare(strict_types=1);

/**
 * Database connection factory for ScamLens.
 *
 * Uses SQLite via PDO with strict error handling and native prepared statements.
 */
final class Database
{
    private static ?PDO $connection = null;

    /**
     * Prevent direct instantiation; use Database::getConnection().
     */
    private function __construct()
    {
    }

    /**
     * Returns a shared PDO SQLite connection.
     *
     * @param string|null $dbPath Optional override path to the SQLite file.
     */
    public static function getConnection(?string $dbPath = null): PDO
    {
        if (self::$connection !== null && $dbPath === null) {
            return self::$connection;
        }

        $resolvedPath = $dbPath ?? dirname(__DIR__) . '/data/scamlens.sqlite';
        $dsn = 'sqlite:' . $resolvedPath;

        $pdo = new PDO($dsn, null, null, [
            // Throw PDOException on database errors instead of failing silently.
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            // Return associative arrays by default for cleaner template/service code.
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            // Enforce real prepared statements rather than emulated string interpolation.
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);

        // Enforce foreign key constraints (SQLite disables them per connection by default).
        $pdo->exec('PRAGMA foreign_keys = ON;');
        // Wait briefly if another request is writing to the SQLite file.
        $pdo->exec('PRAGMA busy_timeout = 5000;');

        if ($dbPath === null) {
            self::$connection = $pdo;
        }

        return $pdo;
    }
}
