<?php

declare(strict_types=1);

/**
 * Session-backed CSRF protection helper.
 *
 * Generates a per-session random token and validates POST submissions
 * using constant-time comparison (hash_equals).
 */
final class Csrf
{
    private const SESSION_KEY = '_csrf_token';
    private const FIELD_NAME = '_csrf_token';

    /**
     * Ensure a PHP session is active with secure cookie defaults.
     */
    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

        ini_set('session.use_strict_mode', '1');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        session_start();
    }

    /**
     * Return the current session's CSRF token, creating one if absent.
     */
    public static function token(): string
    {
        self::startSession();

        if (
            !isset($_SESSION[self::SESSION_KEY])
            || !is_string($_SESSION[self::SESSION_KEY])
            || $_SESSION[self::SESSION_KEY] === ''
        ) {
            $_SESSION[self::SESSION_KEY] = bin2hex(random_bytes(32));
        }

        return $_SESSION[self::SESSION_KEY];
    }

    /**
     * Render a hidden HTML input containing the CSRF token.
     */
    public static function field(): string
    {
        $escapedName = htmlspecialchars(self::FIELD_NAME, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $escapedToken = htmlspecialchars(self::token(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<input type="hidden" name="' . $escapedName . '" value="' . $escapedToken . '">';
    }

    /**
     * Verify a submitted CSRF token against the session token.
     */
    public static function verify(?string $submittedToken): bool
    {
        self::startSession();

        if ($submittedToken === null || $submittedToken === '') {
            return false;
        }

        $sessionToken = $_SESSION[self::SESSION_KEY] ?? null;
        if (!is_string($sessionToken) || $sessionToken === '') {
            return false;
        }

        return hash_equals($sessionToken, $submittedToken);
    }
}
