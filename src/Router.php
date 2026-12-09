<?php

declare(strict_types=1);

/**
 * Minimal HTTP router supporting static paths and {param} route parameters.
 */
final class Router
{
    /** @var array<int, array{method: string, pattern: string, regex: string, handler: callable}> */
    private array $routes = [];

    /** @var callable|null */
    private $notFoundHandler = null;

    /** @var callable|null */
    private $methodNotAllowedHandler = null;

    /**
     * Register a GET route.
     */
    public function get(string $path, callable $handler): void
    {
        $this->add('GET', $path, $handler);
    }

    /**
     * Register a POST route.
     */
    public function post(string $path, callable $handler): void
    {
        $this->add('POST', $path, $handler);
    }

    /**
     * Register a route for an HTTP method and path pattern (e.g. /scams/{slug}).
     */
    public function add(string $method, string $path, callable $handler): void
    {
        $normalizedPath = $this->normalizePath($path);
        $regex = $this->compilePattern($normalizedPath);

        $this->routes[] = [
            'method' => strtoupper($method),
            'pattern' => $normalizedPath,
            'regex' => $regex,
            'handler' => $handler,
        ];
    }

    /**
     * Set a custom 404 Not Found handler.
     */
    public function setNotFoundHandler(callable $handler): void
    {
        $this->notFoundHandler = $handler;
    }

    /**
     * Set a custom 405 Method Not Allowed handler.
     */
    public function setMethodNotAllowedHandler(callable $handler): void
    {
        $this->methodNotAllowedHandler = $handler;
    }

    /**
     * Match the incoming request method and URI and execute its handler.
     */
    public function dispatch(string $method, string $requestUri): void
    {
        $requestMethod = strtoupper($method);
        // Strip query string (?foo=bar) before matching routes.
        $rawPath = parse_url($requestUri, PHP_URL_PATH);
        $path = $this->normalizePath(is_string($rawPath) ? $rawPath : '/');

        $allowedMethods = [];

        foreach ($this->routes as $route) {
            if (preg_match($route['regex'], $path, $matches) === 1) {
                if ($route['method'] === $requestMethod) {
                    // Keep only named capture groups (e.g. 'slug') to pass to the handler.
                    $params = [];
                    foreach ($matches as $key => $value) {
                        if (is_string($key)) {
                            $params[$key] = urldecode($value);
                        }
                    }

                    ($route['handler'])($params);
                    return;
                }

                $allowedMethods[] = $route['method'];
            }
        }

        // Path matched another HTTP method -> 405 Method Not Allowed.
        if ($allowedMethods !== []) {
            $allowed = array_unique($allowedMethods);
            http_response_code(405);
            header('Allow: ' . implode(', ', $allowed));

            if ($this->methodNotAllowedHandler !== null) {
                ($this->methodNotAllowedHandler)($allowed);
                return;
            }

            echo '405 Method Not Allowed';
            return;
        }

        // No route matched -> 404 Not Found.
        http_response_code(404);
        if ($this->notFoundHandler !== null) {
            ($this->notFoundHandler)();
            return;
        }

        echo '404 Not Found';
    }

    /**
     * Normalize paths so '/scams/' and '/scams' behave consistently while preserving '/'.
     */
    private function normalizePath(string $path): string
    {
        $trimmed = '/' . trim($path, '/');
        return $trimmed === '/' ? '/' : $trimmed;
    }

    /**
     * Convert a route pattern like '/scams/{slug}' into a named-capture regex.
     */
    private function compilePattern(string $pattern): string
    {
        // Escape regex metacharacters first, then replace escaped \{param\} placeholders.
        $escaped = preg_quote($pattern, '#');
        $regexBody = preg_replace('/\\\\\{([a-zA-Z_][a-zA-Z0-9_]*)\\\\\}/', '(?P<$1>[^/]+)', $escaped);

        return '#^' . $regexBody . '$#';
    }
}
