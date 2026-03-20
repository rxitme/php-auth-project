<?php
define('DB_HOST', 'localhost');
define('DB_NAME', 'auth_app');
define('DB_USER', 'root');
define('DB_PASS', '');

define('SC_CLIENT_KEY', 'YOUR_CLIENT_KEY');
define('SC_SERVER_KEY', 'YOUR_SERVER_KEY');

session_start();

function db(): PDO {
    static $pdo = null;

    if ($pdo === null) {
        $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }

    return $pdo;
}

function redirect(string $url): void {
    header('Location: ' . $url);
    exit;
}

function is_logged_in(): bool {
    return !empty($_SESSION['user_id']);
}

function require_auth(): void {
    if (!is_logged_in()) {
        redirect('/index.php');
    }
}

function verify_captcha(string $token): bool {
    $ch = curl_init('https://smartcaptcha.cloud.yandex.ru/validate');

    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query([
            'secret' => SC_SERVER_KEY,
            'token'  => $token,
            'ip'     => $_SERVER['REMOTE_ADDR'] ?? '',
        ]),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 3,
    ]);

    $output = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

    if ($httpCode !== 200 || $output === false) {
        return false;
    }

    $resp = json_decode($output, true);
    return ($resp['status'] ?? '') === 'ok';
}

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }

    return $_SESSION['csrf'];
}

function check_csrf(): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['_csrf'] ?? '')) {
        http_response_code(403);
        exit('Недопустимый запрос');
    }
}
