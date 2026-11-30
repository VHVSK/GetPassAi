<?php
// Sign-out: destroy the PHP session and go to the sign-in page.
// POST with a CSRF token only, so another site cannot sign the user out by
// embedding this URL (a plain GET just goes to the sign-in page).
// The encryption key in the browser tab is removed separately
// (app.js: sessionStorage is cleared on sign-out; the vault uses api.php?action=logout).
declare(strict_types=1);
require __DIR__ . '/common.php';

$token = $_POST['csrf_token'] ?? '';
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'
    && is_string($token) && hash_equals((string) ($_SESSION['csrf_token'] ?? ''), $token)) {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }
    session_destroy();
}
header('Location: login.php');
exit;
