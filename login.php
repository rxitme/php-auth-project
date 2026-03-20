<?php
require_once 'config.php';

if (is_logged_in()) {
    redirect('/profile.php');
}

$errors = [];
$login = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();

    $login = trim($_POST['login'] ?? '');
    $password = $_POST['password'] ?? '';
    $token = $_POST['smart-token'] ?? '';

    if ($login === '') {
        $errors['login'] = 'Введите e-mail или телефон';
    }

    if ($password === '') {
        $errors['password'] = 'Введите пароль';
    }

    if (empty($token)) {
        $errors['captcha'] = 'Пройдите SmartCaptcha';
    } elseif (!verify_captcha($token)) {
        $errors['captcha'] = 'Проверка SmartCaptcha не пройдена';
    }

    if (empty($errors)) {
        $field = filter_var($login, FILTER_VALIDATE_EMAIL) ? 'email' : 'phone';

        $st = db()->prepare("SELECT * FROM users WHERE {$field} = ?");
        $st->execute([$field === 'email' ? strtolower($login) : $login]);
        $user = $st->fetch();

        if (!$user || !password_verify($password, $user['password_hash'])) {
            $errors['login'] = 'Неверный логин или пароль';
        } else {
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['user_name'] = $user['name'];
            redirect('/profile.php');
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Вход</title>
    <link rel="stylesheet" href="style.css">
    <script src="https://smartcaptcha.cloud.yandex.ru/captcha.js" defer></script>
</head>
<body>
<div class="auth-wrap">
    <h1>Вход</h1>

    <form method="post" novalidate>
        <input type="hidden" name="_csrf" value="<?= htmlspecialchars(csrf_token()) ?>">

        <div class="field <?= isset($errors['login']) ? 'has-error' : '' ?>">
            <label for="login">E-mail или телефон</label>
            <input type="text" id="login" name="login" value="<?= htmlspecialchars($login) ?>" required>
            <?php if (isset($errors['login'])): ?>
                <span class="error"><?= htmlspecialchars($errors['login']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['password']) ? 'has-error' : '' ?>">
            <label for="password">Пароль</label>
            <input type="password" id="password" name="password" required>
            <?php if (isset($errors['password'])): ?>
                <span class="error"><?= htmlspecialchars($errors['password']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['captcha']) ? 'has-error' : '' ?>">
            <div
                id="captcha-container"
                class="smart-captcha"
                data-sitekey="<?= htmlspecialchars(SC_CLIENT_KEY) ?>">
            </div>
            <?php if (isset($errors['captcha'])): ?>
                <span class="error"><?= htmlspecialchars($errors['captcha']) ?></span>
            <?php endif; ?>
        </div>

        <button type="submit">Войти</button>
        <p class="auth-link">Нет аккаунта? <a href="/register.php">Зарегистрироваться</a></p>
    </form>
</div>
</body>
</html>
