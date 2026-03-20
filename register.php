<?php
require_once 'config.php';

if (is_logged_in()) {
    redirect('/profile.php');
}

$errors = [];
$old = [
    'name'  => '',
    'login' => '',
    'phone' => '',
    'email' => ''
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();

    $name     = trim($_POST['name'] ?? '');
    $login    = trim($_POST['login'] ?? '');
    $phone    = trim($_POST['phone'] ?? '');
    $email    = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';
    $confirm  = $_POST['confirm'] ?? '';

    $old = [
        'name'  => $name,
        'login' => $login,
        'phone' => $phone,
        'email' => $email
    ];

    if (mb_strlen($name) < 2) {
        $errors['name'] = 'Имя должно быть не короче 2 символов';
    }

    if (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $login)) {
        $errors['login'] = 'Логин: 3-30 символов, только буквы, цифры и _';
    }

    if (!preg_match('/^\+?[\d\s\-\(\)]{7,20}$/', $phone)) {
        $errors['phone'] = 'Введите корректный номер телефона';
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Введите корректный e-mail';
    }

    if (mb_strlen($password) < 6) {
        $errors['password'] = 'Пароль должен быть не короче 6 символов';
    }

    if ($password !== $confirm) {
        $errors['confirm'] = 'Пароли не совпадают';
    }

    if (empty($errors['login'])) {
        $st = db()->prepare('SELECT id FROM users WHERE login = ?');
        $st->execute([$login]);
        if ($st->fetch()) {
            $errors['login'] = 'Этот логин уже занят';
        }
    }

    if (empty($errors['phone'])) {
        $st = db()->prepare('SELECT id FROM users WHERE phone = ?');
        $st->execute([$phone]);
        if ($st->fetch()) {
            $errors['phone'] = 'Этот номер уже зарегистрирован';
        }
    }

    if (empty($errors['email'])) {
        $st = db()->prepare('SELECT id FROM users WHERE email = ?');
        $st->execute([$email]);
        if ($st->fetch()) {
            $errors['email'] = 'Этот e-mail уже используется';
        }
    }

    if (empty($errors)) {
        $hash = password_hash($password, PASSWORD_DEFAULT);

        $st = db()->prepare('
            INSERT INTO users (name, login, phone, email, password_hash)
            VALUES (?, ?, ?, ?, ?)
        ');
        $st->execute([$name, $login, $phone, $email, $hash]);

        $_SESSION['user_id'] = (int) db()->lastInsertId();
        $_SESSION['user_name'] = $name;

        redirect('/profile.php');
    }
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Регистрация</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<div class="auth-wrap">
    <h1>Регистрация</h1>

    <form method="post" novalidate>
        <input type="hidden" name="_csrf" value="<?= htmlspecialchars(csrf_token()) ?>">

        <div class="field <?= isset($errors['name']) ? 'has-error' : '' ?>">
            <label for="name">Имя</label>
            <input type="text" id="name" name="name" value="<?= htmlspecialchars($old['name']) ?>" required>
            <?php if (isset($errors['name'])): ?>
                <span class="error"><?= htmlspecialchars($errors['name']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['login']) ? 'has-error' : '' ?>">
            <label for="login">Логин</label>
            <input type="text" id="login" name="login" value="<?= htmlspecialchars($old['login']) ?>" required>
            <?php if (isset($errors['login'])): ?>
                <span class="error"><?= htmlspecialchars($errors['login']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['phone']) ? 'has-error' : '' ?>">
            <label for="phone">Телефон</label>
            <input type="tel" id="phone" name="phone" value="<?= htmlspecialchars($old['phone']) ?>" required>
            <?php if (isset($errors['phone'])): ?>
                <span class="error"><?= htmlspecialchars($errors['phone']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['email']) ? 'has-error' : '' ?>">
            <label for="email">E-mail</label>
            <input type="email" id="email" name="email" value="<?= htmlspecialchars($old['email']) ?>" required>
            <?php if (isset($errors['email'])): ?>
                <span class="error"><?= htmlspecialchars($errors['email']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['password']) ? 'has-error' : '' ?>">
            <label for="password">Пароль</label>
            <input type="password" id="password" name="password" required>
            <?php if (isset($errors['password'])): ?>
                <span class="error"><?= htmlspecialchars($errors['password']) ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['confirm']) ? 'has-error' : '' ?>">
            <label for="confirm">Повтор пароля</label>
            <input type="password" id="confirm" name="confirm" required>
            <?php if (isset($errors['confirm'])): ?>
                <span class="error"><?= htmlspecialchars($errors['confirm']) ?></span>
            <?php endif; ?>
        </div>

        <button type="submit">Зарегистрироваться</button>
        <p class="auth-link">Уже есть аккаунт? <a href="/login.php">Войти</a></p>
    </form>
</div>
</body>
</html>
