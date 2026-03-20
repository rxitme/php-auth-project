<?php
require_once 'config.php';
require_auth(); // <-- неавторизованных отправляем на /index.php

$uid = (int) $_SESSION['user_id'];
$st  = db()->prepare('SELECT * FROM users WHERE id = ?');
$st->execute([$uid]);
$user = $st->fetch();

$errors  = [];
$success = false;
$old     = ['name' => $user['name'], 'phone' => $user['phone'], 'email' => $user['email']];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();

    $name     = trim($_POST['name']     ?? '');
    $phone    = trim($_POST['phone']    ?? '');
    $email    = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';
    $confirm  = $_POST['confirm']  ?? '';
    $old      = compact('name', 'phone', 'email');

    if (mb_strlen($name) < 2)
        $errors['name'] = 'Имя слишком короткое';

    if (!preg_match('/^\+?[\d\s\-\(\)]{7,20}$/', $phone))
        $errors['phone'] = 'Некорректный номер телефона';

    if (!filter_var($email, FILTER_VALIDATE_EMAIL))
        $errors['email'] = 'Некорректный e-mail';

    // Смена пароля — только если поля не пустые
    if ($password !== '' || $confirm !== '') {
        if (mb_strlen($password) < 6) {
            $errors['password'] = 'Пароль — минимум 6 символов';
        } elseif ($password !== $confirm) {
            $errors['confirm'] = 'Пароли не совпадают';
        }
    }

    // Уникальность, исключаем себя
    if (empty($errors['phone'])) {
        $st = db()->prepare('SELECT id FROM users WHERE phone = ? AND id != ?');
        $st->execute([$phone, $uid]);
        if ($st->fetch()) $errors['phone'] = 'Этот номер занят другим пользователем';
    }
    if (empty($errors['email'])) {
        $st = db()->prepare('SELECT id FROM users WHERE email = ? AND id != ?');
        $st->execute([$email, $uid]);
        if ($st->fetch()) $errors['email'] = 'Этот e-mail занят другим пользователем';
    }

    if (empty($errors)) {
        if ($password !== '') {
            $hash = password_hash($password, PASSWORD_BCRYPT);
            $st   = db()->prepare(
                'UPDATE users SET name=?, phone=?, email=?, password_hash=? WHERE id=?'
            );
            $st->execute([$name, $phone, $email, $hash, $uid]);
        } else {
            $st = db()->prepare('UPDATE users SET name=?, phone=?, email=? WHERE id=?');
            $st->execute([$name, $phone, $email, $uid]);
        }
        $_SESSION['user_name'] = $name;
        $success = true;
        $user = array_merge($user, ['name' => $name, 'phone' => $phone, 'email' => $email]);
    }
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Профиль</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<div class="profile-wrap">
    <header class="profile-header">
        <h1>Мой профиль</h1>
        <a href="/logout.php" class="btn-logout">Выйти</a>
    </header>

    <?php if ($success): ?>
        <div class="alert alert-success">Данные успешно сохранены</div>
    <?php endif; ?>

    <form method="post" novalidate>
        <input type="hidden" name="_csrf" value="<?= htmlspecialchars(csrf_token()) ?>">

        <div class="field <?= isset($errors['name']) ? 'has-error' : '' ?>">
            <label for="name">Имя</label>
            <input type="text" id="name" name="name"
                   value="<?= htmlspecialchars($old['name']) ?>" required>
            <?php if (isset($errors['name'])): ?>
                <span class="error"><?= $errors['name'] ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['phone']) ? 'has-error' : '' ?>">
            <label for="phone">Телефон</label>
            <input type="tel" id="phone" name="phone"
                   value="<?= htmlspecialchars($old['phone']) ?>" required>
            <?php if (isset($errors['phone'])): ?>
                <span class="error"><?= $errors['phone'] ?></span>
            <?php endif; ?>
        </div>

        <div class="field <?= isset($errors['email']) ? 'has-error' : '' ?>">
            <label for="email">E-mail</label>
            <input type="email" id="email" name="email"
                   value="<?= htmlspecialchars($old['email']) ?>" required>
            <?php if (isset($errors['email'])): ?>
                <span class="error"><?= $errors['email'] ?></span>
            <?php endif; ?>
        </div>

        <fieldset class="password-section">
            <legend>Смена пароля <span>(оставьте пустым, чтобы не менять)</span></legend>
            <div class="field <?= isset($errors['password']) ? 'has-error' : '' ?>">
                <label for="password">Новый пароль</label>
                <input type="password" id="password" name="password">
                <?php if (isset($errors['password'])): ?>
                    <span class="error"><?= $errors['password'] ?></span>
                <?php endif; ?>
            </div>
            <div class="field <?= isset($errors['confirm']) ? 'has-error' : '' ?>">
                <label for="confirm">Подтверждение</label>
                <input type="password" id="confirm" name="confirm">
                <?php if (isset($errors['confirm'])): ?>
                    <span class="error"><?= $errors['confirm'] ?></span>
                <?php endif; ?>
            </div>
        </fieldset>

        <button type="submit">Сохранить изменения</button>
    </form>
</div>
</body>
</html>
