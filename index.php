<?php
require_once 'config.php';
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Главная</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<div class="home-wrap">
    <h1>Добро пожаловать</h1>
    <?php if (is_logged_in()): ?>
        <p>Вы вошли как <strong><?= htmlspecialchars($_SESSION['user_name']) ?></strong>.</p>
        <a href="/profile.php" class="btn">Профиль</a>
        <a href="/logout.php" class="btn btn-outline">Выйти</a>
    <?php else: ?>
        <p><a href="/login.php">Войти</a> или <a href="/register.php">Зарегистрироваться</a></p>
    <?php endif; ?>
</div>
</body>
</html>
