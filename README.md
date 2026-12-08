# GuardLink

<p align="center">
  <img src="GuardLink/frontend/public/guardlink.svg" width="72" height="72" alt="Логотип GuardLink">
</p>

<p align="center">
  <strong>Учебный сервис проверки ссылок с объяснением оценки риска.</strong>
  <br>
  FastAPI · PostgreSQL · React · TypeScript
</p>

<p align="center">
  <a href="./GuardLink/">Исходный код</a> ·
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#как-работает-проверка">Как работает проверка</a> ·
  <a href="#документация">Документация</a>
</p>

## Что умеет GuardLink

- **Проверка ссылок без аккаунта.** Отчёт показывает оценку от 0 до 100, найденные признаки фишинга и состояние каждого источника.
- **Личный кабинет.** История проверок, повторный анализ, заявки об угрозах и достижения.
- **Модерация и каталог угроз.** Модератор изучает отчёт, принимает решение и может опубликовать обезвреженный домен. Первый автор новой подтверждённой заявки получает 100 XP, если адрес отсутствует в импортированных списках.

## Быстрый старт

Скачайте репозиторий и перейдите в каталог проекта:

```bash
git clone https://github.com/falvah/GuardLink.git guardlink-repo
cd guardlink-repo/GuardLink
```

Выполняйте команды из каталога, где находятся `compose.yaml` и `start.sh`.

### Windows

Установите и запустите [Docker Desktop для Windows](https://docs.docker.com/desktop/setup/install/windows-install/) с движком WSL 2. Откройте PowerShell в каталоге проекта:

```powershell
docker compose version

if (-not (Test-Path .env)) {
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $password = [BitConverter]::ToString($bytes).Replace('-', '')
    (Get-Content .env.example) -replace '^POSTGRES_PASSWORD=.*$', "POSTGRES_PASSWORD=$password" |
        Set-Content -Encoding ASCII .env
}

docker compose up -d --build
```

### Linux

Установите [Docker Engine для своего дистрибутива](https://docs.docker.com/engine/install/), [плагин Docker Compose](https://docs.docker.com/compose/install/linux/) и OpenSSL. Запустите Docker и выполните в терминале:

```bash
docker compose version

if [ ! -f .env ]; then
    password=$(openssl rand -hex 24) &&
        sed "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$password/" .env.example > .env
fi

docker compose up -d --build
```

После запуска через Compose откройте [GuardLink на порту 8080](http://127.0.0.1:8080). Для остановки выполните `docker compose down`. PostgreSQL хранит данные в томе Docker.

### Arch Linux без Docker

```bash
sudo pacman -S --needed postgresql nodejs npm uv
./start.sh
```

Откройте [GuardLink](http://127.0.0.1:5173), вставьте `https://example.com/` и нажмите **Проверить**.

При первом запуске нужен интернет для установки зависимостей. Скрипт применяет миграции и хранит локальную базу PostgreSQL в `.guardlink/`. Остановить сервис можно сочетанием **Ctrl+C**.

Для запуска без Docker на других дистрибутивах Linux смотрите [подключение своей базы и ручной запуск](GuardLink/docs/reference.md#подключение-к-своей-базе-postgresql). В справочнике также описаны [проверка запуска Compose](GuardLink/docs/reference.md#дополнительный-запуск-через-docker-compose) и [создание администратора](GuardLink/docs/reference.md#администратор-учебного-стенда).

## Как работает проверка

GuardLink нормализует URL, сверяет его с подтверждёнными угрозами сообщества и локальными копиями **OpenPhish Community Feed** и **Phishing.Database**, затем анализирует признаки фишинга в самом адресе. Проверяемая страница остаётся закрытой, адрес обрабатывается локально.

Списки обновляются в фоне. При сбое сервис использует последнюю загруженную копию и показывает её дату. Если источника ещё нет, отчёт отмечает ограниченное покрытие. Отсутствие совпадений не гарантирует безопасность ссылки.

[Условия использования списков и интервалы обновления](GuardLink/docs/reference.md#обновление-баз)

## Структура проекта

| Каталог | Содержимое |
| --- | --- |
| `frontend/src/` | Интерфейс React, страницы и клиент API |
| `backend/guardlink/api/` | Маршруты FastAPI |
| `backend/guardlink/services/` | Анализ URL, обновление списков, модерация и достижения |
| `backend/guardlink/security/` | Валидация URL, пароли, сессии и ограничения запросов |
| `backend/migrations/` | Миграции PostgreSQL |
| `backend/tests/`, `frontend/e2e/` | Серверные и браузерные тесты |

## Документация

- [Справочник по API, настройкам и тестам](GuardLink/docs/reference.md)
- [Схема базы данных и проверка 3НФ](GuardLink/docs/database.md)
- [Пользовательские сценарии](GuardLink/User_stories.md)
