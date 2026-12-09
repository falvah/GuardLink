# Диаграммы GuardLink

## Варианты использования

```mermaid
flowchart LR
    Guest["Гость"]
    Member["Пользователь"]
    Admin["Администратор"]
    subgraph GuardLink
        Scan(["Проверить URL и открыть отчёт"])
        Account(["Войти или зарегистрироваться"])
        Catalogue(["Посмотреть опубликованные угрозы"])
        History(["Посмотреть историю, XP и достижения"])
        Report(["Отправить заявку из отчёта"])
        Moderate(["Подтвердить или отклонить заявку"])
        Publish(["Управлять публикацией угроз"])
        Audit(["Просмотреть журнал и управлять доступом"])
    end
    Guest --> Scan & Account & Catalogue
    Member --> Scan & History & Report & Catalogue
    Admin --> Moderate & Publish & Audit
```

## Последовательность проверки

```mermaid
sequenceDiagram
    actor User as Пользователь
    participant Web as Vite и React
    participant API as FastAPI
    participant DB as PostgreSQL
    User->>Web: Вводит URL
    Web->>API: POST /api/checks
    API->>API: Проверяет формат и нормализует URL
    API->>DB: Читает локальную базу и копии списков
    DB-->>API: Совпадения, состояния и даты источников
    API->>API: Проверяет признаки и рассчитывает балл
    API->>DB: Сохраняет отчёт, причины и исходы сверки
    DB-->>API: UUID сохранённого отчёта
    API-->>Web: Результат проверки с UUID
    Web->>API: GET /api/checks/{uuid}
    API->>DB: Читает сохранённый отчёт после проверки доступа
    API-->>Web: Балл, причины и статусы источников
    Web-->>User: Показывает отчёт
```

## Действия при расчёте риска

```mermaid
flowchart TD
    Enter["Получить URL"] --> Valid{"Формат допустим?"}
    Valid -->|Нет| Error["Показать ошибку ввода"]
    Valid -->|Да| Lookup["Сверить нормализованный URL с доступными списками"]
    Lookup --> Rules["Найти признаки в тексте адреса"]
    Rules --> Match{"Есть подтверждённое совпадение?"}
    Match -->|Да| Critical["Присвоить 95 баллов"]
    Match -->|Нет| Heuristics["Суммировать признаки до 50 баллов"]
    Critical --> Report["Сохранить отчёт и состояние источников"]
    Heuristics --> Report
```

## Поток данных и границы сети

```mermaid
flowchart LR
    User["Пользователь или администратор"]
    subgraph Local["GuardLink на локальном компьютере"]
        Web["Vite и React"]
        API["FastAPI"]
        Import["Фоновый импорт"]
        DB[("PostgreSQL по Unix-сокету")]
    end
    Feeds["OpenPhish и Phishing.Database"]
    User -->|"URL, учётные данные или решение"| Web
    Web -->|"Локальный HTTP /api"| API
    API -->|"Чтение и запись отчётов, учётных записей и угроз"| DB
    API -->|"Отчёты и состояния"| Web
    Web -->|"Отображение результата"| User
    Import -->|"HTTPS к заданным адресам списков"| Feeds
    Feeds -->|"Текстовые файлы"| Import
    Import -->|"Проверенные URL и дата обновления"| DB
```

Пользовательский URL обрабатывается локально как строка. Внешние обращения относятся к фоновому импорту файлов. Ключи и кратность связей приведены в [ER-диаграмме](database.md).
