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
    API->>DB: Читает внутреннюю базу угроз
    DB-->>API: Совпадение и состояние записи
    API->>API: Проверяет признаки и рассчитывает балл
    API->>DB: Сохраняет отчёт, причины и исходы сверки
    DB-->>API: UUID сохранённого отчёта
    API-->>Web: Результат проверки с UUID
    Web->>API: GET /api/checks/{uuid}
    API->>DB: Читает сохранённый отчёт после проверки доступа
    API-->>Web: Балл, причины и сведения о домене
    Web-->>User: Показывает отчёт
```

## Действия при расчёте риска

```mermaid
flowchart TD
    Enter["Получить URL"] --> Valid{"Формат допустим?"}
    Valid -->|Нет| Error["Показать ошибку ввода"]
    Valid -->|Да| Lookup["Сверить нормализованный URL с внутренней базой угроз"]
    Lookup --> Rules["Найти признаки в тексте адреса"]
    Rules --> Match{"Есть подтверждённое совпадение?"}
    Match -->|Да| Critical["Присвоить 95 баллов"]
    Match -->|Нет| Heuristics["Суммировать признаки с учётом их сочетания"]
    Critical --> Report["Сохранить отчёт и основания оценки"]
    Heuristics --> Report
```

## Поток данных и границы сети

```mermaid
flowchart LR
    User["Пользователь или администратор"]
    subgraph Local["GuardLink на локальном компьютере"]
        Web["Vite и React"]
        API["FastAPI"]
        DB[("PostgreSQL по Unix-сокету")]
    end
    User -->|"URL, учётные данные или решение"| Web
    Web -->|"Локальный HTTP /api"| API
    API -->|"Чтение и запись отчётов, учётных записей и угроз"| DB
    API -->|"Отчёты и состояния"| Web
    Web -->|"Отображение результата"| User
```

Пользовательский URL обрабатывается локально как строка. В рабочем режиме GuardLink использует данные локальной PostgreSQL. Ключи и кратность связей приведены в [ER-диаграмме](database.md).
