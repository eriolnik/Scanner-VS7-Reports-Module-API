# Scanner-VS7 Reports Module API

Генератор HTML-отчетов для Scanner-VS с двумя источниками данных:

- `Files` mode: legacy-режим по `CSV` и `ZIP` выгрузкам.
- `API` mode: новый режим прямого подключения к Scanner-VS.

Проект намеренно не переписывался с нуля. Текущая стратегия такая:

- сохранить старый file-based сценарий рабочим;
- оставить `scanner_report.py` основной точкой входа;
- не размножать платформенные копии бизнес-логики;
- использовать один и тот же HTML/report pipeline для legacy и API режимов настолько, насколько это возможно.

Этот `README` написан не только для пользователя, но и как handoff-документ для следующего разработчика или новой нейронки. Если в новом чате появятся дополнительные требования, начинать стоит именно отсюда.

## 1. Что уже умеет проект

### Legacy files mode

Поддерживается старый сценарий:

- пользователь загружает экспортированные `CSV` или `ZIP`;
- приложение классифицирует типы данных;
- строится HTML-отчет по уязвимостям, паролям и аудиту;
- поддерживается diff-отчет "до / после".

### API mode

Добавлен минимально жизнеспособный API-режим:

- пользователь запускает `scanner_report.py --web` или `ScannerReport.exe`;
- в web UI выбирает источник данных:
  - `API (Scanner-VS server)`
  - `Files (legacy CSV/ZIP mode)`
- в API-режиме указывает URL Scanner-VS и учетные данные;
- приложение подключается к Scanner-VS;
- можно построить:
  - `current report` из текущего состояния системы;
  - `diff report` как scaffold через `task launch -> task launch`.

## 2. Основные цели и ограничения

Эти правила уже заложены в текущую реализацию и их важно сохранять дальше:

- не удалять legacy file mode;
- не переписывать весь проект с нуля без крайней необходимости;
- не дублировать report logic между Windows, Linux, API и file mode;
- держать один источник правды для построения HTML-отчетов;
- сохранять Windows/Linux launcher model;
- оставлять `scanner_report.py` текущей точкой входа.

## 3. Архитектура на текущем этапе

### `scanner_report.py`

Главный entry point проекта. В нем по-прежнему живут:

- CLI-режим;
- локальный web UI;
- legacy file ingestion;
- генерация HTML;
- viewer-страница;
- маршруты web-сервера;
- orchestration между file mode и API mode.

Это большой файл, но он остается главным приложением, чтобы не сломать уже существующий сценарий запуска и сборки.

### `scanner_api.py`

Новый слой API-клиента Scanner-VS. Отвечает за:

- нормализацию base URL;
- auth abstraction;
- HTTP-запросы;
- пагинацию;
- fallback при несовместимых sort fields;
- сбор данных по текущему состоянию;
- сбор данных по task launches для diff.

Главные сущности внутри:

- `ScannerApiConnectionSettings`
- `AuthProvider`
- `SessionAuthProvider`
- `BasicAuthProvider`
- `TokenAuthProvider`
- `ScannerApiClient`

### `scanner_api_models.py`

Нормализованные доменные модели. Это прослойка между Scanner-VS API и legacy report builder.

Основные dataclass-модели:

- `ProjectInfo`
- `PortRecord`
- `SoftwareRecord`
- `VulnerabilityRecord`
- `AuditFinding`
- `AssetSnapshot`
- `TaskInfo`
- `TaskLaunchInfo`

### `scanner_api_normalizers.py`

Адаптерный слой. Его задача:

- брать API snapshot-модели;
- приводить их к тем же row-структурам, которые уже умеет понимать старый builder;
- переиспользовать существующие summarize/build функции без копирования логики.

Именно этот слой делает возможным "один pipeline для двух режимов".

## 4. Как теперь устроен поток данных

### Files mode

Поток почти не менялся:

1. Пользователь загружает `CSV` и/или `ZIP`.
2. `scanner_report.py` классифицирует входные файлы.
3. Данные нормализуются.
4. Старый builder формирует HTML.

### API mode

Поток теперь такой:

1. Пользователь подключается к Scanner-VS через web UI.
2. `scanner_api.py` получает данные через API.
3. Данные приводятся к `AssetSnapshot`, `VulnerabilityRecord`, `AuditFinding` и другим моделям.
4. `scanner_api_normalizers.py` преобразует эти модели в legacy-compatible rows.
5. Тот же report builder формирует HTML.

### Почему это важно

Если дальше нужно развивать отчеты, фильтры или HTML, по возможности это нужно делать в общем pipeline, а не отдельно "для файлов" и "для API".

## 5. Поддерживаемые режимы запуска

### Python CLI

```bash
python scanner_report.py
python scanner_report.py --help
python scanner_report.py --html report.html vuln.csv pass.csv audit.csv
python scanner_report.py astra_do.csv --vuln-after astra_after.csv
```

### Локальный web UI

```bash
python scanner_report.py --web
python scanner_report.py --web --host 127.0.0.1 --port 8765
python scanner_report.py --web --no-browser
```

Поведение:

- поднимается локальный HTTP-сервер на `127.0.0.1`;
- открывается браузер;
- все действия выполняются локально;
- готовые HTML сохраняются в `generated_reports`.

### Windows portable `.exe`

Сборка:

```powershell
.\build_portable_exe.ps1
```

Результат:

```text
dist/ScannerReport.exe
```

Поведение:

- пользователь запускает `.exe`;
- локально открывается web UI;
- ничего дополнительно устанавливать не нужно.

### Linux launcher

```bash
chmod +x run_scanner_report.sh
./run_scanner_report.sh
```

Поддерживаются переменные окружения:

```bash
SCANNER_REPORT_HOST=127.0.0.1
SCANNER_REPORT_PORT=8765
```

## 6. Что есть в web UI

Стартовая страница теперь содержит два сценария:

- `API (Scanner-VS server)`
- `Files (legacy CSV/ZIP mode)`

### В API mode доступны

- подключение к Scanner-VS;
- refresh/disconnect;
- переключение текущего проекта;
- генерация `current report`;
- генерация `diff report` через task launches.

### В Files mode доступны

- обычная генерация HTML по загруженным `CSV`/`ZIP`;
- diff-отчет "до / после" по legacy-файлам.

## 7. Auth и подключение к Scanner-VS

В UI сейчас есть консервативные auth-варианты:

- `Basic auth`
- `Bearer token`

Но важно понимать реальное состояние интеграции.

### Практическое наблюдение по живой инсталляции Scanner-VS

На реально протестированном сервере Scanner-VS HTTP Basic не работал как прямой `Authorization: Basic ...` для API.

Рабочий сценарий оказался таким:

1. `POST /login`
2. сервер возвращает cookie сессии
3. дальнейшие запросы к `/api/v1/...` идут уже через эту cookie/session

Поэтому текущая реализация устроена так:

- UI по-прежнему может показывать вариант `Basic auth`;
- но в коде это изолировано через auth abstraction;
- для известных установок такой режим может фактически работать как session/cookie login.

Это сделано специально, чтобы не размазывать auth-логику по всему коду.

### TLS и self-signed сертификаты

Если у Scanner-VS самоподписанный сертификат:

- в UI нужно отключить проверку TLS сертификата;
- клиент должен уметь работать с `verify_tls=False`.

Этот флаг уже учитывается в API flow.

## 8. Current report в API mode

Current report строится из текущего состояния Scanner-VS.

Предпочтительные источники:

- assets
- vulnerabilities
- audit

Текущая реализация собирает snapshots активов через API-клиент, затем нормализует их в legacy-представление и отдает дальше в существующий HTML builder.

### Важная оговорка

Некоторые Scanner-VS endpoints ведут себя нестабильно или отличаются от swagger-описания. Поэтому current report строится по принципу:

- использовать максимально полный набор данных;
- не падать целиком, если один под-ресурс недоступен;
- где возможно, делать best-effort.

Например, если audit endpoint на стороне Scanner-VS возвращает внутреннюю ошибку, current report все равно должен собраться по доступным данным.

## 9. Diff report в API mode

Diff делается не просто по текущему состоянию, а через task launches.

Это важный архитектурный выбор:

- он лучше соответствует постановке задачи;
- не привязывает diff только к "сейчас" vs "сейчас";
- позволяет позже нарастить полноценное сравнение конкретных запусков задач.

На текущем этапе реализован scaffold:

- пользователь выбирает задачу;
- выбирает `Launch A`;
- выбирает `Launch B`;
- строится diff по task launch vulnerability endpoints.

### Что уже сделано

- diff по уязвимостям через task launches работает;
- базовый route и UI scaffold есть;
- данные проходят через единый builder.

### Что еще можно расширять

- audit diff через task launches;
- более точное сопоставление активов между launch-ами;
- richer metadata в diff-отчете.

## 10. Реальные особенности Scanner-VS API, уже выявленные на практике

Это критически важный раздел для следующего разработчика или новой нейронки.

Swagger и реальный сервер могут расходиться.

### Auth

- реальный логин может идти через `POST /login`, а не через HTTP Basic header;
- после логина сервер может работать через cookie session.

### Sort fields

Некоторые endpoints падают, если передавать "логичное" поле сортировки, которого сервер на самом деле не поддерживает.

Уже встречались ошибки вида:

- `unavailable sort field name: "number"`
- `unavailable sort field name: "ip"`

Поэтому в клиенте нужен fallback:

- сначала попытка с сортировкой;
- при ошибке автоматический повтор без server-side sort;
- при необходимости локальная сортировка уже после получения данных.

### Ports endpoint

Для некоторых установок:

- `/assets/{assetId}/ports` не любит `sort=number`;
- может требовать `order=asc`;
- сортировку номера порта лучше делать локально.

### Task vulnerable software payload

Фактический ответ сервера может приходить не в той форме, что ожидается по swagger.

Наблюдались варианты:

- `affectedSoftware`
- `groups -> softwares`

Клиент уже должен уметь принимать оба варианта.

### Audit endpoint

`/assets/{id}/audit` может вернуть внутреннюю ошибку сервера. Это не всегда ошибка клиента.

Поэтому:

- audit fetching нужно держать best-effort;
- current report не должен разваливаться целиком из-за этой части.

## 11. Проверки, которые уже проходили

На текущей итерации проверялись:

- `python -m py_compile scanner_report.py scanner_api.py scanner_api_models.py scanner_api_normalizers.py`
- запуск локального web UI;
- подключение к живому Scanner-VS;
- current report через API;
- diff report через API;
- legacy files mode после добавления API mode;
- сборка Windows `.exe`.

Это важно: API mode не просто набросан по swagger, он уже хотя бы частично гонялся против живого сервера.

## 12. Что отправлять пользователю/клиенту

Для Windows-пользователя обычно достаточно:

- `dist/ScannerReport.exe`

Что не нужно отправлять отдельно:

- исходники;
- Python;
- `scanner_report.py`;
- `build/`;
- `generated_reports/`.

После запуска `.exe`:

- откроется локальный web UI;
- HTML-отчеты будут складываться рядом в `generated_reports`.

## 13. Файлы проекта, которые важно понимать

- `scanner_report.py` — главное приложение, web UI, CLI и report builder orchestration.
- `scanner_api.py` — клиент Scanner-VS API, auth, pagination, fallback logic.
- `scanner_api_models.py` — нормализованные доменные модели.
- `scanner_api_normalizers.py` — адаптация API данных в legacy builder.
- `build_portable_exe.ps1` — сборка Windows `.exe`.
- `run_scanner_report.sh` — Linux launcher для web UI.
- `generated_reports/` — выходные HTML-файлы.

## 14. Что не стоит ломать при следующих доработках

### Не ломать legacy mode

Даже если API mode становится основным, старый file-based режим должен оставаться рабочим.

### Не тащить platform-specific business logic в разные файлы

Windows, Linux и Python-запуск должны различаться упаковкой и стартом, а не разными копиями логики отчета.

### Не дублировать report builder

Если API требует новую нормализацию, лучше дописать adapter/normalizer, чем создавать вторую независимую систему HTML-генерации.

### Не размазывать auth по приложению

Все особенности логина Scanner-VS должны жить внутри `scanner_api.py` и auth abstraction.

### Не коммитить артефакты

В git не стоит тянуть:

- `build/`
- `dist/`
- `generated_reports/`
- тестовые выгрузки `CSV`/`ZIP`
- временные HTML-файлы
- `__pycache__/`

## 15. Рекомендуемый вектор следующих итераций

Если появятся новые требования, разумный порядок такой:

1. Дожать покрытие реальных схем авторизации Scanner-VS.
2. Укрепить текущие API endpoints дополнительными fallback-сценариями.
3. Добавить audit diff через task launches.
4. Вынести часть логики из `scanner_report.py` в модули без смены entry point.
5. Добавить минимальные тесты на нормализацию и diff.
6. Подчистить repository hygiene, не ломая рабочий UX.

## 16. Если новую работу продолжает другая нейронка

Полезно держать в голове такой промпт-смысл:

```text
Работаем с проектом Scanner-VS7 Reports Module API. Это не новый greenfield, а эволюция старого генератора HTML-отчетов по CSV/ZIP. Legacy files mode должен остаться рабочим. scanner_report.py пока остается entry point. Новый API mode должен кормить тот же report builder через нормализованные модели и adapter слой, а не через дублирование HTML-логики. Scanner-VS API может отличаться от swagger: auth иногда идет через POST /login и cookie session, sort fields местами не поддерживаются, некоторые endpoints могут падать внутренними ошибками. При новых требованиях надо развивать scanner_api.py и scanner_api_normalizers.py, не ломая file mode и Windows/Linux launcher model.
```

## 17. Краткий итог

Сейчас проект уже умеет:

- работать как старый генератор по файлам;
- работать как новый генератор через API Scanner-VS;
- запускаться как Python web UI;
- собираться в portable Windows `.exe`;
- запускаться под Linux через shell launcher.

Главная архитектурная идея этой ветки: не переписывать все заново, а аккуратно встроить API mode в существующий проект, сохранив один источник правды для report logic.
