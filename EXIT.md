# EXIT.md

Оперативный handoff-файл для следующего чата или следующего разработчика.

Если нужен полный контекст, сначала читать `README.md`.
Если нужен быстрый статус "что уже сделано и куда копать дальше", читать этот файл.

## Что сделано в этой ветке

- Сохранен legacy file mode по `CSV` и `ZIP`.
- Добавлен новый `API mode` в локальный web UI.
- Оставлен `scanner_report.py` как основной entry point.
- Добавлен слой API-клиента и нормализованных моделей вместо полного переписывания проекта.

Новые файлы:

- `scanner_api.py`
- `scanner_api_models.py`
- `scanner_api_normalizers.py`

Основные изменения в `scanner_report.py`:

- выбор источника данных в UI;
- API connect/disconnect/refresh flow;
- current report из API;
- diff scaffold через task launches;
- интеграция API данных в существующий HTML/report pipeline.

## Архитектурная договоренность

Нельзя развивать проект так, будто это два разных приложения.

Нужно сохранять модель:

- `scanner_report.py` остается точкой входа;
- legacy files mode остается рабочим;
- API mode должен максимально переиспользовать старый report builder;
- платформенные различия живут в launcher/build слое, а не в отдельной бизнес-логике.

## Что уже проверено

Проверки, которые уже проходили:

- `python -m py_compile scanner_report.py scanner_api.py scanner_api_models.py scanner_api_normalizers.py`
- локальный web UI;
- current report через API;
- diff report через API;
- сборка `dist/ScannerReport.exe`

## Реальные особенности Scanner-VS, которые уже всплыли

Это важно не забыть.

### Auth

На реальной инсталляции Scanner-VS рабочий flow был не "чистый HTTP Basic", а:

1. `POST /login`
2. session cookie
3. запросы к `/api/v1/...`

Поэтому auth надо держать изолированно в `scanner_api.py`.

### TLS

Self-signed сертификаты реальны. Флаг отключения TLS verification нужен и уже используется.

### Sort fields

Некоторые endpoints падают, если передать неподдерживаемое поле сортировки.

Уже встречались ошибки:

- `unavailable sort field name: "number"`
- `unavailable sort field name: "ip"`

Значит клиент должен уметь повторять запрос без сортировки и при необходимости сортировать локально.

### Payload shape

Реальный сервер может вернуть vulnerable software не в том формате, что обещает swagger.

Нужно поддерживать как минимум:

- `affectedSoftware`
- `groups -> softwares`

### Audit endpoint

`/assets/{id}/audit` может падать внутренней ошибкой самого Scanner-VS.
Current report не должен умирать из-за этого.

## Что дальше логично делать

Если будут новые требования, безопасный порядок такой:

1. Расширять `scanner_api.py`, а не дублировать логику по коду.
2. Добавлять новые normalizer-ы и adapter-ы, а не второй HTML builder.
3. Наращивать diff через task launches.
4. Отдельно укреплять auth layer под разные реальные инсталляции Scanner-VS.
5. Добавить минимальные тесты на нормализацию и diff.

## Чего не надо делать

- не удалять legacy mode;
- не переписывать весь проект с нуля без необходимости;
- не заводить отдельные версии report logic под Windows/Linux/API;
- не коммитить `build/`, `dist/`, `generated_reports/`, временные HTML и тестовые выгрузки.
