# Changelog

## 0.2.0

- Добавлен MQTT Discovery с нативными кнопками, настройками, датчиками и событием звонка.
- MQTT подключается через необязательный сервис Supervisor `mqtt:want`; без брокера Web UI продолжает работать.
- Discovery, состояние и availability публикуются retained, а событие звонка — non-retained.
- При запуске Home Assistant discovery и состояние публикуются повторно.
- В Web UI добавлено понятное состояние MQTT; прежний REST API оставлен для совместимости.

## 0.1.1

- Вход МТС ID всегда открывается вне ingress-iframe; при блокировке popup показывается отдельная ссылка.
- Docker healthcheck разрешён только с loopback-интерфейса контейнера.

## 0.1.0

- Первый выпуск дополнения.
- Web UI через Home Assistant Ingress.
- Защищённый bearer-токеном HTTP API.
- Постоянный FCM receiver с повторным подключением.
- Импорт существующего `data/.env`.
- Образы для `amd64` и `aarch64`.
