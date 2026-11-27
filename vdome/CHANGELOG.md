# Changelog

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
