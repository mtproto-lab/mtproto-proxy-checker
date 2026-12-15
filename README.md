# mtproto-proxy-checker (`mtproxy-check`)

Консольный диагност ссылок `tg://proxy` и `https://t.me/proxy` без внешних зависимостей. Проверяет не просто открытый TCP-порт, а реальное криптографическое рукопожатие Fake-TLS (`ee`) и прохождение MTProto-запроса до серверов Telegram.

> **Без установки (в браузере):** быстрая расшифровка секрета, извлечение SNI-маски и проверка DNS-риска доступны на странице [titanproxy.tech/tools/proxy-checker](https://titanproxy.tech/tools/proxy-checker?utm_source=github&utm_medium=readme&utm_campaign=chk&utm_content=top).
>
> **Если не хочется перебирать бесплатные списки:** бесплатный 30-минутный доступ без регистрации и привязки карты можно получить в [@TitanTGProxy_bot](https://t.me/TitanTGProxy_bot?start=seed_gh_chk_top). Аудио- и видеозвонки через любой MTProto-прокси не работают (используется отдельный потоковый канал Telegram).

## Зачем нужен реальный Fake-TLS и MTProto check

Обычные `nc`, `ping` или `curl https://IP:443` часто дают ложноположительный результат: при включённом `mask = true` прокси-сервер прозрачно перенаправляет неподписанные TLS-запросы на домен-маску, и клиент получает валидный чужой сертификат даже при неверном секрете.

`mtproxy-check` выполняет проверку по четырём уровням:

1. **Разбор ссылки и секрета:** поддержка `tg://proxy` и `t.me/proxy`, `hex` и `base64url`, IPv4/IPv6/домен, определение типа (`classic`, `dd`, `ee`) и извлечение домена-маски (SNI).
2. **Диагностика DNS-риска:** предупреждение, если в `server=` указан домен вместо голого IP, и опциональная сверка системного DNS с DoH (`--check-doh`).
3. **Fake-TLS (`ee`) handshake:** сборка `ClientHello` с HMAC-SHA256 и верификация подписи `ServerHello.Random`. Отсекает закрытые порты, неверный секрет, рассинхронизацию часов и чужой HTTPS-сервер.
4. **Проверка релея Telegram DC (`--relay`):** обёрнутый в `obfuscated2` запрос `req_pq_multi` с ожиданием валидного `resPQ` (доказывает, что трафик реально доходит до дата-центра Telegram).

Никакой телеметрии, проверок обновлений и фоновых запросов утилита не делает. Секреты не покидают ваше устройство (при использовании `--from-ru` в публичный Globalping API передаются только `host` и `port` для L4 TCP-пинга).

## Установка и быстрый старт

### Вариант 1: готовые бинарники (Windows / macOS / Linux)

Скачайте архив под вашу платформу из раздела [Releases](https://github.com/mtproto-lab/mtproto-proxy-checker/releases). Все релизы собираются в GitHub Actions с `checksums.txt` и build provenance attestation.

### Вариант 2: сборка из исходников (Go 1.24+)

```bash
go install github.com/mtproto-lab/mtproto-proxy-checker/cmd/mtproxy-check@latest
```

### Примеры запуска

Проверка одной ссылки (адрес из документации RFC 5737):

```bash
mtproxy-check "tg://proxy?server=198.51.100.42&port=443&secret=ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d"
```

Пакетная проверка списка из файла с сортировкой живых узлов по задержке:

```bash
mtproxy-check --file proxies.txt --live-only --concurrency 12
```

Проверка DNS-подмены для ссылки с доменом в `server=` и проверка L4-доступности из РФ:

```bash
mtproxy-check --check-doh --from-ru "https://t.me/proxy?server=proxy.example.com&port=443&secret=ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d"
```

Автоматизация (JSON-вывод, без интерактивных подсказок):

```bash
mtproxy-check --json --no-hints --file proxies.txt
```

## Полезные материалы и связанные инструменты

- Разбор частых причин деградации открытых списков: [Публичные списки MTProto с GitHub: диагностика таймаутов и сокетов](https://titanproxy.tech/docs/github-mtproto-lists-diagnostics?utm_source=github&utm_medium=readme&utm_campaign=chk&utm_content=docs)
- Структура ссылки и параметры: [Параметры ссылки `tg://proxy`](https://titanproxy.tech/docs/tg-proxy-link-structure?utm_source=github&utm_medium=readme&utm_campaign=chk&utm_content=docs)
- Замеры задержки из консоли: [Как измерить задержку до прокси](https://titanproxy.tech/docs/measure-proxy-latency?utm_source=github&utm_medium=readme&utm_campaign=chk&utm_content=docs)
- [mtproto-guide-ru](https://github.com/mtproto-lab/mtproto-guide-ru) — справочник по диагностике MTProto и `telemt`
- [fake-tls-secret-generator](https://github.com/mtproto-lab/fake-tls-secret-generator) — генератор `ee`-секретов и проверка доменов-масок
- [telemt-docker](https://github.com/mtproto-lab/telemt-docker) — шаблон запуска `telemt` в Docker

## English Summary

`mtproxy-check` is a zero-dependency Go CLI for verifying Telegram MTProto proxy links (`tg://proxy` / `t.me/proxy`) across four layers: URI/secret decoding (`classic`, `dd`, `ee` hex & base64url + SNI extraction), DNS vs DoH spoofing checks, real Fake-TLS `ClientHello`/`ServerHello` HMAC verification, and end-to-end `obfuscated2` `req_pq_multi` -> `resPQ` Telegram DC relay probing.

---

Стабильный персональный тест без ежедневной ручной проверки чужих списков: [@TitanTGProxy_bot](https://t.me/TitanTGProxy_bot?start=seed_gh_chk_foot).
