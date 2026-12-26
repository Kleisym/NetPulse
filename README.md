# NetPulse v12.0.1 — Colexit QuantumCube

Автономная утилита для Windows в **одном `.exe`** (`requireAdministrator`, без упаковщиков, обфускации и сторонних служб) с плавающим 3D-интерфейсом **QuantumCube**, локальным авторитативным DNS (без сторонних DNS/DoH серверов), ядром **Colexit v12.0** на базе встроенного драйвера WinDivert 2.2.2, гонкой `Phantom-Race GGC` и прозрачным мостом Telegram Auto-WSS.

## Интерфейс QuantumCube

- **Настоящий плавающий 3D-куб без рамки окна** (`WS_EX_LAYERED` + программный перспективный растеризатор через `LockBits`).
- **6 интерактивных граней**: вращение мышью, переключение кликом или колесом, сворачивание в трей (`—`) и выход (`×`) прямо на гранях либо через компактный док под кубом.
- **Нулевая нагрузка в фоне**: при сворачивании в системный трей отрисовка останавливается.

## Архитектура Colexit v12.0 QuantumCube (единый прозрачный режим)

1. **Plane 1 — Main (WinDivert 2.2.2)**
   - Основная стратегия `HostFakeSplitBadAck` с RFC 793 **future-ACK** (`ack + 0x40000000`), дающая `0` ошибок `BAD_RECORD_MAC` (проверено на 135/135 живых TLS-рукопожатиях).
   - Откат при `TLS Alert` на `SeqOvlMicroDisorder` (стабильно работает на Cloudflare / X / Discord).
   - `RST Shield` на время рукопожатия, поддержка многосегментных PQ ML-KEM `ClientHello` (обработка только сегмента с SNI), `Initial RTO = 300 мс`.
   - Задержка обработки пакетов в ядре: `~1.6 µs`.
   - После получения `ServerHello` поток фиксируется и идёт напрямую через стек Windows (`tcpip.sys`).

2. **Phantom-Race GGC (`:10811`)**
   - Спекулятивный параллельный pre-connect `Wave-1`, перекрывающий чтение начального TLS-флайта.
   - Быстрый откат зависших пустых `POST` на локальном GGC (`500 мс` таймаут зависания) с сохранением `SABR` keep-alive потоков YouTube и YouTube Shorts.

3. **Plane 2 — Telegram Auto-WSS NAT (`:10810`)**
   - Прозрачная маршрутизация MTProto-over-WSS для `DC1–DC5` (`185.76.151.0/24` и `91.108.4–23.x` отнесены к `DC4`) и батчевый `WinDivertRecvEx` в `TelegramLoop`.
   - `MtProtoStreamSplitter` (потоковый AES-256-CTR с блока #4 для Abridged / Intermediate / Padded): строго `64B init` в первом фрейме и по 1 полному MTProto-пакету на WS-фрейм `0x82` с пакетной записью `WriteWsFramesBatchAsync`.
   - Стабилизированный пул WSS (`95 с`, проверка раз в `15 с`, максимум `2` фоновых TLS/WSS-рукопожатия одновременно с экспоненциальным backoff), без фиксации буферов сокета (работает Windows TCP Auto-Tuning) и без закрытия живых сессий после `msgs_ack`.
   - Встроены локальные прокси `SOCKS5 127.0.0.1:10808` и `HTTP 127.0.0.1:10809` (опциональный внешний апстрим задаётся через `--relay`).

4. **Plane 3 — IANA GeoDNS-ECS Guard (IPv4 + IPv6)**
   - 100% локальное авторитативное разрешение `Root → TLD → Auth NS` **без чужих DNS/DoH-серверов**.
   - Поддержка Warsaw EU ECS (`83.0.0`) + резерв Stockholm (`81.224.0`), прямой CloudFront CNAME fast-path и сортировка кандидатов по TCP RTT.
   - Прозрачный пропуск локальных сетей, AdGuard и AGUnlocker (`127.65.71.x`).

## Совместимость и структура проекта

- Сосуществование с VPN-клиентами (Wintun / TAP / Radmin / AmneziaVPN / Cloudflare WARP) и античитами: трафик виртуальных адаптеров не перехватывается.
- Плавная замена запущенной копии через `--replace`; при выходе корректно восстанавливаются настройки реестра и системного прокси.

```text
src/
  App/      FloatingCubeRenderer.cs, MainForm.cs, NetPulse7UiKit.cs, Program.cs
  Core/     KernelEngine.cs, PacketCodec.cs, GgcPhantomRacer.cs, LocalAuthDns.cs,
            TelegramBridge.cs, StrategyBandit.cs, NetTuner.cs, ProbeService.cs, Models.cs
  Native/   WinDivertNative.cs
  Tests/    SelfTestSuite.cs (60 автоматических тестов)
native/     Встроенные бинарники WinDivert 2.2.2 (x64/x86) и Wintun
build.ps1   Сборка единого EXE, Portable ZIP, SHA256SUMS.txt и запуск тестов
```

## Параметры CLI

- `--status` — вывод текущего состояния запущенного экземпляра
- `--minimized` — тихий запуск сразу в системный трей
- `--tab <0..5>` — открыть указанную грань куба
- `--relay <uri>` — внешний апстрим для локального прокси (`socks5://...` / `http://...`)
- `--replace` — аккуратно заменить уже работающий процесс NetPulse

## Сборка и тестирование

```powershell
.\build.ps1               # собрать dist\NetPulse.exe, Portable ZIP и SHA256SUMS.txt
.\build.ps1 -RunSelfTest  # то же + прогон 60 автотестов (dist\selftest-report.txt)
```

## Запуск

Запустите `NetPulse.exe` от имени администратора (подтвердив запрос UAC). Портативный архив `NetPulse-v12.0.1-Portable.zip` включает `NetPulse.exe` и краткую инструкцию `HOW_TO_USE_RU.txt`.
