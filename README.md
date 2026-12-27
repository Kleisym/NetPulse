# NetPulse v14.5.0 — Colexit HyperFlow

Автономная утилита для Windows в **одном `.exe`** (`requireAdministrator`, без упаковщиков, обфускации и сторонних служб) с плавающим 3D-интерфейсом **QuantumCube**, локальным авторитативным DNS (без сторонних DNS/DoH серверов), ядром **Colexit v14.5.0 HyperFlow** на базе встроенного драйвера WinDivert 2.2.2, гонкой `Phantom-Race GGC` и прозрачным мостом Telegram Auto-WSS.

## Интерфейс QuantumCube

- **Настоящий плавающий 3D-куб без рамки окна** (`WS_EX_LAYERED` + программный перспективный растеризатор через `LockBits`).
- **6 интерактивных граней**: вращение мышью, переключение кликом или колесом, сворачивание в трей (`—`) и выход (`×`) прямо на гранях либо через компактный док под кубом.
- **Нулевая нагрузка в фоне**: при сворачивании в системный трей отрисовка останавливается.

## Архитектура Colexit v14.5.0 HyperFlow (единый прозрачный режим)

1. **Plane 1 — Main (WinDivert 2.2.2, inline zero-alloc)**
   - Единый LSOv2-безопасный фильтр, `struct ParsedPacket`, `BuildTcpTlsDesyncBatch -> WinDivertSendEx` и пулы `ConcurrentStack`.
   - Основная стратегия `HostFakeSplitBadAck` с RFC 793 **future-ACK** (`ack + 0x40000000`), дающая `0` ошибок `BAD_RECORD_MAC`; для локальных/внешних GGC — `ColexitCleanDisorder` (`disorder_1_mid`) и `ColexitBadSumDisorder` без L5 split-record мутаций.
   - `RST Shield` на время рукопожатия, поддержка многосегментных PQ ML-KEM `ClientHello`, `Initial RTO = 300 мс`.
   - После получения `ServerHello` поток фиксируется и идёт напрямую через стек Windows (`tcpip.sys`).

2. **Phantom-Race GGC (`:10811`)**
   - 4+3+3 волновой ECMP-рейс с приоритетом `TTL 118` (`disorder_1_mid`) и `TTL 120` (`badsum_disorder`) в Wave-1 (`MultiDisorder6` в резерве) и LIFO Zero-RTT пулом предподключённых сокетов.
   - Синхронный промоушен новых локальных ISP GGC IP **до** ответа `SendRaw` в `DnsLoop` и пре-`HotSwap` `RST|ACK` re-route для сокетов из браузерного HostCache.
   - Быстрый откат зависших пустых `POST` на локальных GGC (`500 мс` / `750 мс`, отсечка `25 мс`), защита свежих внешних GGC от `0B` blackhole (`3800 мс`, 1-strike eviction) и `client-abort` TTL eviction (без ложных сбросов на повторно используемых внешних H2-сокетах).

3. **Plane 2 — Telegram Auto-WSS NAT (`:10810`)**
   - Прозрачная маршрутизация MTProto-over-WSS для `DC1–DC5` (`185.76.151.0/24` и `91.108.4–23.x` отнесены к `DC4`) и батчевый `WinDivertRecvEx` в `TelegramLoop`.
   - `O(1)` header-only AES-256-CTR `MtProtoStreamSplitter` (Abridged / Intermediate / Padded) с `32 КБ` read-ahead, строго `64B init` в первом фрейме и пакетной записью `WriteWsFramesBatchAsync` без лишних `FlushAsync`.
   - LIFO-пул WSS (6 параллельных прогревов с `t=0`, `95 с`, проверка раз в `15 с`, экспоненциальный backoff), Windows TCP Auto-Tuning без фиксации буферов сокета.
   - Встроены локальные прокси `SOCKS5 127.0.0.1:10808` и `HTTP 127.0.0.1:10809` (опциональный внешний апстрим задаётся через `--relay`).

4. **Plane 3 — IANA GeoDNS-ECS Guard (IPv4 + IPv6)**
   - 100% локальное авторитативное разрешение `Root → TLD → Auth NS` **без чужих DNS/DoH-серверов**, Stale-While-Revalidate (`0 мс` попадание), прогрев 12 TLD + 15 сервисных зон, sticky TCP:53, EWMA NS-рейтинг и параллельный STUN.
   - Синтез пустого `NOERROR` за `0 мс` для `HTTPS`/`SVCB`/`AAAA` YouTube/GGC-доменов.
   - Поддержка Warsaw EU ECS (`83.0.0`) + резерв Stockholm (`81.224.0`), прямой CloudFront CNAME fast-path и прозрачный пропуск локальных сетей, AdGuard и AGUnlocker (`127.65.71.x`).

## Совместимость и структура проекта

- Симбиоз с VPN-клиентами и браузерными расширениями (Bunny / Urban VPN, Wintun / TAP / Radmin / AmneziaVPN / Cloudflare WARP): очистка `ProxyMode` в `HKCU/HKLM/WOW6432Node` и детекция конфликта `[держит прокси]`.
- Плавная замена запущенной копии через `--replace`; при выходе корректно восстанавливаются настройки реестра и системного прокси.

```text
src/
  App/      FloatingCubeRenderer.cs, MainForm.cs, NetPulse7UiKit.cs, Program.cs
  Core/     KernelEngine.cs, PacketCodec.cs, GgcPhantomRacer.cs, LocalAuthDns.cs,
            TelegramBridge.cs, StrategyBandit.cs, NetTuner.cs, ProbeService.cs, Models.cs
  Native/   WinDivertNative.cs
  Tests/    SelfTestSuite.cs (89 автоматических тестов)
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
.\build.ps1 -RunSelfTest  # то же + прогон 89 автотестов (dist\selftest-report.txt)
```

## Запуск

Запустите `NetPulse.exe` от имени администратора (подтвердив запрос UAC). Портативный архив `NetPulse-v14.5.0-Portable.zip` включает `NetPulse.exe` и краткую инструкцию `HOW_TO_USE_RU.txt`.
