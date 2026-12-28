# NetPulse v18.1.0 — Colexit OmniWave

Автономная утилита для Windows в **одном `.exe`** (`requireAdministrator`, без упаковщиков, обфускации и сторонних служб) с плавающим 3D-интерфейсом **QuantumCube**, локальным авторитативным DNS (без сторонних DNS/DoH серверов), ядром **Colexit v18.1.0 OmniWave** на базе встроенного драйвера WinDivert 2.2.2, гонкой `Phantom-Race GGC` и прозрачным мостом Telegram Auto-WSS.

## Интерфейс QuantumCube

- **Настоящий плавающий 3D-куб без рамки окна** (`WS_EX_LAYERED` + программный перспективный растеризатор через `LockBits`).
- **6 интерактивных граней**: вращение мышью, переключение кликом или колесом, сворачивание в трей (`—`) и выход (`×`) прямо на гранях либо через компактный док под кубом.
- **Нулевая нагрузка в фоне**: при сворачивании в системный трей отрисовка останавливается.

## Архитектура Colexit v18.1.0 OmniWave (единый прозрачный режим)

1. **Plane 1 — Main (WinDivert 2.2.2, inline zero-alloc)**
   - Единый LSOv2-безопасный фильтр, `struct ParsedPacket`, `BuildTcpTlsDesyncBatch -> WinDivertSendEx` и пулы `ConcurrentStack`.
   - Ведущая стратегия `ColexitDualWave` (2× 517B `www.google.com` + 7-cut обратный `ChronoWave` для основных и Cloudflare-доменов); для GGC — 4-профильный временной обратный десинк (`Paced3Seg`, `ChronoWave`, `Paced5Seg`, `Dup2`) без L5 split-record мутаций.
   - 3-чанк пересборка PQ ML-KEM `ClientHello` (до 6144B), `RST Shield` на время рукопожатия, строгая защита `0x17` AppData, `Initial RTO = 1000 мс`.
   - **QUIC MirageWave v3.1**: статический 1200B `www.google.com` Initial со специальным `Magic-SCID` (отбрасывает эхо-ответы приманок без ложного `QuicInboundOk`), низкая лестница TTL без `TTL=128` и быстрый 0 мс ICMP-переход на TCP для локальных GGC при блокировке.
   - После получения `ServerHello` поток фиксируется и идёт напрямую через стек Windows (`tcpip.sys`).

2. **Phantom-Race GGC (`:10811`)**
   - Волновой ECMP-рейс (`TTL 118/119/122/120`, 4 профиля Colexit OmniWave) с LIFO Zero-RTT пулом предподключённых сокетов и персистентным сохранением `localGgcIps` в `colexit-v18-state.json`.
   - Синхронный промоушен новых локальных ISP GGC IP в `DnsLoop` и пре-`HotSwap` `RST|ACK` re-route для сокетов из браузерного HostCache.
   - Асимметричный таймаут зависших `POST`: `850 мс` / `950 мс` на локальных GGC, адаптивный `8500–11000 мс` на внешних (4-strike защита `WinningRecipe`) и `client-abort` TTL eviction без ложных сбросов на повторно используемых H2-сокетах.

3. **Plane 2 — Telegram Auto-WSS NAT (`:10810`)**
   - Прозрачная маршрутизация MTProto-over-WSS для `DC1–DC5` (`185.76.151.0/24` и `91.108.4–23.x` отнесены к `DC4`) и батчевый `WinDivertRecvEx` в `TelegramLoop`.
   - `O(1)` header-only AES-256-CTR `MtProtoStreamSplitter` (Abridged / Intermediate / Padded) с `32 КБ` read-ahead, строго `64B init` в первом фрейме и пакетной записью `WriteWsFramesBatchAsync` без лишних `FlushAsync`.
   - LIFO-пул WSS (6 параллельных прогревов с `t=0`, `95 с`, проверка раз в `15 с`, экспоненциальный backoff), Windows TCP Auto-Tuning без фиксации буферов сокета.
   - Встроены локальные прокси `SOCKS5 127.0.0.1:10808` и `HTTP 127.0.0.1:10809` (опциональный внешний апстрим задаётся через `--relay`).

4. **Plane 3 — IANA GeoDNS-ECS Guard (IPv4 + IPv6)**
   - 100% локальное авторитативное разрешение `Root → TLD → Auth NS` **без чужих DNS/DoH-серверов**, Stale-While-Revalidate (`0 мс` попадание), прогрев 12 TLD + 15 сервисных зон, sticky TCP:53, EWMA NS-рейтинг и параллельный STUN.
   - 0 мс санитайзер поддельных `HTTPS(65)` / `SVCB(64)` `NXDOMAIN` (`NSCOUNT == 0`, без вмешательства в подлинные `SOA`-ответы Google) и подавление `AAAA(28)` при отсутствии глобального IPv6.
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
  Tests/    SelfTestSuite.cs (97 автоматических тестов)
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
.\build.ps1 -RunSelfTest  # то же + прогон 97 автотестов (dist\selftest-report.txt)
```

## Запуск

Запустите `NetPulse.exe` от имени администратора (подтвердив запрос UAC). Портативный архив `NetPulse-v18.1.0-Portable.zip` включает `NetPulse.exe` и краткую инструкцию `HOW_TO_USE_RU.txt`.
