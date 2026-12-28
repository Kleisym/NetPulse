# NetPulse v19.0.0 — Colexit NullGate

Автономная утилита для Windows в **одном `.exe`** (`requireAdministrator`, без упаковщиков, обфускации и сторонних служб) с плавающим 3D-интерфейсом **QuantumCube**, локальным авторитативным DNS (без сторонних DNS/DoH серверов), ядром **Colexit v19.0.0 NullGate** на базе встроенного драйвера WinDivert 2.2.2, гонкой `Phantom-Race GGC` и прозрачным мостом Telegram Auto-WSS.

## Интерфейс QuantumCube

- **Настоящий плавающий 3D-куб без рамки окна** (`WS_EX_LAYERED` + программный перспективный растеризатор через `LockBits`).
- **6 интерактивных граней**: вращение мышью, переключение кликом или колесом, сворачивание в трей (`—`) и выход (`×`) прямо на гранях либо через компактный док под кубом.
- **Нулевая нагрузка в фоне**: при сворачивании в системный трей отрисовка останавливается.

## Архитектура Colexit v19.0.0 NullGate (единый прозрачный режим)

1. **Plane 1 — Main (WinDivert 2.2.2, inline zero-alloc)**
   - Единый LSOv2-безопасный фильтр, `struct ParsedPacket`, пакетная отправка `WinDivertSendEx` (до 24 пакетов за один системный вызов) и пулы `ConcurrentStack`.
   - Ведущая стратегия **`ColexitNullGate`** (`6×` 4B Null-Prelude + `6×` 681B/664B синтетический TLS 1.3 Mirage Anchor с `ack-66000`, RFC 7323 PAWS `tsVal-600000`, перестановкой `TS` вперёд, ненулевым инкрементирующимся `IP.ID`, `seqovl=681` и SNI-cut) во всех 3 вариантах (`ColexitNullGate`, `ColexitNullGateInOrder`, `ColexitNullGateBadAck`), без L5 split-record мутаций и TCP Option 19.
   - Пересборка PQ ML-KEM `ClientHello` (до 6144B, таймаут `35 мс`), `RST Shield` на время рукопожатия, строгая защита `0x17` AppData, `Initial RTO = 1000 мс`.
   - 3× 64B voice-приманки (`0x80..`, валидная UDP-контрольная сумма) на полном TTL (`128`) для надёжного прохождения Discord Voice / STUN через ТСПУ на любой глубине хопов.
   - **QUIC MirageWave v3.1** + **0 мс GGC handoff**: статический 1200B `www.google.com` Initial со специальным `Magic-SCID`, низкая лестница TTL без `TTL=128`, 0 мс подавление `HTTPS(65)` DNS и 0 мс ICMP-перевод QUIC→TCP для локальных и статических GGC.
   - После получения `ServerHello` поток фиксируется и идёт напрямую через стек Windows (`tcpip.sys`).

2. **Phantom-Race GGC (`:10811`)**
   - Облегчённый LIFO Zero-RTT пул (`2/2/20`) и персистентное сохранение `localGgcIps` в `colexit-v19-state.json` (с чистой миграцией только `localGgcIps` из v18).
   - Волновой ECMP-рейс (`TTL 118/119/120/122`, все профили `ColexitNullGate` с `seqovl=681`): `4 + 3 + 2` на внешних GGC (`180 мс / 220 мс`) и `2 + 2` на локальных (`120 мс`).
   - Быстрый уход с пустого локального кэша (`950 мс / 1100 мс`) и запас на холодное заполнение на внешних GGC (`6500 мс`, адаптивно `6000–8000 мс`) без ложных сбросов на повторно используемых H2-сокетах.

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
  Tests/    SelfTestSuite.cs (98 автоматических тестов)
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
.\build.ps1 -RunSelfTest  # то же + прогон 98 автотестов (dist\selftest-report.txt)
```

## Запуск

Запустите `NetPulse.exe` от имени администратора (подтвердив запрос UAC). Портативный архив `NetPulse-v19.0.0-Portable.zip` включает `NetPulse.exe` и краткую инструкцию `HOW_TO_USE_RU.txt`.
