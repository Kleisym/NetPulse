# NetPulse 2.1.2

Одна программа в одном `.exe` для Windows с интерактивным вращающимся **3D-кубом блокировки** (чистый GDI+, `0%` CPU в простое), мгновенным обходом **SoundCloud / CloudFront** и **YouTube / Shorts / GGC (`Compact4Tcp16`)**, голосом **Discord (`104.29.128.0/19`)**, глубокой **RAM/CPU-диетой 24/7**, тёплым **DoH** и полным симбиозом с **VPN**.

## Что нового в NetPulse V2.1.2 (2.1.2)

- **Мгновенный SoundCloud / CloudFront и `youtubei.googleapis.com` (`Compact4Tcp16`)** — добавлена 0-OOB/0-fake стратегия `Compact4Tcp16` (4 компактных TLS-записи `<=512B`, передаваемых 16-байтными TCP-чанками с `100 мкс` flush). Последовательный водопад `1.1с + 1.1с` на SoundCloud/CloudFront заменён на параллельную zero-OOB гонку (`1200 мс` бюджет, `350–450 мс` warm probe), а 5-поточная гонка YouTube/GGC включает `Compact4Tcp16`.
- **Быстрый failover локальных GGC (`260–420 мс`)** — снижен `fastProbeTimeoutMs` для локальных ISP GGC (`95.181.16.x`) с `1400 мс` до адаптивных `260–420 мс` (при сбое кэш сразу сбрасывается и запускается гонка).
- **RAM/CPU-диета для работы 24/7 (~80–120 МБ экономии)** — `UserspaceTcpStack` переведён на 3-уровневый адаптивный Rx-ринг `64 КБ SOH → 512 КБ → 2 МБ` с автоматическим сжатием в простое (`30 с`) и мгновенным освобождением на `FIN/RST/TimeWait`; буферы Wintun переведены с `256 КБ LOH` на `80 КБ SOH` + пул `16 КБ` Hello-буферов; пул `WARP MASQUE` обнуляется при `0` каналах и устранена утечка нативных `PCCERT_CONTEXT`; в `MainForm` убраны лишние 2-секундные GDI+ перерисовки при неизменном состоянии.
- **Тёплый 24/7 DoH без холодного старта** — расширен список `TopPreWarmDomains` и `CoreKeepWarmDomains` (48 доменов: все поддомены SoundCloud, `music.youtube.com`, `x.com`, `www.instagram.com`, `www.reddit.com`, `www.twitch.tv`, `chatgpt.com`, `open.spotify.com`, `rutracker.org`, `ntc.party`, `store.steampowered.com`, `steamcommunity.com`, `github.com`), ограничен `ServicePoint.ConnectionLimit = 4` на DoH-узел и `SemaphoreSlim(2, 2)` в фоне.
- **Полный симбиоз с VPN и 0 ложных срабатываний** — собственный Wintun NetPulse надёжно отфильтровывается по IP `10.254.254.2` даже при переименовании; при включении VPN (WireGuard, AmneziaWG, ProtonVPN, OpenVPN, sing-box/Xray/Hiddify/Clash и др.) Wintun и маршруты мягко ставятся на паузу без сброса выученных ISP-стратегий, без лишних UI-проб в VPN-туннель и с мгновенным возвратом при отключении VPN.
- **Discord Voice (`104.29.128.0/19`) и YouTube Shorts (`900 мс` SYN fast-fail)** — сохранён статический маршрут Cloudflare Spectrum Voice (`~70 мс`) и быстрый отскок от мёртвых локальных GGC (`rr4/rr5`).
- **Интерактивный 3D-куб и игровой роутинг 0 мс** — 6 граней (`Защита`, `Сервисы`, `Игры 0мс`, `WARP/Сеть`, `Настройки`, `Журнал`), `0%` CPU в трее; ядерные античиты (`EAC`, `BattlEye`, `Vanguard` и др.) остаются без модификации пакетов, игровой UDP — прямой.

## Быстрый старт

1. Скачайте `NetPulse.exe` со страницы [Releases](https://github.com/Kleisym/NetPulse/releases/latest).
2. Запустите файл от имени администратора.
3. Сверните окно в системный трей возле часов.

> **Совет:** правый клик по значку в трее открывает тёмное меню со статусом, проверкой связи, обновлением сети, подключением Telegram, автозапуском и безопасным выходом.
