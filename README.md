# NetPulse 6.3

**NetPulse 6.3** — лёгкая, автономная утилита для Windows (один `.exe` файл, без установки) для стабильного доступа к **YouTube / Shorts (4K/8K)**, **Discord (+ Voice UDP)**, **Telegram (WSS + MTProto)** и веб-сервисам при нулевом оверхеде для игр и домашнего трафика.

Repository: [`https://github.com/Kleisym/NetPulse`](https://github.com/Kleisym/NetPulse)

---

## Что нового в v6.3

- **Чистый минималистичный UI (Dark Cyber-Glass):**
  - Одна крупная кнопка включения/выключения + живая статус-плашка;
  - Простой переключатель режима: **Авто** (адаптивный WinDivert с авто-переходом на Wintun при античитах), **Усиленный** (расширенный DPI-обход), **Прокси** (Smart PAC без драйвера ядра);
  - Индикаторы состояния **YouTube · Discord · Telegram** в реальном времени;
  - Сворачиваемая панель **Расширенные** (ускоритель игр 1ms/MMCSS, автозапуск с Windows, диагностика сервисов, подключение Telegram в 1 клик, лог событий) — основной экран остаётся чистым и незагруженным.
- **Минимальное потребление ресурсов ПК (<1% CPU в простое, 0 утечек GDI/памяти):**
  - При сворачивании в системный трей перерисовки и UI-обновления полностью ставятся на паузу;
  - Асинхронный запуск/остановка движков и настроек без подвисаний окна;
  - Ограниченные буферы, LRU/TTL-кэши и самовосстанавливающийся watchdog без деградации при 24ч+ аптайме.
- **Улучшенный обход YouTube Shorts и ТСПУ / РКН:**
  - Полиморфный движок десинхронизации TLS ClientHello (включая Post-Quantum ML-KEM ~1850–2100B), QUIC fast-fallback для YouTube/Shorts (`*.googlevideo.com`, `youtubei.googleapis.com`), адаптивный per-SNI/per-IP подбор стратегий и защита локального/игрового трафика (0ms DIRECT).
- **Чистая AV-дружественная сборка одним `.exe`:**
  - Нативная компиляция C# (Roslyn / .NET Framework 4.x) с полными метаданными PE (`NetPulse` `6.3.0.0`), встроенной иконкой и декларацией `requireAdministrator` в `app.manifest`;
  - Без UPX, без обфускации, без скрытых вызовов PowerShell/cmd и без сброса исполняемых файлов во временные каталоги;
  - Детерминированное извлечение подписанных официальных драйверов WinDivert 2.2.2 и Wintun 0.14.1 в `%LOCALAPPDATA%\NetPulse\drivers\` с проверкой SHA-256 перед загрузкой.

---

## Быстрый старт

1. Скачайте `NetPulse.exe` или `NetPulse-v6.3.0-Portable.zip` со страницы Releases (или из `dist/`).
2. Запустите `NetPulse.exe` и подтвердите стандартный запрос администратора Windows (UAC).
3. Программа автоматически запустится в режиме **Авто**. При активном античите (EasyAntiCheat / Vanguard / FACEIT) автоматически используется безопасный режим **Wintun + Smart PAC**.
4. При закрытии `NetPulse.exe` фильтры ядра, адаптер Wintun и системный прокси полностью очищаются.

---

## Сборка из исходников (Windows)

Требуется Windows 10/11 и .NET Framework 4.x Developer/Runtime (опционально .NET SDK 8+ для Roslyn `csc.dll`).

```powershell
# Сборка dist\NetPulse.exe, dist\NetPulse-v6.3.0-Portable.zip и dist\SHA256SUMS.txt
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

# Сборка + запуск полного набора автотестов (в изолированном obj\ раннере)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunSelfTest
```

### Выходные артефакты (`dist/`)

- `dist\NetPulse.exe` — автономный single-file EXE (`v6.3.0.0`)
- `dist\NetPulse-v6.3.0-Portable.zip` — портативный архив (`NetPulse.exe` + `КАК_ПОЛЬЗОВАТЬСЯ.txt`)
- `dist\SHA256SUMS.txt` — контрольные суммы SHA-256

---

## Аргументы командной строки

- `--minimized` / `--tray` — запуск сразу в системный трей
- `--no-autostart` — запуск без автоматического включения обхода
- `--autostart-windivert` / `--autostart-aggressive` / `--autostart-pac` / `--autostart-wintun` — запуск в выбранном режиме
- `--selftest` — запуск встроенных модульных и сетевых автотестов
- `--benchmark-live` — живой бенчмарк (YouTube/GGC, PQ1850, Telegram WSS, Voice STUN, изоляция игр)
- `--probe-live` — быстрая консольная проверка доступности сервисов

---

## Структура репозитория

```text
├── .github/workflows/build.yml   # CI-сборка и автотесты на Windows
├── dist/
│   ├── КАК_ПОЛЬЗОВАТЬСЯ.txt      # Краткая инструкция пользователя
│   ├── NetPulse.exe              # Собранный single-EXE (после build.ps1)
│   ├── NetPulse-v6.3.0-Portable.zip
│   └── SHA256SUMS.txt
├── native/                       # Подписанные официальные бинарники WinDivert 2.2.2 и Wintun 0.14.1
├── src/
│   ├── app.manifest              # UAC (requireAdministrator), PerMonitorV2 DPI, Win7-11
│   ├── netpulse.ico              # Мульти-размерная иконка приложения (16..256 px)
│   ├── Program.cs                # Точка входа, AssemblyInfo v6.3.0.0, single-instance, crash-guard
│   ├── MainForm.cs               # UI NetPulse 6.3, системный трей, async-управление
│   └── ...                       # Сетевое ядро (WinDivert, Wintun, DoH, Proxy, Desync, SelfTest)
├── .gitignore
├── build.ps1                     # Скрипт воспроизводимой сборки и упаковки
└── README.md
```
