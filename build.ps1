param(
    [switch]$RunSelfTest
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $RootDir "src"
$NativeDir = Join-Path $RootDir "native"
$DistDir = Join-Path $RootDir "dist"

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$FwDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$OutExe = Join-Path $DistDir "NetPulse.exe"
$OutZip = Join-Path $DistDir "NetPulse-v5.2.0-Portable.zip"
$GuideTxt = Join-Path $DistDir "HOW_TO_USE_RU.txt"
$Manifest = Join-Path $SrcDir "app.manifest"
$AppIcon = Join-Path $SrcDir "netpulse.ico"

# Dynamically locate the newest installed Roslyn csc.dll so builds work on any Windows/CI runner
$RoslynCsc = $null
$sdkRoot = "C:\Program Files\dotnet\sdk"
if (Test-Path $sdkRoot) {
    $RoslynCsc = Get-ChildItem -Path $sdkRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "Roslyn\bincore\csc.dll" } |
        Where-Object { Test-Path $_ } |
        Select-Object -First 1
}

$ResX64Dll = Join-Path $NativeDir "x64\WinDivert.dll"
$ResX64Sys = Join-Path $NativeDir "x64\WinDivert64.sys"
$ResX86Dll = Join-Path $NativeDir "x86\WinDivert.dll"
$ResX86Sys = Join-Path $NativeDir "x86\WinDivert32.sys"
$ResWintunX64Dll = Join-Path $NativeDir "wintun\x64\wintun.dll"
$ResWintunX86Dll = Join-Path $NativeDir "wintun\x86\wintun.dll"
$ResWintunArm64Dll = Join-Path $NativeDir "wintun\arm64\wintun.dll"

foreach ($f in @($Manifest, $AppIcon, $ResX64Dll, $ResX64Sys, $ResX86Dll, $ResX86Sys, $ResWintunX64Dll, $ResWintunX86Dll, $ResWintunArm64Dll)) {
    if (-not (Test-Path $f)) {
        throw "Missing required build/driver asset: $f"
    }
}

# Remove legacy NetBypass / older zip artifacts and loose native files from dist\ so dist\NetPulse.exe is 100% standalone
$LegacyLockedDir = Join-Path $RootDir ".legacy_locked"
if (Test-Path $LegacyLockedDir) {
    Get-ChildItem -Path $LegacyLockedDir -File -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Force $_.FullName -ErrorAction SilentlyContinue
    }
    if ((Get-ChildItem -Path $LegacyLockedDir -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -Force $LegacyLockedDir -ErrorAction SilentlyContinue
    }
}

foreach ($oldArtifact in @("NetBypass.exe", "NetBypass-Portable.zip", "NetBypass.stage.exe", "NetPulse.stage.exe", "NetPulse-v6.3.0-Portable.zip", "NetPulse-v6.4.0-Portable.zip", "NetPulse-v6.5.0-Portable.zip", "NetPulse-v6.5.1-Portable.zip", "NetPulse-v6.6.0-Portable.zip", "NetPulse-v6.7.0-Portable.zip", "NetPulse-v7.0.0-Portable.zip", "NetPulse-v2.0.0-Portable.zip", "NetPulse-v2.1.0-Portable.zip", "NetPulse-v2.1.1-Portable.zip", "NetPulse-v2.1.2-Portable.zip", "NetPulse-v2.1.3-Portable.zip", "NetPulse-v2.2.1-Portable.zip", "NetPulse-v2.2.2-Portable.zip", "NetPulse-v2.3.0-Portable.zip", "NetPulse-v2.3.1-Portable.zip", "NetPulse-v2.3.2-Portable.zip", "NetPulse-v2.3.3-Portable.zip", "NetPulse-v2.3.4-Portable.zip", "NetPulse-v2.3.5-Portable.zip", "NetPulse-v2.4.0-Portable.zip", "NetPulse-v2.4.1-Portable.zip", "NetPulse-v2.5.0-Portable.zip", "NetPulse-v2.5.1-Portable.zip", "NetPulse-v2.5.2-Portable.zip", "NetPulse-v2.5.3-Portable.zip", "NetPulse-v2.5.4-Portable.zip", "NetPulse-v2.5.5-Portable.zip", "NetPulse-v2.5.6-Portable.zip", "NetPulse-v2.5.7-Portable.zip", "NetPulse-v2.5.8-Portable.zip", "NetPulse-v3.0.0-Portable.zip", "NetPulse-v3.0.1-Portable.zip", "NetPulse-v3.1.0-Portable.zip", "NetPulse-v3.2.1-Portable.zip", "NetPulse-v3.3.0-Portable.zip", "NetPulse-v3.4.0-Portable.zip", "NetPulse-v3.5.0-Portable.zip", "NetPulse-v3.5.1-Portable.zip", "NetPulse-v3.5.2-Portable.zip", "NetPulse-v4.0.0-Portable.zip", "NetPulse-v4.1.0-Portable.zip", "NetPulse-v4.2.0-Portable.zip", "NetPulse-v4.2.1-Portable.zip", "NetPulse-v4.2.2-Portable.zip", "NetPulse-v4.3.0-Portable.zip", "NetPulse-v5.0.0-Portable.zip", "NetPulse-v5.1.0-Portable.zip")) {
    $p = Join-Path $DistDir $oldArtifact
    if (Test-Path $p) {
        try {
            Remove-Item -Force $p -ErrorAction Stop
        } catch {
            New-Item -ItemType Directory -Force -Path $LegacyLockedDir | Out-Null
            Move-Item -Force $p (Join-Path $LegacyLockedDir ($oldArtifact + "." + (Get-Date -Format "yyyyMMddHHmmss") + ".bak")) -ErrorAction SilentlyContinue
        }
    }
}

Get-ChildItem -Path $DistDir -Filter "*.old.*.bak" -ErrorAction SilentlyContinue | ForEach-Object {
    $item = $_
    try {
        Remove-Item -Force $item.FullName -ErrorAction Stop
    } catch {
        New-Item -ItemType Directory -Force -Path $LegacyLockedDir | Out-Null
        Move-Item -Force $item.FullName (Join-Path $LegacyLockedDir $item.Name) -ErrorAction SilentlyContinue
    }
}

foreach ($loose in @("WinDivert.dll", "WinDivert64.sys", "WinDivert32.sys", "wintun.dll")) {
    $loosePath = Join-Path $DistDir $loose
    if (Test-Path $loosePath) {
        try {
            Remove-Item -Force $loosePath -ErrorAction Stop
        } catch {
            try {
                New-Item -ItemType Directory -Force -Path $LegacyLockedDir | Out-Null
                Move-Item -Force $loosePath (Join-Path $LegacyLockedDir ($loose + "." + (Get-Date -Format "yyyyMMddHHmmss") + ".bak")) -ErrorAction Stop
            } catch {
                Write-Warning "Could not remove or move locked sibling file $loosePath : $($_.Exception.Message)"
            }
        }
    }
}

$SrcFiles = @(
    (Join-Path $SrcDir "PolymorphicStealthCodec.cs"),
    (Join-Path $SrcDir "IspStrategyCore.cs"),
    (Join-Path $SrcDir "IspFingerprinter.cs"),
    (Join-Path $SrcDir "TlsDpiSplitter.cs"),
    (Join-Path $SrcDir "DohResolver.cs"),
    (Join-Path $SrcDir "LocalAuthoritativeDns.cs"),
    (Join-Path $SrcDir "TelegramWssFront.cs"),
    (Join-Path $SrcDir "L3RelayManager.cs"),
    (Join-Path $SrcDir "BypassProxyEngine.cs"),
    (Join-Path $SrcDir "WinDivertNative.cs"),
    (Join-Path $SrcDir "WintunNative.cs"),
    (Join-Path $SrcDir "PacketDesyncCodec.cs"),
    (Join-Path $SrcDir "NetworkAccelerator.cs"),
    (Join-Path $SrcDir "UserspaceTcpStack.cs"),
    (Join-Path $SrcDir "GgcRaceBridge.cs"),
    (Join-Path $SrcDir "WinDivertEngine.cs"),
    (Join-Path $SrcDir "WintunHybridEngine.cs"),
    (Join-Path $SrcDir "SystemProxyManager.cs"),
    (Join-Path $SrcDir "LiveBenchmarkRunner.cs"),
    (Join-Path $SrcDir "NetPulse7UiKit.cs"),
    (Join-Path $SrcDir "MainForm.cs"),
    (Join-Path $SrcDir "Program.cs")
)

$SelfTestSrcFiles = $SrcFiles + @(
    (Join-Path $SrcDir "SelfTestRunner.cs")
)

function Invoke-NetPulseCompile {
    param(
        [string]$OutputPath,
        [string]$ManifestPath,
        [string]$TargetKind = "winexe",
        [string[]]$Files = $SrcFiles,
        [string]$ExtraDefines = ""
    )

    $defineArgsRoslyn = @()
    $defineArgsFw = @()
    if (-not [string]::IsNullOrWhiteSpace($ExtraDefines)) {
        $defineArgsRoslyn = @("-define:$ExtraDefines")
        $defineArgsFw = @("/define:$ExtraDefines")
    }

    if ($RoslynCsc) {
        & dotnet $RoslynCsc `
            -nologo `
            -warn:4 `
            "-target:$TargetKind" `
            -optimize+ `
            -debug- `
            -deterministic `
            -platform:anycpu `
            -langversion:latest `
            -nostdlib `
            @defineArgsRoslyn `
            "-win32manifest:$ManifestPath" `
            "-win32icon:$AppIcon" `
            "-resource:$AppIcon,NetPulse.App.ico" `
            "-resource:$ResX64Dll,WinDivert.x64.dll" `
            "-resource:$ResX64Sys,WinDivert.WinDivert64.sys" `
            "-resource:$ResX86Dll,WinDivert.x86.dll" `
            "-resource:$ResX86Sys,WinDivert.WinDivert32.sys" `
            "-resource:$ResWintunX64Dll,Wintun.x64.dll" `
            "-resource:$ResWintunX86Dll,Wintun.x86.dll" `
            "-resource:$ResWintunArm64Dll,Wintun.arm64.dll" `
            "-r:$FwDir\mscorlib.dll" `
            "-r:$FwDir\System.dll" `
            "-r:$FwDir\System.Core.dll" `
            "-r:$FwDir\System.Drawing.dll" `
            "-r:$FwDir\System.Windows.Forms.dll" `
            "-r:$FwDir\System.Security.dll" `
            "-r:$FwDir\System.Net.Http.dll" `
            "-out:$OutputPath" `
            @Files
    } else {
        & "$FwDir\csc.exe" `
            /nologo `
            /warn:4 `
            "/target:$TargetKind" `
            /optimize+ `
            /debug- `
            /platform:anycpu `
            @defineArgsFw `
            "/win32manifest:$ManifestPath" `
            "/win32icon:$AppIcon" `
            "/resource:$AppIcon,NetPulse.App.ico" `
            "/resource:$ResX64Dll,WinDivert.x64.dll" `
            "/resource:$ResX64Sys,WinDivert.WinDivert64.sys" `
            "/resource:$ResX86Dll,WinDivert.x86.dll" `
            "/resource:$ResX86Sys,WinDivert.WinDivert32.sys" `
            "/resource:$ResWintunX64Dll,Wintun.x64.dll" `
            "/resource:$ResWintunX86Dll,Wintun.x86.dll" `
            "/resource:$ResWintunArm64Dll,Wintun.arm64.dll" `
            "/r:$FwDir\System.dll" `
            "/r:$FwDir\System.Core.dll" `
            "/r:$FwDir\System.Drawing.dll" `
            "/r:$FwDir\System.Windows.Forms.dll" `
            "/r:$FwDir\System.Security.dll" `
            "/r:$FwDir\System.Net.Http.dll" `
            "/out:$OutputPath" `
            @Files
    }

    if ($LASTEXITCODE -ne 0) {
        throw "Compilation failed for $OutputPath with exit code $LASTEXITCODE"
    }
}

$StageExe = Join-Path $DistDir "NetPulse.stage.exe"
if (Test-Path $StageExe) { Remove-Item -Force $StageExe -ErrorAction SilentlyContinue }

Write-Host "Compiling clean standalone single-file NetPulse.exe v5.2.0.0 (requireAdministrator, zero UPX/obfuscation)..."
Invoke-NetPulseCompile -OutputPath $StageExe -ManifestPath $Manifest -TargetKind "winexe" -Files $SrcFiles

if (Test-Path $OutExe) {
    try {
        Remove-Item -Force $OutExe -ErrorAction Stop
    } catch {
        New-Item -ItemType Directory -Force -Path $LegacyLockedDir | Out-Null
        $oldBak = Join-Path $LegacyLockedDir ("NetPulse.old." + (Get-Date -Format "yyyyMMddHHmmss") + ".bak")
        Move-Item -Force $OutExe $oldBak -ErrorAction Stop
        Write-Host "Previous running NetPulse.exe moved out of dist\ to $oldBak (can be deleted after restart)."
    }
}
Move-Item -Force $StageExe $OutExe

function Get-Sha256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([System.BitConverter]::ToString($hash)).Replace("-", "")
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

$FileInfo = Get-Item $OutExe
$Sha256 = Get-Sha256Hex $OutExe
Write-Host "Successfully built: $($FileInfo.FullName) ($($FileInfo.Length) bytes, SHA256=$Sha256)"

# Generate clean UTF-8 dist\HOW_TO_USE_RU.txt for NetPulse v5.2.0 Phantom-Shift V5.2.0
$GuideLines = @(
    "======================================================================",
    "  NetPulse v5.2.0 — Phantom-Shift V5.2.0 (0ms · Adaptive GGC-H3)",
    "  (1 файл .exe · YouTube · Shorts · SoundCloud · Discord · TG · Игры)",
    "======================================================================",
    "",
    "NetPulse 5.2.0 (NetPulse.exe) — ультралёгкая утилита в одном файле для",
    "Windows с интерактивным вращающимся 3D-кубом, единым оригинальным",
    "протоколом ядра Phantom-Shift V5.2.0 (0 мс оверхеда), адаптивным",
    "HTTP/3 (QUIC) для GGC и локальным авторитативным DNS-спасением без",
    "единого стороннего DNS/DoH-сервера и без WARP.",
    "",
    "Главное в NetPulse 5.2.0:",
    "  • Единый протокол Phantom-Shift V5.2.0 (0ms) + Adaptive GGC-H3:",
    "    - Чистый L4-поток без прокси-мостов и без переключения подсетей",
    "      (ноль обрывов фоновых вкладок и быстрой прокрутки Shorts);",
    "    - Адаптивная разблокировка нативного HTTP/3 (QUIC) для рабочих GGC",
    "      с сохранением между перезапусками и мгновенным откатом на TCP;",
    "    - TCP-MD5 Option 19 + Dual-Label SLD Reverse (0 битых сумм,",
    "      0 коллизий на асимметричных маршрутах, 0 штормов ротации);",
    "    - Полная поддержка 2- и 3-сегментных постквантовых (PQ ML-KEM)",
    "      ClientHello с сохранением zero-copy fast path;",
    "    - Трафик идёт напрямую через нативный стек Windows (tcpip.sys) —",
    "      0 мс задержки в играх и на всех российских сервисах;",
    "    - При запуске ядерных античитов (EAC, BattlEye, Vanguard, EA AC)",
    "      автоматически переключается на Lean Wintun с возвратом после игры.",
    "  • Локальный (Auth NS) DNS — ноль сторонних DNS/DoH-серверов:",
    "    - Обычные, российские, локальные и игровые DNS-запросы проходят",
    "      напрямую через системный DNS с задержкой 0 мс;",
    "    - Если провайдер или НСДИ подменяет ответ на пустой поддельный",
    "      NXDOMAIN или заглушку, NetPulse автоматически перехватывает",
    "      подделку и получает подлинный адрес напрямую у официальных",
    "      корневых и авторитативных NS-серверов домена (IANA Root -> TLD",
    "      -> Auth NS) — без ручной настройки DNS в браузере или Windows.",
    "  • YouTube, Shorts, SoundCloud, Discord (текст + голос) и Telegram:",
    "    - Прозрачный мост Telegram WSS с бережным пулом и защитой от",
    "      ложных разрывов соединений;",
    "    - Полноценный обход Discord Voice UDP (0 мс на аудиопакетах SRTP).",
    "  • Низкое потребление ресурсов в режиме 24/7 (<45 потоков, <65 МБ RAM):",
    "    - Минимум фоновых потоков и дескрипторов, 0.0% нагрузки UI в трее.",
    "  • Ускорение игр, локальный замер пинга и симбиоз с VPN:",
    "    - Измерение задержки до активного игрового сервера или локального",
    "      шлюза сети (LAN) без обращений к внешним DNS;",
    "    - Домены .ru, vk.com, LAN, античиты и игры идут напрямую (0 мс);",
    "    - При включении стороннего full-tunnel VPN обход автоматически",
    "      ставится на паузу без ложных срабатываний на Radmin/overlay.",
    "",
    "----------------------------------------------------------------------",
    "БЫСТРЫЙ СТАРТ (3 ШАГА)",
    "----------------------------------------------------------------------",
    "1. Запустите NetPulse.exe от имени администратора.",
    "2. Ничего настраивать не нужно — защита, DNS и ускорение включатся сами.",
    "3. Сверните окно в системный трей возле часов:",
    "   - Левый клик — открыть окно NetPulse;",
    "   - Правый клик — тёмное меню управления (вкл/выкл, проверка связи,",
    "     обновление сети, Telegram, автозапуск и безопасный выход).",
    "",
    "При выходе из программы все сетевые настройки Windows и адаптера",
    "полностью возвращаются в исходное состояние.",
    "======================================================================"
)
[System.IO.File]::WriteAllText($GuideTxt, ($GuideLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Successfully generated guide: $GuideTxt"

# Package NetPulse-v5.2.0-Portable.zip with ONLY NetPulse.exe + HOW_TO_USE_RU.txt
if (Test-Path $OutZip) {
    Remove-Item -Force $OutZip
}
$ZipItems = @($OutExe, $GuideTxt)
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zipStream = [System.IO.File]::Create($OutZip)
try {
    $archive = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($itemPath in $ZipItems) {
            if (Test-Path $itemPath) {
                $entryName = [System.IO.Path]::GetFileName($itemPath)
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $itemPath, $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        }
    } finally {
        $archive.Dispose()
    }
} finally {
    $zipStream.Dispose()
}
$ZipInfo = Get-Item $OutZip
Write-Host "Successfully packaged: $($ZipInfo.FullName) ($($ZipInfo.Length) bytes)"

# Emit UTF-8 (no BOM) dist\SHA256SUMS.txt covering released artifacts
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$SumLines = New-Object System.Collections.Generic.List[string]
foreach ($itemPath in @($OutExe, $OutZip, $GuideTxt)) {
    if (Test-Path $itemPath) {
        $h = (Get-Sha256Hex $itemPath).ToLowerInvariant()
        $name = [System.IO.Path]::GetFileName($itemPath)
        $SumLines.Add("$h *$name")
    }
}
[System.IO.File]::WriteAllText($SumsPath, ($SumLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Successfully generated checksums: $SumsPath"

if ($RunSelfTest) {
    $ObjDir = Join-Path $RootDir "obj"
    New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null
    $SelfTestManifest = Join-Path $ObjDir "selftest.manifest"
    $SelfTestExe = Join-Path $ObjDir "NetPulse.SelfTest.exe"

    $manifestText = [System.IO.File]::ReadAllText($Manifest, [System.Text.Encoding]::UTF8)
    $asInvokerManifest = $manifestText.Replace('level="requireAdministrator"', 'level="asInvoker"')
    [System.IO.File]::WriteAllText($SelfTestManifest, $asInvokerManifest, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "Compiling temporary asInvoker test runner in obj\ for --selftest..."
    Invoke-NetPulseCompile -OutputPath $SelfTestExe -ManifestPath $SelfTestManifest -TargetKind "exe" -Files $SelfTestSrcFiles -ExtraDefines "NETPULSE_SELFTEST"

    Write-Host "Running NetPulse.SelfTest.exe --selftest..."
    & $SelfTestExe --selftest
    $stCode = $LASTEXITCODE

    $objReport = Join-Path $ObjDir "selftest-report.txt"
    if (Test-Path $objReport) {
        Copy-Item -Force $objReport (Join-Path $DistDir "selftest-report.txt")
    }

    if ($stCode -ne 0) {
        throw "SelfTest failed with exit code $stCode"
    }

    if (Test-Path $ObjDir) {
        Remove-Item -Recurse -Force $ObjDir
    }
    Write-Host "SelfTest passed and temporary obj\ cleaned up."
}
