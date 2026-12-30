param(
    [switch]$RunSelfTest
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $RootDir "src"
$NativeDir = Join-Path $RootDir "native"
$DistDir = Join-Path $RootDir "dist"
$ArchiveDir = Join-Path $RootDir ".archive\build-backups"
$LegacyLockedDir = Join-Path $RootDir ".legacy_locked"

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Non-destructive cleanup helper (no Remove-Item: moves superseded files into .archive or .legacy_locked)
function Archive-Or-Lock([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    $name = [System.IO.Path]::GetFileName($Path)
    $stamp = Get-Date -Format "yyyyMMddHHmmssfff"
    $dst = Join-Path $ArchiveDir ($stamp + "_" + $name)
    try {
        New-Item -ItemType Directory -Force -Path $ArchiveDir | Out-Null
        Move-Item -Force $Path $dst -ErrorAction Stop
    } catch {
        try {
            New-Item -ItemType Directory -Force -Path $LegacyLockedDir | Out-Null
            Move-Item -Force $Path (Join-Path $LegacyLockedDir ($stamp + "_" + $name)) -ErrorAction Stop
        } catch {
            Write-Warning "Could not move old artifact $Path : $($_.Exception.Message)"
        }
    }
}

$FwDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$OutExe = Join-Path $DistDir "NetPulse.exe"
$OutZip = Join-Path $DistDir "NetPulse-v19.4.4-Portable.zip"
$GuideTxt = Join-Path $DistDir "HOW_TO_USE_RU.txt"
$Manifest = Join-Path $SrcDir "app.manifest"
$AppIcon = Join-Path $SrcDir "netpulse.ico"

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
    if (-not (Test-Path $f)) { throw "Missing required asset: $f" }
}

Get-ChildItem -Path $DistDir -Filter "NetPulse-v*-Portable.zip" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -ne $OutZip } |
    ForEach-Object { Archive-Or-Lock $_.FullName }

$SrcFiles = @(
    (Join-Path $SrcDir "Native\WinDivertNative.cs"),
    (Join-Path $SrcDir "Core\Models.cs"),
    (Join-Path $SrcDir "Core\PacketCodec.cs"),
    (Join-Path $SrcDir "Core\StrategyBandit.cs"),
    (Join-Path $SrcDir "Core\KernelEngine.cs"),
    (Join-Path $SrcDir "Core\GgcPhantomRacer.cs"),
    (Join-Path $SrcDir "Core\GgcCleanPortRadar.cs"),
    (Join-Path $SrcDir "Core\LocalAuthDns.cs"),
    (Join-Path $SrcDir "Core\TelegramBridge.cs"),
    (Join-Path $SrcDir "Core\NetTuner.cs"),
    (Join-Path $SrcDir "Core\ProbeService.cs"),
    (Join-Path $SrcDir "App\NetPulse7UiKit.cs"),
    (Join-Path $SrcDir "App\FloatingCubeRenderer.cs"),
    (Join-Path $SrcDir "App\MainForm.cs"),
    (Join-Path $SrcDir "App\Program.cs")
)

$SelfTestSrcFiles = $SrcFiles + @((Join-Path $SrcDir "Tests\SelfTestSuite.cs"))

function Invoke-V6Compile {
    param(
        [string]$OutputPath,
        [string]$ManifestPath,
        [string]$TargetKind = "winexe",
        [string[]]$Files = $SrcFiles,
        [string]$ExtraDefines = ""
    )

    $defArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($ExtraDefines)) { $defArgs = @("-define:$ExtraDefines") }

    if ($RoslynCsc) {
        & dotnet $RoslynCsc `
            -nologo -warn:4 "-target:$TargetKind" -optimize+ -debug- -deterministic `
            -platform:anycpu -langversion:latest -nostdlib @defArgs `
            "-win32manifest:$ManifestPath" "-win32icon:$AppIcon" `
            "-resource:$AppIcon,NetPulse.App.ico" `
            "-resource:$ResX64Dll,WinDivert.x64.dll" `
            "-resource:$ResX64Sys,WinDivert.WinDivert64.sys" `
            "-resource:$ResX86Dll,WinDivert.x86.dll" `
            "-resource:$ResX86Sys,WinDivert.WinDivert32.sys" `
            "-r:$FwDir\mscorlib.dll" "-r:$FwDir\System.dll" "-r:$FwDir\System.Core.dll" `
            "-r:$FwDir\System.Drawing.dll" "-r:$FwDir\System.Windows.Forms.dll" `
            "-r:$FwDir\System.Security.dll" "-r:$FwDir\System.Net.Http.dll" `
            "-out:$OutputPath" @Files
    } else {
        $fwDef = @()
        if (-not [string]::IsNullOrWhiteSpace($ExtraDefines)) { $fwDef = @("/define:$ExtraDefines") }
        & "$FwDir\csc.exe" `
            /nologo /warn:4 "/target:$TargetKind" /optimize+ /debug- /platform:anycpu @fwDef `
            "/win32manifest:$ManifestPath" "/win32icon:$AppIcon" `
            "/resource:$AppIcon,NetPulse.App.ico" `
            "/resource:$ResX64Dll,WinDivert.x64.dll" `
            "/resource:$ResX64Sys,WinDivert.WinDivert64.sys" `
            "/resource:$ResX86Dll,WinDivert.x86.dll" `
            "/resource:$ResX86Sys,WinDivert.WinDivert32.sys" `
            "/r:$FwDir\System.dll" "/r:$FwDir\System.Core.dll" `
            "/r:$FwDir\System.Drawing.dll" "/r:$FwDir\System.Windows.Forms.dll" `
            "/r:$FwDir\System.Security.dll" "/r:$FwDir\System.Net.Http.dll" `
            "/out:$OutputPath" @Files
    }
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $OutputPath (exit $LASTEXITCODE)" }
}

$StageExe = Join-Path $DistDir "NetPulse.stage.exe"
Archive-Or-Lock $StageExe

Write-Host "Compiling NetPulse v19.4.4.0 (Colexit HyperGate, single-file standalone)..."
Invoke-V6Compile -OutputPath $StageExe -ManifestPath $Manifest -TargetKind "winexe" -Files $SrcFiles

if (Test-Path $OutExe) { Archive-Or-Lock $OutExe }
Move-Item -Force $StageExe $OutExe

function Get-Sha256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($fs))).Replace("-", "") }
        finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

$fi = Get-Item $OutExe
$sha = Get-Sha256Hex $OutExe
Write-Host "Built: $($fi.FullName) ($($fi.Length) bytes, SHA256=$sha)"

$guide = @(
    "NetPulse v19.4.4 — Colexit HyperGate (Единый прозрачный режим)",
    "======================================================================",
    "  • Настоящий плавающий 3D-куб без рамки окна (WS_EX_LAYERED + 6 граней):",
    "    вращайте мышкой, кликайте по граням, сворачивайте в трей (—) и",
    "    закрывайте (×) прямо на гранях или через док под кубом.",
    "  • Архитектура Colexit v19.4.4 HyperGate (Split-Plane GGC HTTP/3 + zero-alloc batch kernel):",
    "    1) Plane 1 (Main inline): единый LSOv2-безопасный фильтр, zero-alloc батчевый",
    "       BuildTcpTlsDesyncBatch -> WinDivertSendEx, struct ParsedPacket, ConcurrentStack пулы,",
    "       быстрый HostFakeSplitBadAck (+0x40000000) и попарный micro-disorder с PSH.",
    "    2) Local GGC + Zero-RTT Phantom-Race (:10811): без L5 tlsrec — disorder_1_mid (TTL 118)",
    "       и badsum_disorder (TTL 120) в Wave-1, синхронное батчевое добавление локальных GGC (LRU 24)",
    "       до DNS SendRaw и zero-drop HotSwap (_hGgcOut prio 8<->9), быстрый failover локальных GGC",
    "       (500/1200 мс, отсечка 25 мс), свежий external 0B blackhole guard (1800 мс) + client-abort TTL eviction.",
    "    3) Plane 2 (Telegram Auto-WSS NAT :10810): LIFO-пул, 6 параллельных прогревов с t=0,",
    "       O(1) header-only AES-CTR splitter, 32КБ read-ahead и без лишних FlushAsync.",
    "    4) Plane 3 (IANA GeoDNS-ECS Guard IPv4+IPv6): Stale-While-Revalidate (0 мс),",
    "       0 мс синтез пустого NOERROR для HTTPS/SVCB/AAAA, прогрев 12 TLD + 15 сервисных зон,",
    "       sticky TCP:53, EWMA NS-рейтинг и параллельный STUN.",
    "    5) Симбиоз с Bunny/Urban VPN: очистка ProxyMode в HKCU/HKLM/WOW6432Node",
    "       и детекция конфликта [держит прокси] между VPN-расширениями браузера.",
    "  • Управление CLI: --status | --minimized | --tab <0..5> | --relay <...> | --replace",
    "",
    "Запуск: NetPulse.exe от имени администратора. Выход восстанавливает реестр."
)
[System.IO.File]::WriteAllText($GuideTxt, ($guide -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

Archive-Or-Lock $OutZip
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zs = [System.IO.File]::Create($OutZip)
try {
    $ar = New-Object System.IO.Compression.ZipArchive($zs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($p in @($OutExe, $GuideTxt)) {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($ar, $p, [System.IO.Path]::GetFileName($p), [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally { $ar.Dispose() }
} finally { $zs.Dispose() }

$sums = Join-Path $DistDir "SHA256SUMS.txt"
$lines = @($OutExe, $OutZip, $GuideTxt) | ForEach-Object {
    "$((Get-Sha256Hex $_).ToLowerInvariant()) *$([System.IO.Path]::GetFileName($_))"
}
[System.IO.File]::WriteAllText($sums, ($lines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

if ($RunSelfTest) {
    Push-Location $RootDir
    try {
        $ObjDir = Join-Path $RootDir "obj"
        New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null
        $stManifest = Join-Path $ObjDir "selftest.manifest"
        $stExe = Join-Path $ObjDir "NetPulse.SelfTest.exe"
        $mText = [System.IO.File]::ReadAllText($Manifest, [System.Text.Encoding]::UTF8).Replace('level="requireAdministrator"', 'level="asInvoker"')
        [System.IO.File]::WriteAllText($stManifest, $mText, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "Compiling NetPulse.SelfTest.exe..."
        Invoke-V6Compile -OutputPath $stExe -ManifestPath $stManifest -TargetKind "exe" -Files $SelfTestSrcFiles -ExtraDefines "NETPULSE_SELFTEST"
        Write-Host "Running --selftest..."
        & $stExe --selftest
        $code = $LASTEXITCODE
        $rep = Join-Path $ObjDir "selftest-report.txt"
        if (Test-Path $rep) { Copy-Item -Force $rep (Join-Path $DistDir "selftest-report.txt") }
        if ($code -ne 0) { throw "SelfTest failed (exit $code)" }
        Write-Host "SelfTest passed (report in dist\selftest-report.txt)."
    } finally {
        Pop-Location
    }
}
