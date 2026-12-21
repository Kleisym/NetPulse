using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse V2 Architectural Matte Carbon Design System &amp; Palette.
    /// Swiss / Linear-inspired flat desktop engineering surfaces with 1px structural hairlines
    /// and restrained signal colors reserved strictly for live states, dots, and telemetry bars.
    /// </summary>
    public static class NetPulse7Theme
    {
        // Flat Matte Carbon Canvas (#0D0D0F)
        public static readonly Color BgTop = Color.FromArgb(13, 13, 15);
        public static readonly Color BgMid = Color.FromArgb(13, 13, 15);
        public static readonly Color BgBottom = Color.FromArgb(13, 13, 15);

        // Flat Structural Surfaces (ZERO gradients, ZERO glass sheen)
        public static readonly Color CardTop = Color.FromArgb(20, 20, 22);
        public static readonly Color CardBottom = Color.FromArgb(20, 20, 22);
        public static readonly Color CardHoverTop = Color.FromArgb(28, 28, 32);
        public static readonly Color CardHoverBottom = Color.FromArgb(28, 28, 32);
        public static readonly Color CardSubtle = Color.FromArgb(20, 20, 22);
        public static readonly Color LogSurface = Color.FromArgb(10, 10, 12);

        // Structural 1px Hairlines
        public static readonly Color CardBorder = Color.FromArgb(39, 39, 42);
        public static readonly Color CardBorderHover = Color.FromArgb(63, 63, 70);
        public static readonly Color Divider = Color.FromArgb(39, 39, 42);
        public static readonly Color RowDivider = Color.FromArgb(32, 32, 36);
        public static readonly Color TopSheen = Color.FromArgb(0, 0, 0, 0);

        // Restrained Signal Colors (states, dots, bars ONLY — never background soup)
        public static readonly Color Emerald = Color.FromArgb(34, 197, 94);
        public static readonly Color EmeraldDeep = Color.FromArgb(15, 36, 24);
        public static readonly Color EmeraldBorder = Color.FromArgb(27, 67, 43);
        public static readonly Color Cyan = Color.FromArgb(96, 165, 250);
        public static readonly Color CyanDeep = Color.FromArgb(17, 27, 46);
        public static readonly Color CyanBorder = Color.FromArgb(30, 58, 95);
        public static readonly Color Indigo = Color.FromArgb(161, 161, 170);
        public static readonly Color Amber = Color.FromArgb(245, 158, 11);
        public static readonly Color AmberDeep = Color.FromArgb(33, 26, 11);
        public static readonly Color AmberBorder = Color.FromArgb(77, 57, 18);
        public static readonly Color Rose = Color.FromArgb(239, 68, 68);
        public static readonly Color SoftRose = Color.FromArgb(248, 113, 113);

        // Typography Inks (Zinc Scale)
        public static readonly Color TextPrimary = Color.FromArgb(244, 244, 245);
        public static readonly Color TextSecondary = Color.FromArgb(161, 161, 170);
        public static readonly Color TextMuted = Color.FromArgb(113, 113, 122);

        // Window Logical Dimensions (96 DPI)
        public const int WindowLogicalWidth = 480;
        public const int CompactLogicalHeight = 562;
        public const int ExpandedLogicalHeight = 860;

        // Compact Games/Anti-Cheat strip subtitle (149px <= available column width at 96/120/144 DPI — zero truncation)
        public const string GamesStripSubtitle = "EAC · BattlEye · Vanguard · Steam";

        /// <summary>
        /// Latency quality color mapping: &lt;80ms emerald, 80-150ms steel-blue, &gt;150ms amber.
        /// </summary>
        public static Color GetLatencyQualityColor(int rttMs, TelemetryTileHealth health)
        {
            if (health == TelemetryTileHealth.Down) return Rose;
            if (health == TelemetryTileHealth.Degraded) return Amber;
            if (health == TelemetryTileHealth.Checking) return Cyan;
            if (health == TelemetryTileHealth.Unknown) return TextMuted;

            if (rttMs <= 0) return Emerald;
            if (rttMs < 80) return Emerald;
            if (rttMs <= 150) return Cyan;
            return Amber;
        }

        /// <summary>
        /// Returns 1..4 quality bars based on latency thresholds (&lt;80ms=4, 80-150ms=3, 151-280ms=2, &gt;280ms=1).
        /// </summary>
        public static int GetLatencyQualityBars(int rttMs, TelemetryTileHealth health)
        {
            if (health == TelemetryTileHealth.Unknown || health == TelemetryTileHealth.Down) return 0;
            if (health == TelemetryTileHealth.Checking) return 2;
            if (health == TelemetryTileHealth.Degraded) return 2;
            if (rttMs <= 0 || rttMs < 80) return 4;
            if (rttMs <= 150) return 3;
            if (rttMs <= 280) return 2;
            return 1;
        }
    }

    public enum TelemetryTileHealth
    {
        Unknown = 0,
        Checking = 1,
        Healthy = 2,
        Degraded = 3,
        Down = 4
    }

    public enum TelemetryTileKind
    {
        YouTube = 0,
        Shorts = 1,
        DiscordVoice = 2,
        Telegram = 3,
        GamesAntiCheat = 4,
        SoundCloud = 5
    }

    public enum PowerHeroVisualState
    {
        Off = 0,
        Busy = 1,
        ActiveKernel = 2,
        ActiveGameWintun = 3,
        ActiveVpnSync = 4,
        ActiveFallbackProxy = 5
    }

    public enum PillGlyphKind
    {
        None = 0,
        Probe = 1,
        Refresh = 2,
        Copy = 3,
        Telegram = 4
    }

    /// <summary>
    /// Live telemetry model for each service row with bounded zero-allocation sparkline history.
    /// </summary>
    public sealed class TelemetryTileData
    {
        public const int MaxSparklineSamples = 10;

        private readonly int[] _samples = new int[MaxSparklineSamples];
        private int _sampleCount;
        private int _writeIndex;

        public TelemetryTileKind Kind { get; private set; }
        public string Title { get; set; }
        public string StatusText { get; set; }
        public string SubText { get; set; }
        public int LatencyMs { get; set; }
        public TelemetryTileHealth Health { get; set; }
        public bool IsAntiCheatWintun { get; set; }

        public TelemetryTileData(TelemetryTileKind kind, string title, string initialSubText)
        {
            Kind = kind;
            Title = title ?? "";
            StatusText = "Ожидание";
            SubText = initialSubText ?? "";
            LatencyMs = 0;
            Health = TelemetryTileHealth.Unknown;
            IsAntiCheatWintun = false;
        }

        public int SampleCount
        {
            get { return _sampleCount; }
        }

        public void PushLatencySample(int latencyMs)
        {
            if (latencyMs <= 0) return;
            int clamped = latencyMs > 999 ? 999 : latencyMs;
            _samples[_writeIndex] = clamped;
            _writeIndex = (_writeIndex + 1) % MaxSparklineSamples;
            if (_sampleCount < MaxSparklineSamples)
            {
                _sampleCount++;
            }
        }

        public int CopyRecentSamples(int[] destination)
        {
            if (destination == null || _sampleCount <= 0) return 0;
            int count = _sampleCount < destination.Length ? _sampleCount : destination.Length;
            int start = (_writeIndex - count + MaxSparklineSamples) % MaxSparklineSamples;
            for (int i = 0; i < count; i++)
            {
                destination[i] = _samples[(start + i) % MaxSparklineSamples];
            }
            return count;
        }

        public void Reset(string idleStatus, string idleSubText)
        {
            Health = TelemetryTileHealth.Unknown;
            LatencyMs = 0;
            StatusText = idleStatus ?? "Ожидание";
            if (idleSubText != null) SubText = idleSubText;
            IsAntiCheatWintun = false;
        }

        public void ClearHistory()
        {
            _sampleCount = 0;
            _writeIndex = 0;
            for (int i = 0; i < MaxSparklineSamples; i++)
            {
                _samples[i] = 0;
            }
        }
    }

    /// <summary>
    /// Snapshot model rendered into the Primary Control Strip.
    /// </summary>
    public sealed class PowerHeroRenderModel
    {
        public PowerHeroVisualState State { get; set; }
        public string MainTitle { get; set; }
        public string EnginePillText { get; set; }
        public string SubLine { get; set; }
        public string MetaLine { get; set; }
        public string PowerButtonText { get; set; }
        public float PulsePhase { get; set; }
        public bool IsHovered { get; set; }
        public bool IsPressed { get; set; }

        public PowerHeroRenderModel()
        {
            State = PowerHeroVisualState.Off;
            MainTitle = "Защита выключена";
            EnginePillText = "WINTUN";
            SubLine = "Wintun · YouTube, SoundCloud, Discord, Telegram";
            MetaLine = "";
            PowerButtonText = "Включить";
            PulsePhase = 0f;
        }
    }

    /// <summary>
    /// Safe Windows 10/11 DWM dark titlebar, seamless matte carbon caption color &amp; DPI helpers.
    /// Never throws on older Windows builds or headless test sessions.
    /// </summary>
    public static class NetPulse7Dwm
    {
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
        private const int DWMWA_BORDER_COLOR = 34;
        private const int DWMWA_CAPTION_COLOR = 35;
        private const int DWMWA_TEXT_COLOR = 36;
        private const int DWMWCP_ROUND = 2;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static int ToColorRef(Color color)
        {
            return (color.R) | (color.G << 8) | (color.B << 16);
        }

        /// <summary>
        /// Applies dark titlebar, seamless matte carbon caption color, rounded corners and restrained hairline border on Windows 10/11.
        /// </summary>
        public static void ApplyObsidianWindowChrome(IntPtr hwnd, Color borderAccent)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int dark = 1;
                int hr = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
                if (hr != 0)
                {
                    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref dark, sizeof(int));
                }

                int corner = DWMWCP_ROUND;
                DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref corner, sizeof(int));

                int caption = ToColorRef(NetPulse7Theme.BgTop);
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref caption, sizeof(int));

                int text = ToColorRef(NetPulse7Theme.TextPrimary);
                DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, ref text, sizeof(int));

                int border = ToColorRef(borderAccent);
                DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, ref border, sizeof(int));
            }
            catch
            {
                // Gracefully ignored on Windows 7/8 or non-DWM environments
            }
        }

        public static void UpdateWindowBorderAccent(IntPtr hwnd, Color borderAccent)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int border = ToColorRef(borderAccent);
                DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, ref border, sizeof(int));
            }
            catch { }
        }

        public static float ComputeSafeDpiScale(Control host, int expandedLogicalHeight)
        {
            float dpiScale = 1.0f;
            if (host != null && !host.IsDisposed)
            {
                try
                {
                    using (Graphics g = host.CreateGraphics())
                    {
                        dpiScale = Math.Max(1.0f, Math.Min(2.25f, g.DpiX / 96.0f));
                    }
                }
                catch
                {
                    dpiScale = 1.0f;
                }
            }

            try
            {
                Screen scr = (host != null && !host.IsDisposed && host.IsHandleCreated)
                    ? Screen.FromControl(host)
                    : Screen.PrimaryScreen;
                if (scr != null)
                {
                    Rectangle wa = scr.WorkingArea;
                    if (wa.Height > 0 && expandedLogicalHeight > 0 &&
                        (int)Math.Round(expandedLogicalHeight * dpiScale) > wa.Height - 44)
                    {
                        dpiScale = Math.Max(0.76f, (wa.Height - 44) / (float)expandedLogicalHeight);
                    }
                }
            }
            catch { }

            return dpiScale;
        }

        public static void SafeDestroyIcon(IntPtr hIcon)
        {
            if (hIcon == IntPtr.Zero) return;
            try { DestroyIcon(hIcon); } catch { }
        }
    }

    /// <summary>
    /// Cached DPI-scaled fonts, brushes, pens and StringFormats for zero GDI+ leaks over 24h+ uptime.
    /// </summary>
    public sealed class NetPulse7ResourceCache : IDisposable
    {
        private bool _ready;
        private bool _disposed;
        private float _scale = 1.0f;

        public float Scale { get { return _scale; } }
        public bool IsReady { get { return _ready && !_disposed; } }

        // Cached Fonts
        public Font TitleFont { get; private set; }
        public Font VersionBadgeFont { get; private set; }
        public Font SubtitleFont { get; private set; }
        public Font HeroTitleFont { get; private set; }
        public Font HeroTitleCompactFont { get; private set; }
        public Font HeroPillFont { get; private set; }
        public Font HeroSubFont { get; private set; }
        public Font HeroMetaFont { get; private set; }
        public Font TileNameFont { get; private set; }
        public Font TileLatencyFont { get; private set; }
        public Font TileSubFont { get; private set; }
        public Font CtaFont { get; private set; }
        public Font StatusFont { get; private set; }
        public Font DrawerToggleFont { get; private set; }
        public Font MonoFont { get; private set; }
        public Font MonoSmallFont { get; private set; }
        public Font MonoBadgeFont { get; private set; }
        public Font TableHeaderFont { get; private set; }

        // Cached Brushes
        public SolidBrush CanvasBrush { get; private set; }
        public SolidBrush CardSurfaceBrush { get; private set; }
        public SolidBrush CardHoverBrush { get; private set; }
        public SolidBrush LogSurfaceBrush { get; private set; }
        public SolidBrush TextPrimaryBrush { get; private set; }
        public SolidBrush TextSecondaryBrush { get; private set; }
        public SolidBrush TextMutedBrush { get; private set; }
        public SolidBrush DarkInkBrush { get; private set; }
        public SolidBrush EmeraldBrush { get; private set; }
        public SolidBrush CyanBrush { get; private set; }
        public SolidBrush IndigoBrush { get; private set; }
        public SolidBrush AmberBrush { get; private set; }
        public SolidBrush RoseBrush { get; private set; }
        public SolidBrush EmeraldGlowBrush { get; private set; }
        public SolidBrush CyanGlowBrush { get; private set; }
        public SolidBrush IndigoGlowBrush { get; private set; }
        public SolidBrush AmberGlowBrush { get; private set; }
        public SolidBrush RoseGlowBrush { get; private set; }
        public SolidBrush CardSubtleBrush { get; private set; }
        public SolidBrush InactiveBarBrush { get; private set; }

        // Cached Pens
        public Pen CardBorderPen { get; private set; }
        public Pen CardBorderHoverPen { get; private set; }
        public Pen DividerPen { get; private set; }
        public Pen RowDividerPen { get; private set; }
        public Pen TopSheenPen { get; private set; }

        // Cached StringFormats
        public StringFormat CenterFormat { get; private set; }
        public StringFormat LeftTrimFormat { get; private set; }
        public StringFormat LeftMidTrimFormat { get; private set; }
        public StringFormat RightMidTrimFormat { get; private set; }

        public int S(int px)
        {
            return (int)Math.Round(px * _scale);
        }

        public float SF(float px)
        {
            return px * _scale;
        }

        public static Font CreateUiFont(float pt, FontStyle style, bool preferSemibold)
        {
            if (preferSemibold)
            {
                try
                {
                    Font f = new Font("Segoe UI Semibold", pt, style);
                    if (string.Equals(f.Name, "Segoe UI Semibold", StringComparison.OrdinalIgnoreCase))
                        return f;
                    f.Dispose();
                }
                catch { }
                try { return new Font("Segoe UI", pt, FontStyle.Bold); } catch { }
            }
            try { return new Font("Segoe UI", pt, style); } catch { }
            return new Font(SystemFonts.MessageBoxFont.FontFamily, pt, style);
        }

        public static Font CreateMonoFont(float pt)
        {
            try
            {
                Font f = new Font("Consolas", pt, FontStyle.Regular);
                if (string.Equals(f.Name, "Consolas", StringComparison.OrdinalIgnoreCase))
                    return f;
                f.Dispose();
            }
            catch { }
            try
            {
                Font f = new Font("Cascadia Mono", pt, FontStyle.Regular);
                if (string.Equals(f.Name, "Cascadia Mono", StringComparison.OrdinalIgnoreCase))
                    return f;
                f.Dispose();
            }
            catch { }
            return new Font(FontFamily.GenericMonospace, pt, FontStyle.Regular);
        }

        public void EnsureReady(float dpiScale)
        {
            if (_disposed) return;
            float clamped = Math.Max(0.75f, Math.Min(2.25f, dpiScale));
            if (_ready && Math.Abs(_scale - clamped) < 0.01f) return;

            DisposeInternal();
            _scale = clamped;

            float fMul = _scale < 1.0f ? _scale : 1.0f;
            TitleFont = CreateUiFont(11.4f * fMul, FontStyle.Regular, true);
            VersionBadgeFont = CreateMonoFont(7.6f * fMul);
            SubtitleFont = CreateUiFont(7.8f * fMul, FontStyle.Regular, false);
            HeroTitleFont = CreateUiFont(11.5f * fMul, FontStyle.Regular, true);
            HeroTitleCompactFont = CreateUiFont(9.8f * fMul, FontStyle.Regular, true);
            HeroPillFont = CreateUiFont(7.4f * fMul, FontStyle.Regular, true);
            HeroSubFont = CreateUiFont(8.1f * fMul, FontStyle.Regular, false);
            HeroMetaFont = CreateUiFont(7.4f * fMul, FontStyle.Regular, false);
            TileNameFont = CreateUiFont(8.55f * fMul, FontStyle.Regular, true);
            TileLatencyFont = CreateMonoFont(8.15f * fMul);
            TileSubFont = CreateUiFont(7.25f * fMul, FontStyle.Regular, false);
            CtaFont = CreateUiFont(8.55f * fMul, FontStyle.Regular, true);
            StatusFont = CreateUiFont(7.85f * fMul, FontStyle.Regular, false);
            DrawerToggleFont = CreateUiFont(8.25f * fMul, FontStyle.Regular, true);
            MonoFont = CreateMonoFont(7.85f * fMul);
            MonoSmallFont = CreateMonoFont(7.35f * fMul);
            MonoBadgeFont = CreateMonoFont(7.45f * fMul);
            TableHeaderFont = CreateMonoFont(7.15f * fMul);

            CanvasBrush = new SolidBrush(NetPulse7Theme.BgTop);
            CardSurfaceBrush = new SolidBrush(NetPulse7Theme.CardTop);
            CardHoverBrush = new SolidBrush(NetPulse7Theme.CardHoverTop);
            LogSurfaceBrush = new SolidBrush(NetPulse7Theme.LogSurface);
            TextPrimaryBrush = new SolidBrush(NetPulse7Theme.TextPrimary);
            TextSecondaryBrush = new SolidBrush(NetPulse7Theme.TextSecondary);
            TextMutedBrush = new SolidBrush(NetPulse7Theme.TextMuted);
            DarkInkBrush = new SolidBrush(NetPulse7Theme.BgTop);
            EmeraldBrush = new SolidBrush(NetPulse7Theme.Emerald);
            CyanBrush = new SolidBrush(NetPulse7Theme.Cyan);
            IndigoBrush = new SolidBrush(NetPulse7Theme.Indigo);
            AmberBrush = new SolidBrush(NetPulse7Theme.Amber);
            RoseBrush = new SolidBrush(NetPulse7Theme.Rose);
            EmeraldGlowBrush = new SolidBrush(NetPulse7Theme.EmeraldDeep);
            CyanGlowBrush = new SolidBrush(NetPulse7Theme.CyanDeep);
            IndigoGlowBrush = new SolidBrush(Color.FromArgb(28, 28, 32));
            AmberGlowBrush = new SolidBrush(NetPulse7Theme.AmberDeep);
            RoseGlowBrush = new SolidBrush(Color.FromArgb(44, 18, 18));
            CardSubtleBrush = new SolidBrush(NetPulse7Theme.CardSubtle);
            InactiveBarBrush = new SolidBrush(NetPulse7Theme.CardBorder);

            CardBorderPen = new Pen(NetPulse7Theme.CardBorder, SF(1.0f));
            CardBorderHoverPen = new Pen(NetPulse7Theme.CardBorderHover, SF(1.0f));
            DividerPen = new Pen(NetPulse7Theme.Divider, SF(1.0f));
            RowDividerPen = new Pen(NetPulse7Theme.RowDivider, SF(1.0f));
            TopSheenPen = new Pen(NetPulse7Theme.TopSheen, SF(1.0f));

            CenterFormat = new StringFormat
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Center,
                FormatFlags = StringFormatFlags.NoWrap,
                Trimming = StringTrimming.EllipsisCharacter
            };
            LeftTrimFormat = new StringFormat
            {
                Alignment = StringAlignment.Near,
                LineAlignment = StringAlignment.Near,
                FormatFlags = StringFormatFlags.NoWrap,
                Trimming = StringTrimming.EllipsisCharacter
            };
            LeftMidTrimFormat = new StringFormat
            {
                Alignment = StringAlignment.Near,
                LineAlignment = StringAlignment.Center,
                FormatFlags = StringFormatFlags.NoWrap,
                Trimming = StringTrimming.EllipsisCharacter
            };
            RightMidTrimFormat = new StringFormat
            {
                Alignment = StringAlignment.Far,
                LineAlignment = StringAlignment.Center,
                FormatFlags = StringFormatFlags.NoWrap,
                Trimming = StringTrimming.EllipsisCharacter
            };

            _ready = true;
        }

        public SolidBrush ResolveBrushForColor(Color c)
        {
            if (c == NetPulse7Theme.Emerald) return EmeraldBrush;
            if (c == NetPulse7Theme.Cyan) return CyanBrush;
            if (c == NetPulse7Theme.Indigo) return IndigoBrush;
            if (c == NetPulse7Theme.Amber) return AmberBrush;
            if (c == NetPulse7Theme.Rose) return RoseBrush;
            if (c == NetPulse7Theme.TextPrimary) return TextPrimaryBrush;
            if (c == NetPulse7Theme.TextMuted) return TextMutedBrush;
            return TextSecondaryBrush;
        }

        public SolidBrush ResolveGlowBrushForColor(Color c)
        {
            if (c == NetPulse7Theme.Emerald) return EmeraldGlowBrush;
            if (c == NetPulse7Theme.Cyan) return CyanGlowBrush;
            if (c == NetPulse7Theme.Amber) return AmberGlowBrush;
            if (c == NetPulse7Theme.Rose) return RoseGlowBrush;
            return null;
        }

        private static void SafeDispose(IDisposable obj)
        {
            if (obj != null)
            {
                try { obj.Dispose(); } catch { }
            }
        }

        private void DisposeInternal()
        {
            _ready = false;

            SafeDispose(TitleFont); TitleFont = null;
            SafeDispose(VersionBadgeFont); VersionBadgeFont = null;
            SafeDispose(SubtitleFont); SubtitleFont = null;
            SafeDispose(HeroTitleFont); HeroTitleFont = null;
            SafeDispose(HeroTitleCompactFont); HeroTitleCompactFont = null;
            SafeDispose(HeroPillFont); HeroPillFont = null;
            SafeDispose(HeroSubFont); HeroSubFont = null;
            SafeDispose(HeroMetaFont); HeroMetaFont = null;
            SafeDispose(TileNameFont); TileNameFont = null;
            SafeDispose(TileLatencyFont); TileLatencyFont = null;
            SafeDispose(TileSubFont); TileSubFont = null;
            SafeDispose(CtaFont); CtaFont = null;
            SafeDispose(StatusFont); StatusFont = null;
            SafeDispose(DrawerToggleFont); DrawerToggleFont = null;
            SafeDispose(MonoFont); MonoFont = null;
            SafeDispose(MonoSmallFont); MonoSmallFont = null;
            SafeDispose(MonoBadgeFont); MonoBadgeFont = null;
            SafeDispose(TableHeaderFont); TableHeaderFont = null;

            SafeDispose(CanvasBrush); CanvasBrush = null;
            SafeDispose(CardSurfaceBrush); CardSurfaceBrush = null;
            SafeDispose(CardHoverBrush); CardHoverBrush = null;
            SafeDispose(LogSurfaceBrush); LogSurfaceBrush = null;
            SafeDispose(TextPrimaryBrush); TextPrimaryBrush = null;
            SafeDispose(TextSecondaryBrush); TextSecondaryBrush = null;
            SafeDispose(TextMutedBrush); TextMutedBrush = null;
            SafeDispose(DarkInkBrush); DarkInkBrush = null;
            SafeDispose(EmeraldBrush); EmeraldBrush = null;
            SafeDispose(CyanBrush); CyanBrush = null;
            SafeDispose(IndigoBrush); IndigoBrush = null;
            SafeDispose(AmberBrush); AmberBrush = null;
            SafeDispose(RoseBrush); RoseBrush = null;
            SafeDispose(EmeraldGlowBrush); EmeraldGlowBrush = null;
            SafeDispose(CyanGlowBrush); CyanGlowBrush = null;
            SafeDispose(IndigoGlowBrush); IndigoGlowBrush = null;
            SafeDispose(AmberGlowBrush); AmberGlowBrush = null;
            SafeDispose(RoseGlowBrush); RoseGlowBrush = null;
            SafeDispose(CardSubtleBrush); CardSubtleBrush = null;
            SafeDispose(InactiveBarBrush); InactiveBarBrush = null;

            SafeDispose(CardBorderPen); CardBorderPen = null;
            SafeDispose(CardBorderHoverPen); CardBorderHoverPen = null;
            SafeDispose(DividerPen); DividerPen = null;
            SafeDispose(RowDividerPen); RowDividerPen = null;
            SafeDispose(TopSheenPen); TopSheenPen = null;

            SafeDispose(CenterFormat); CenterFormat = null;
            SafeDispose(LeftTrimFormat); LeftTrimFormat = null;
            SafeDispose(LeftMidTrimFormat); LeftMidTrimFormat = null;
            SafeDispose(RightMidTrimFormat); RightMidTrimFormat = null;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            DisposeInternal();
        }
    }

    /// <summary>
    /// Crisp DPI-aware geometric vector icons &amp; flat matte dynamic tray icon generator.
    /// Every GraphicsPath/Pen/Brush is strictly disposed.
    /// </summary>
    public static class NetPulse7Icons
    {
        public static GraphicsPath CreateRoundedPath(Rectangle r, int radius)
        {
            int w = Math.Max(2, r.Width);
            int h = Math.Max(2, r.Height);
            int d = Math.Max(2, Math.Min(Math.Max(1, radius) * 2, Math.Min(w, h)));
            GraphicsPath path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.X + w - d, r.Y, d, d, 270, 90);
            path.AddArc(r.X + w - d, r.Y + h - d, d, d, 0, 90);
            path.AddArc(r.X, r.Y + h - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public static GraphicsPath CreateRoundedPathF(RectangleF r, float radius)
        {
            float w = Math.Max(2f, r.Width);
            float h = Math.Max(2f, r.Height);
            float d = Math.Max(2f, Math.Min(Math.Max(1f, radius) * 2f, Math.Min(w, h)));
            GraphicsPath path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180f, 90f);
            path.AddArc(r.X + w - d, r.Y, d, d, 270f, 90f);
            path.AddArc(r.X + w - d, r.Y + h - d, d, d, 0f, 90f);
            path.AddArc(r.X, r.Y + h - d, d, d, 90f, 90f);
            path.CloseFigure();
            return path;
        }

        /// <summary>
        /// Generates a crisp 32x32 flat matte carbon tray/window icon:
        /// 0 = Idle, 1 = Active Emerald, 2 = VPN Sync Steel-Blue, 3 = Active Wintun Emerald.
        /// </summary>
        public static Icon CreatePulseStatusIcon(int visualState)
        {
            IntPtr hIcon = IntPtr.Zero;
            using (Bitmap bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                Color borderColor;
                Color waveColor;
                if (visualState == 1 || visualState == 3)
                {
                    borderColor = NetPulse7Theme.Emerald;
                    waveColor = NetPulse7Theme.Emerald;
                }
                else if (visualState == 2)
                {
                    borderColor = NetPulse7Theme.Cyan;
                    waveColor = NetPulse7Theme.Cyan;
                }
                else
                {
                    borderColor = NetPulse7Theme.CardBorderHover;
                    waveColor = NetPulse7Theme.TextSecondary;
                }

                Rectangle box = new Rectangle(2, 2, 28, 28);
                using (GraphicsPath path = CreateRoundedPath(box, 6))
                using (SolidBrush bg = new SolidBrush(NetPulse7Theme.CardTop))
                using (Pen border = new Pen(borderColor, 1.8f))
                using (Pen wavePen = new Pen(waveColor, 2.3f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(border, path);
                    wavePen.StartCap = LineCap.Round;
                    wavePen.EndCap = LineCap.Round;
                    wavePen.LineJoin = LineJoin.Round;
                    g.DrawLines(wavePen, new PointF[]
                    {
                        new PointF(6.5f, 17.0f),
                        new PointF(10.8f, 17.0f),
                        new PointF(13.8f, 9.0f),
                        new PointF(18.0f, 23.0f),
                        new PointF(21.2f, 15.0f),
                        new PointF(25.5f, 15.0f)
                    });
                }

                hIcon = bmp.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    NetPulse7Dwm.SafeDestroyIcon(hIcon);
                }
            }
        }

        public static void DrawPulseWave(Graphics g, RectangleF bounds, Color color, float strokeWidth)
        {
            if (g == null || bounds.Width <= 2f || bounds.Height <= 2f) return;
            using (Pen pen = new Pen(color, strokeWidth))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                float x = bounds.X;
                float y = bounds.Y;
                float w = bounds.Width;
                float h = bounds.Height;
                g.DrawLines(pen, new PointF[]
                {
                    new PointF(x + w * 0.08f, y + h * 0.54f),
                    new PointF(x + w * 0.28f, y + h * 0.54f),
                    new PointF(x + w * 0.42f, y + h * 0.20f),
                    new PointF(x + w * 0.58f, y + h * 0.82f),
                    new PointF(x + w * 0.72f, y + h * 0.45f),
                    new PointF(x + w * 0.92f, y + h * 0.45f)
                });
            }
        }

        public static void DrawTelegramPlane(Graphics g, float x, float cy, float scale, Color fillColor, Color creaseColor)
        {
            if (g == null) return;
            PointF[] plane = new PointF[]
            {
                new PointF(x, cy + 0.2f * scale),
                new PointF(x + 12.8f * scale, cy - 5.2f * scale),
                new PointF(x + 10.4f * scale, cy + 5.2f * scale),
                new PointF(x + 5.4f * scale, cy + 1.9f * scale)
            };
            using (SolidBrush br = new SolidBrush(fillColor))
            using (Pen crease = new Pen(creaseColor, Math.Max(1.0f, 1.0f * scale)))
            {
                g.FillPolygon(br, plane);
                g.DrawLine(crease,
                    x + 5.4f * scale, cy + 1.9f * scale,
                    x + 10.6f * scale, cy - 3.0f * scale);
            }
        }

        public static void DrawServiceGlyph(Graphics g, TelemetryTileKind kind, RectangleF r, Color accent, float scale)
        {
            if (g == null || r.Width <= 2f || r.Height <= 2f) return;
            float cx = r.X + r.Width * 0.5f;
            float cy = r.Y + r.Height * 0.5f;

            if (kind == TelemetryTileKind.YouTube)
            {
                RectangleF box = new RectangleF(r.X + 0.6f * scale, r.Y + 2.0f * scale, r.Width - 1.2f * scale, r.Height - 4.0f * scale);
                using (GraphicsPath bp = CreateRoundedPathF(box, 2.5f * scale))
                using (Pen pen = new Pen(accent, 1.25f * scale))
                using (SolidBrush br = new SolidBrush(accent))
                {
                    g.DrawPath(pen, bp);
                    PointF[] tri = new PointF[]
                    {
                        new PointF(cx - 1.6f * scale, cy - 2.2f * scale),
                        new PointF(cx - 1.6f * scale, cy + 2.2f * scale),
                        new PointF(cx + 2.5f * scale, cy)
                    };
                    g.FillPolygon(br, tri);
                }
                return;
            }

            if (kind == TelemetryTileKind.Shorts)
            {
                using (Pen pen = new Pen(accent, 1.25f * scale))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    pen.LineJoin = LineJoin.Round;
                    PointF[] bolt = new PointF[]
                    {
                        new PointF(cx + 1.2f * scale, r.Y + 1.4f * scale),
                        new PointF(cx - 3.2f * scale, cy + 0.4f * scale),
                        new PointF(cx + 0.2f * scale, cy + 0.4f * scale),
                        new PointF(cx - 1.2f * scale, r.Bottom - 1.4f * scale),
                        new PointF(cx + 3.2f * scale, cy - 0.6f * scale),
                        new PointF(cx - 0.2f * scale, cy - 0.6f * scale)
                    };
                    g.DrawPolygon(pen, bolt);
                }
                return;
            }

            if (kind == TelemetryTileKind.SoundCloud)
            {
                // Crisp geometric waveform bars + arc (SoundCloud acoustic bars)
                using (Pen pen = new Pen(accent, 1.35f * scale))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    float baseY = r.Bottom - 2.4f * scale;
                    g.DrawLine(pen, r.X + 1.6f * scale, baseY - 2.4f * scale, r.X + 1.6f * scale, baseY);
                    g.DrawLine(pen, r.X + 4.3f * scale, baseY - 5.2f * scale, r.X + 4.3f * scale, baseY);
                    g.DrawLine(pen, r.X + 7.0f * scale, baseY - 7.8f * scale, r.X + 7.0f * scale, baseY);
                    g.DrawLine(pen, r.X + 9.7f * scale, baseY - 6.0f * scale, r.X + 9.7f * scale, baseY);
                    g.DrawLine(pen, r.X + 12.4f * scale, baseY - 3.6f * scale, r.X + 12.4f * scale, baseY);
                }
                return;
            }

            if (kind == TelemetryTileKind.DiscordVoice)
            {
                using (Pen pen = new Pen(accent, 1.3f * scale))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    float rad = r.Width * 0.35f;
                    g.DrawArc(pen, cx - rad, cy - rad, rad * 2f, rad * 2f, 185f, 170f);
                    g.DrawLine(pen, cx - rad, cy + 0.2f * scale, cx - rad, cy + 3.0f * scale);
                    g.DrawLine(pen, cx + rad, cy + 0.2f * scale, cx + rad, cy + 3.0f * scale);
                    g.DrawLine(pen, cx, cy - 1.0f * scale, cx, cy + 3.5f * scale);
                    g.DrawLine(pen, cx - 2.1f * scale, cy + 0.5f * scale, cx - 2.1f * scale, cy + 2.3f * scale);
                    g.DrawLine(pen, cx + 2.1f * scale, cy + 0.5f * scale, cx + 2.1f * scale, cy + 2.3f * scale);
                }
                return;
            }

            if (kind == TelemetryTileKind.Telegram)
            {
                DrawTelegramPlane(g, r.X + 0.6f * scale, cy, 0.84f * scale, accent, NetPulse7Theme.CardTop);
                return;
            }

            // GamesAntiCheat: crisp minimalist Shield + Check
            using (Pen pen = new Pen(accent, 1.3f * scale))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                PointF[] shield = new PointF[]
                {
                    new PointF(cx, r.Y + 1.0f * scale),
                    new PointF(r.Right - 1.8f * scale, r.Y + 3.1f * scale),
                    new PointF(r.Right - 2.3f * scale, cy + 1.6f * scale),
                    new PointF(cx, r.Bottom - 1.0f * scale),
                    new PointF(r.X + 2.3f * scale, cy + 1.6f * scale),
                    new PointF(r.X + 1.8f * scale, r.Y + 3.1f * scale)
                };
                g.DrawPolygon(pen, shield);
                g.DrawLines(pen, new PointF[]
                {
                    new PointF(cx - 2.0f * scale, cy + 0.3f * scale),
                    new PointF(cx - 0.4f * scale, cy + 1.9f * scale),
                    new PointF(cx + 2.4f * scale, cy - 1.5f * scale)
                });
            }
        }

        public static void DrawButtonGlyph(Graphics g, PillGlyphKind kind, float cx, float cy, Color color, float scale)
        {
            if (g == null || kind == PillGlyphKind.None) return;
            if (kind == PillGlyphKind.Telegram)
            {
                DrawTelegramPlane(g, cx - 5.6f * scale, cy, 0.78f * scale, color, NetPulse7Theme.CardTop);
                return;
            }

            using (Pen pen = new Pen(color, 1.35f * scale))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;

                if (kind == PillGlyphKind.Probe)
                {
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx - 5.0f * scale, cy + 0.6f * scale),
                        new PointF(cx - 2.2f * scale, cy + 0.6f * scale),
                        new PointF(cx - 0.5f * scale, cy - 3.6f * scale),
                        new PointF(cx + 1.4f * scale, cy + 3.4f * scale),
                        new PointF(cx + 3.1f * scale, cy - 0.6f * scale),
                        new PointF(cx + 5.0f * scale, cy - 0.6f * scale)
                    });
                }
                else if (kind == PillGlyphKind.Refresh)
                {
                    float r = 4.2f * scale;
                    g.DrawArc(pen, cx - r, cy - r, r * 2f, r * 2f, -45f, 285f);
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx + 1.5f * scale, cy - 4.7f * scale),
                        new PointF(cx + 4.4f * scale, cy - 3.5f * scale),
                        new PointF(cx + 3.1f * scale, cy - 0.7f * scale)
                    });
                }
                else if (kind == PillGlyphKind.Copy)
                {
                    float s = 3.9f * scale;
                    g.DrawRectangle(pen, cx - s, cy - s + 1.3f * scale, s * 1.45f, s * 1.65f);
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx - s + 2.0f * scale, cy - s + 1.3f * scale),
                        new PointF(cx - s + 2.0f * scale, cy - s - 0.6f * scale),
                        new PointF(cx + s, cy - s - 0.6f * scale),
                        new PointF(cx + s, cy + s - 0.4f * scale),
                        new PointF(cx + s - 1.6f * scale, cy + s - 0.4f * scale)
                    });
                }
            }
        }

        public static void DrawSlidersGlyph(Graphics g, float cx, float cy, Color color, float scale)
        {
            if (g == null) return;
            using (Pen pen = new Pen(color, 1.3f * scale))
            using (SolidBrush br = new SolidBrush(color))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                float hw = 4.8f * scale;
                float y1 = cy - 2.4f * scale;
                float y2 = cy + 2.4f * scale;
                g.DrawLine(pen, cx - hw, y1, cx + hw, y1);
                g.DrawLine(pen, cx - hw, y2, cx + hw, y2);
                float d = 3.0f * scale;
                g.FillEllipse(br, cx - 2.3f * scale - d * 0.5f, y1 - d * 0.5f, d, d);
                g.FillEllipse(br, cx + 2.2f * scale - d * 0.5f, y2 - d * 0.5f, d, d);
            }
        }
    }

    /// <summary>
    /// Flat Swiss / Linear-inspired GDI+ Renderer for NetPulse V2 main canvas components.
    /// Zero gradients, zero glass sheen, zero glow halos. Strictly 0x0 bounds-safe.
    /// </summary>
    public static class NetPulse7Renderer
    {
        public static void FillRoundedSolid(Graphics g, Rectangle r, int radius, Color fill, Color border, float borderWidth)
        {
            if (g == null || r.Width <= 1 || r.Height <= 1) return;
            using (GraphicsPath path = NetPulse7Icons.CreateRoundedPath(r, radius))
            using (SolidBrush brush = new SolidBrush(fill))
            {
                g.FillPath(brush, path);
                if (border.A > 0 && borderWidth > 0f)
                {
                    using (Pen pen = new Pen(border, borderWidth))
                    {
                        g.DrawPath(pen, path);
                    }
                }
            }
        }

        /// <summary>
        /// Retained for API compatibility; renders flat matte surface with crisp 1px border (zero gradient/sheen).
        /// </summary>
        public static void FillRoundedGradient(
            Graphics g,
            Rectangle r,
            int radius,
            Color topColor,
            Color bottomColor,
            Color borderColor,
            float borderWidth,
            bool drawTopSheen,
            Pen sheenPen)
        {
            FillRoundedSolid(g, r, radius, topColor, borderColor, borderWidth);
        }

        public static void DrawObsidianCanvas(
            Graphics g,
            Rectangle clientRect,
            PowerHeroVisualState heroState,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || clientRect.Width <= 1 || clientRect.Height <= 1) return;
            g.FillRectangle(res.CanvasBrush, clientRect);
        }

        public static void DrawHeader(
            Graphics g,
            int clientWidth,
            string productName,
            string shortVersion,
            PowerHeroVisualState heroState,
            bool isAdmin,
            bool elevateHovered,
            Rectangle elevateBounds,
            string statusPillText,
            NetPulse7ResourceCache res)
        {
            DrawHeader(
                g,
                clientWidth,
                productName,
                shortVersion,
                heroState,
                isAdmin,
                elevateHovered,
                elevateBounds,
                false,
                false,
                Rectangle.Empty,
                statusPillText,
                res);
        }

        public static void DrawHeader(
            Graphics g,
            int clientWidth,
            string productName,
            string shortVersion,
            PowerHeroVisualState heroState,
            bool isAdmin,
            bool elevateHovered,
            Rectangle elevateBounds,
            bool refreshVisible,
            bool refreshHovered,
            Rectangle refreshBounds,
            string statusPillText,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || clientWidth <= res.S(120)) return;

            int margin = res.S(16);
            int headerH = res.S(52);
            bool activeWintun = (heroState == PowerHeroVisualState.ActiveKernel || heroState == PowerHeroVisualState.ActiveGameWintun);
            bool activeVpn = (heroState == PowerHeroVisualState.ActiveVpnSync);
            bool activeAmber = (heroState == PowerHeroVisualState.ActiveFallbackProxy || heroState == PowerHeroVisualState.Busy);

            Color waveColor = activeWintun
                ? NetPulse7Theme.Emerald
                : (activeVpn
                    ? NetPulse7Theme.Cyan
                    : (activeAmber ? NetPulse7Theme.Amber : NetPulse7Theme.TextSecondary));

            // 1px bottom structural hairline separating header from workspace
            g.DrawLine(res.DividerPen, 0, headerH - 1, clientWidth, headerH - 1);

            // Geometric flat pulse emblem (24x24)
            int logoSz = res.S(24);
            Rectangle logoRect = new Rectangle(margin, (headerH - logoSz) / 2, logoSz, logoSz);
            FillRoundedSolid(g, logoRect, res.S(5), NetPulse7Theme.CardTop, NetPulse7Theme.CardBorder, res.SF(1.0f));
            NetPulse7Icons.DrawPulseWave(
                g,
                new RectangleF(logoRect.X + res.SF(3.0f), logoRect.Y + res.SF(3.0f), logoRect.Width - res.SF(6.0f), logoRect.Height - res.SF(6.0f)),
                waveColor,
                res.SF(1.75f));

            // Brand wordmark + crisp monospace version tag
            string title = string.IsNullOrEmpty(productName) ? "NetPulse" : productName;
            string rawVer = string.IsNullOrEmpty(shortVersion) ? "2.0" : shortVersion;
            string ver = rawVer.StartsWith("v", StringComparison.OrdinalIgnoreCase) ? rawVer : ("v" + rawVer);

            int textX = logoRect.Right + res.S(9);
            SizeF titleSz = g.MeasureString(title, res.TitleFont);
            int titleW = (int)Math.Ceiling(titleSz.Width);
            g.DrawString(title, res.TitleFont, res.TextPrimaryBrush,
                new RectangleF(textX, 0, titleW + res.S(4), headerH), res.LeftMidTrimFormat);

            SizeF verSz = g.MeasureString(ver, res.VersionBadgeFont);
            int verW = Math.Max(res.S(34), (int)Math.Ceiling(verSz.Width) + res.S(10));
            int verH = res.S(18);
            Rectangle verPill = new Rectangle(textX + titleW + res.S(4), (headerH - verH) / 2, verW, verH);
            FillRoundedSolid(g, verPill, res.S(4), NetPulse7Theme.CardTop, NetPulse7Theme.CardBorder, res.SF(1.0f));
            g.DrawString(ver, res.VersionBadgeFont, res.TextMutedBrush, verPill, res.CenterFormat);

            // Right-aligned compact status badge (WINTUN / VPN SYNC / ВЫКЛ / ПРОКСИ)
            string cleanPill = string.IsNullOrEmpty(statusPillText) ? "ВЫКЛ" : statusPillText;
            SizeF pillSz = g.MeasureString(cleanPill, res.MonoBadgeFont);
            int dotSz = res.S(6);
            int pillW = Math.Max(res.S(76), (int)Math.Ceiling(pillSz.Width) + dotSz + res.S(22));
            int pillH = res.S(22);
            Rectangle statusPill = new Rectangle(clientWidth - margin - pillW, (headerH - pillH) / 2, pillW, pillH);

            Color pillFill;
            Color pillBorder;
            Color dotColor;
            Brush pillTextBrush;

            if (activeWintun)
            {
                pillFill = NetPulse7Theme.EmeraldDeep;
                pillBorder = NetPulse7Theme.EmeraldBorder;
                dotColor = NetPulse7Theme.Emerald;
                pillTextBrush = res.EmeraldBrush;
            }
            else if (activeVpn)
            {
                pillFill = NetPulse7Theme.CyanDeep;
                pillBorder = NetPulse7Theme.CyanBorder;
                dotColor = NetPulse7Theme.Cyan;
                pillTextBrush = res.CyanBrush;
            }
            else if (activeAmber)
            {
                pillFill = NetPulse7Theme.AmberDeep;
                pillBorder = NetPulse7Theme.AmberBorder;
                dotColor = NetPulse7Theme.Amber;
                pillTextBrush = res.AmberBrush;
            }
            else
            {
                pillFill = NetPulse7Theme.CardTop;
                pillBorder = NetPulse7Theme.CardBorder;
                dotColor = NetPulse7Theme.TextMuted;
                pillTextBrush = res.TextSecondaryBrush;
            }

            FillRoundedSolid(g, statusPill, res.S(4), pillFill, pillBorder, res.SF(1.0f));
            float pillDotX = statusPill.X + res.S(9);
            float pillDotY = statusPill.Y + (statusPill.Height - dotSz) * 0.5f;
            g.FillEllipse(res.ResolveBrushForColor(dotColor), pillDotX, pillDotY, dotSz, dotSz);
            g.DrawString(
                cleanPill,
                res.MonoBadgeFont,
                pillTextBrush,
                new RectangleF(pillDotX + dotSz + res.S(5), statusPill.Y, Math.Max(res.S(20), statusPill.Right - (pillDotX + dotSz + res.S(8))), statusPill.Height),
                res.LeftMidTrimFormat);

            // Admin elevation pill (non-admin) OR subtle header Refresh button (admin)
            if (!isAdmin && elevateBounds.Width > 2 && elevateBounds.Height > 2)
            {
                int elevRight = Math.Min(elevateBounds.Right, statusPill.Left - res.S(6));
                Rectangle elevRect = new Rectangle(elevRight - elevateBounds.Width, elevateBounds.Y, elevateBounds.Width, elevateBounds.Height);
                Color elevFill = elevateHovered ? Color.FromArgb(46, 35, 14) : NetPulse7Theme.AmberDeep;
                Color elevBorder = elevateHovered ? NetPulse7Theme.Amber : NetPulse7Theme.AmberBorder;
                FillRoundedSolid(g, elevRect, res.S(4), elevFill, elevBorder, res.SF(1.0f));
                g.DrawString("Админ", res.MonoBadgeFont, res.AmberBrush, elevRect, res.CenterFormat);
            }
            else if (isAdmin && refreshVisible && refreshBounds.Width > 2 && refreshBounds.Height > 2)
            {
                int rfRight = Math.Min(refreshBounds.Right, statusPill.Left - res.S(6));
                Rectangle rfRect = new Rectangle(rfRight - refreshBounds.Width, refreshBounds.Y, refreshBounds.Width, refreshBounds.Height);
                Color rfFill = refreshHovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
                Color rfBorder = refreshHovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
                FillRoundedSolid(g, rfRect, res.S(4), rfFill, rfBorder, res.SF(1.0f));
                g.DrawString(
                    "Обновить",
                    res.HeroMetaFont,
                    refreshHovered ? res.TextPrimaryBrush : res.TextSecondaryBrush,
                    rfRect,
                    res.CenterFormat);
            }
        }

        /// <summary>
        /// Draws the flat horizontal Primary Control Strip: crisp 8px status dot + bold headline +
        /// concise 1-line technical subtitle on left; flat monochrome rectangular Power Button on right.
        /// </summary>
        public static void DrawHeroPowerCard(
            Graphics g,
            Rectangle bounds,
            PowerHeroRenderModel model,
            NetPulse7ResourceCache res)
        {
            if (g == null || model == null || res == null || !res.IsReady || bounds.Width <= 4 || bounds.Height <= 4) return;

            bool hover = model.IsHovered;
            bool busy = (model.State == PowerHeroVisualState.Busy);
            bool vpnSync = (model.State == PowerHeroVisualState.ActiveVpnSync);
            bool activeWintun = (model.State == PowerHeroVisualState.ActiveGameWintun || model.State == PowerHeroVisualState.ActiveKernel);
            bool fallbackProxy = (model.State == PowerHeroVisualState.ActiveFallbackProxy);
            bool isOn = (model.State != PowerHeroVisualState.Off && !busy);

            // Flat structural card surface (#141416) with crisp 1px border (#27272A)
            Color cardBorder = hover ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            FillRoundedSolid(g, bounds, res.S(8), NetPulse7Theme.CardTop, cardBorder, res.SF(1.0f));

            // Right-side flat rectangular monochrome Power Button (rounded 6px)
            int btnW = res.S(108);
            int btnH = res.S(34);
            int padX = res.S(16);
            int btnY = bounds.Y + (bounds.Height - btnH) / 2 + (model.IsPressed ? 1 : 0);
            Rectangle btnRect = new Rectangle(bounds.Right - padX - btnW, btnY, btnW, btnH);

            string btnLabel = !string.IsNullOrEmpty(model.PowerButtonText)
                ? model.PowerButtonText
                : (busy ? "Подождите" : (isOn ? "Выключить" : "Включить"));

            if (busy)
            {
                int dots = ((int)Math.Floor(model.PulsePhase * 3.0f)) % 3 + 1;
                string suffix = dots == 1 ? "." : (dots == 2 ? ".." : "...");
                FillRoundedSolid(g, btnRect, res.S(6), NetPulse7Theme.CardHoverTop, NetPulse7Theme.CardBorder, res.SF(1.0f));
                g.DrawString(btnLabel + suffix, res.CtaFont, res.TextSecondaryBrush, btnRect, res.CenterFormat);
            }
            else if (isOn)
            {
                // Active state -> neutral dark outlined "Выключить" button
                Color bFill = model.IsPressed
                    ? NetPulse7Theme.CardTop
                    : (hover ? Color.FromArgb(36, 36, 42) : NetPulse7Theme.CardHoverTop);
                Color bBorder = hover ? Color.FromArgb(82, 82, 91) : NetPulse7Theme.CardBorderHover;
                FillRoundedSolid(g, btnRect, res.S(6), bFill, bBorder, res.SF(1.0f));
                g.DrawString(btnLabel, res.CtaFont, res.TextPrimaryBrush, btnRect, res.CenterFormat);
            }
            else
            {
                // Off state -> solid high-contrast monochrome white #F4F4F5 with #0D0D0F ink
                Color bFill = model.IsPressed
                    ? Color.FromArgb(212, 212, 216)
                    : (hover ? Color.FromArgb(255, 255, 255) : NetPulse7Theme.TextPrimary);
                FillRoundedSolid(g, btnRect, res.S(6), bFill, bFill, res.SF(1.0f));
                g.DrawString(btnLabel, res.CtaFont, res.DarkInkBrush, btnRect, res.CenterFormat);
            }

            // Left status block: 8px live dot + headline + 1-line technical subtitle
            int leftX = bounds.X + padX;
            int textAvailW = Math.Max(res.S(110), btnRect.Left - leftX - res.S(14));

            Color dotColor = activeWintun
                ? NetPulse7Theme.Emerald
                : (vpnSync
                    ? NetPulse7Theme.Cyan
                    : ((busy || fallbackProxy) ? NetPulse7Theme.Amber : NetPulse7Theme.TextMuted));

            int headlineY = bounds.Y + res.S(15);
            int headlineH = res.S(22);
            int dotSz = res.S(8);
            float dotX = leftX + res.S(2);
            float dotY = headlineY + (headlineH - dotSz) * 0.5f;

            // Subtle flat backing tint ring ONLY for live active states (zero neon blur!)
            if (activeWintun || vpnSync || fallbackProxy || busy)
            {
                SolidBrush tint = res.ResolveGlowBrushForColor(dotColor);
                if (tint != null)
                {
                    float ringPad = res.SF(3.0f);
                    g.FillEllipse(tint, dotX - ringPad, dotY - ringPad, dotSz + ringPad * 2f, dotSz + ringPad * 2f);
                }
            }
            g.FillEllipse(res.ResolveBrushForColor(dotColor), dotX, dotY, dotSz, dotSz);

            int titleX = leftX + res.S(18);
            int titleW = Math.Max(res.S(90), btnRect.Left - titleX - res.S(12));
            string mainTitle = string.IsNullOrEmpty(model.MainTitle) ? "Защита выключена" : model.MainTitle;
            Font titleFont = (g.MeasureString(mainTitle, res.HeroTitleFont).Width <= titleW)
                ? res.HeroTitleFont
                : res.HeroTitleCompactFont;
            g.DrawString(mainTitle, titleFont, res.TextPrimaryBrush,
                new RectangleF(titleX, headlineY, titleW, headlineH), res.LeftMidTrimFormat);

            string subLine = model.SubLine ?? "";
            Font subFont = (g.MeasureString(subLine, res.HeroSubFont).Width <= textAvailW)
                ? res.HeroSubFont
                : res.HeroMetaFont;
            g.DrawString(subLine, subFont, res.TextSecondaryBrush,
                new RectangleF(leftX, bounds.Y + res.S(42), textAvailW, res.S(18)), res.LeftMidTrimFormat);
        }

        /// <summary>
        /// Backwards-compatible 5-service entry point forwarding to the flat Swiss Service Health Table.
        /// </summary>
        public static void DrawTelemetryGrid(
            Graphics g,
            Rectangle gridBounds,
            TelemetryTileData yt,
            TelemetryTileData shorts,
            TelemetryTileData discordVoice,
            TelemetryTileData telegram,
            TelemetryTileData gamesStrip,
            bool isHovered,
            NetPulse7ResourceCache res)
        {
            DrawServiceHealthTable(
                g,
                gridBounds,
                new TelemetryTileData[] { yt, shorts, discordVoice, telegram, gamesStrip },
                -1,
                isHovered,
                res);
        }

        public static int HitTestServiceTableRow(Rectangle tableBounds, Point pt, int rowCount, NetPulse7ResourceCache res)
        {
            if (res == null || !res.IsReady || rowCount <= 0 || !tableBounds.Contains(pt)) return -1;
            int headerH = res.S(28);
            if (pt.Y < tableBounds.Y + headerH) return -1;
            int bodyH = Math.Max(1, tableBounds.Height - headerH);
            int rowH = Math.Max(1, bodyH / rowCount);
            int idx = (pt.Y - (tableBounds.Y + headerH)) / rowH;
            if (idx < 0) return -1;
            if (idx >= rowCount) return rowCount - 1;
            return idx;
        }

        /// <summary>
        /// Draws the unified flat Service Health Table (#141416 container, 1px horizontal row dividers,
        /// crisp column rhythm: glyph + Name/Subtitle left, inline sparkline + 4-bar meter + dot + tabular monospace RTT right).
        /// </summary>
        public static void DrawServiceHealthTable(
            Graphics g,
            Rectangle tableBounds,
            TelemetryTileData[] rows,
            int hoveredRowIndex,
            bool tableHovered,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || rows == null || rows.Length == 0 ||
                tableBounds.Width <= 20 || tableBounds.Height <= 40)
            {
                return;
            }

            int radius = res.S(8);
            int headerH = res.S(28);
            int bodyH = Math.Max(res.S(40), tableBounds.Height - headerH);
            int rowCount = rows.Length;
            int baseRowH = bodyH / rowCount;

            // Clip inner row fills cleanly inside the flat rounded container
            using (GraphicsPath containerPath = NetPulse7Icons.CreateRoundedPath(tableBounds, radius))
            {
                g.FillPath(res.CardSurfaceBrush, containerPath);

                GraphicsState saved = g.Save();
                try
                {
                    g.SetClip(containerPath, CombineMode.Intersect);

                    // Subtle uppercase table column header
                    int padL = res.S(12);
                    int padR = res.S(14);
                    Rectangle hdrRect = new Rectangle(tableBounds.X, tableBounds.Y, tableBounds.Width, headerH);
                    g.DrawString("СЕРВИСЫ", res.TableHeaderFont, res.TextMutedBrush,
                        new RectangleF(hdrRect.X + padL, hdrRect.Y, res.S(140), headerH), res.LeftMidTrimFormat);
                    g.DrawString("ОТКЛИК", res.TableHeaderFont, res.TextMutedBrush,
                        new RectangleF(hdrRect.Right - padR - res.S(100), hdrRect.Y, res.S(100), headerH), res.RightMidTrimFormat);
                    g.DrawLine(res.DividerPen, tableBounds.X, tableBounds.Y + headerH - 1, tableBounds.Right, tableBounds.Y + headerH - 1);

                    // Rows
                    int curY = tableBounds.Y + headerH;
                    for (int i = 0; i < rowCount; i++)
                    {
                        int rh = (i == rowCount - 1) ? Math.Max(res.S(24), tableBounds.Bottom - curY) : baseRowH;
                        Rectangle rowRect = new Rectangle(tableBounds.X, curY, tableBounds.Width, rh);
                        bool rowHovered = (hoveredRowIndex == i);

                        if (rowHovered)
                        {
                            g.FillRectangle(res.CardHoverBrush, rowRect);
                        }

                        if (i > 0)
                        {
                            g.DrawLine(res.RowDividerPen, tableBounds.X + 1, curY, tableBounds.Right - 1, curY);
                        }

                        DrawServiceTableRow(g, rowRect, rows[i], rowHovered, res);
                        curY += rh;
                    }
                }
                finally
                {
                    g.Restore(saved);
                }

                // Crisp 1px outer structural border
                Pen borderPen = tableHovered ? res.CardBorderHoverPen : res.CardBorderPen;
                g.DrawPath(borderPen, containerPath);
            }
        }

        private static void DrawServiceTableRow(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            bool hovered,
            NetPulse7ResourceCache res)
        {
            if (data == null || r.Width <= 20 || r.Height <= 10) return;

            int padL = res.S(12);
            int padR = res.S(14);
            Color qualityColor = NetPulse7Theme.GetLatencyQualityColor(data.LatencyMs, data.Health);

            // Right-side fixed architectural column grid:
            // [sparkline 40px] [gap 8px] [4-bars 18px] [gap 9px] [dot 6px] [gap 5px] [mono RTT 60px]
            int rttW = res.S(60);
            int dotSz = res.S(6);
            int dotGap = res.S(5);
            int barsW = res.S(18);
            int barsGap = res.S(9);
            int sparkW = res.S(40);
            int sparkGap = res.S(8);

            int rttX = r.Right - padR - rttW;
            int dotX = rttX - dotGap - dotSz;
            int barsX = dotX - barsGap - barsW;
            int sparkX = barsX - sparkGap - sparkW;

            // Left service icon (subtle zinc monochrome; never neon soup)
            float iconSz = res.SF(14f);
            RectangleF iconRect = new RectangleF(r.X + padL, r.Y + (r.Height - iconSz) * 0.5f, iconSz, iconSz);
            Color glyphColor = hovered
                ? NetPulse7Theme.TextPrimary
                : (data.Health == TelemetryTileHealth.Down ? NetPulse7Theme.SoftRose : NetPulse7Theme.TextSecondary);
            NetPulse7Icons.DrawServiceGlyph(g, data.Kind, iconRect, glyphColor, res.Scale);

            // Left Name + Subtitle
            int nameX = r.X + padL + res.S(22);
            int nameW = Math.Max(res.S(80), sparkX - nameX - res.S(8));
            int topY = r.Y + Math.Max(res.S(4), (r.Height - res.S(31)) / 2);

            g.DrawString(
                data.Title ?? "",
                res.TileNameFont,
                res.TextPrimaryBrush,
                new RectangleF(nameX, topY, nameW, res.S(16)),
                res.LeftMidTrimFormat);

            g.DrawString(
                data.SubText ?? "",
                res.TileSubFont,
                res.TextMutedBrush,
                new RectangleF(nameX, topY + res.S(16), nameW, res.S(15)),
                res.LeftMidTrimFormat);

            // Inline sparkline (crisp flat 1.25px stroke, zero gradient area fill)
            int vizH = res.S(12);
            int vizY = r.Y + (r.Height - vizH) / 2;
            Rectangle sparkRect = new Rectangle(sparkX, vizY, sparkW, vizH);
            DrawInlineSparkline(g, sparkRect, data, qualityColor, res.Scale);

            // 4-bar latency quality meter
            Rectangle barsRect = new Rectangle(barsX, vizY, barsW, vizH);
            DrawFourBarMeter(g, barsRect, data, qualityColor, res);

            // Crisp 6px status dot (zero neon halo)
            float dotY = r.Y + (r.Height - dotSz) * 0.5f;
            g.FillEllipse(res.ResolveBrushForColor(qualityColor), dotX, dotY, dotSz, dotSz);

            // Tabular monospace RTT / status text
            string statusStr = string.IsNullOrEmpty(data.StatusText) ? "Ожидание" : data.StatusText;
            Brush statusBrush = (data.Health == TelemetryTileHealth.Unknown)
                ? res.TextMutedBrush
                : (data.Health == TelemetryTileHealth.Healthy
                    ? res.TextPrimaryBrush
                    : res.ResolveBrushForColor(qualityColor));
            g.DrawString(
                statusStr,
                res.TileLatencyFont,
                statusBrush,
                new RectangleF(rttX, r.Y, rttW, r.Height),
                res.RightMidTrimFormat);
        }

        private static void DrawInlineSparkline(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            Color qualityColor,
            float scale)
        {
            if (r.Width <= 8 || r.Height <= 4) return;
            if (data.SampleCount < 2 || data.Health == TelemetryTileHealth.Unknown || data.Health == TelemetryTileHealth.Down)
                return;

            int[] samples = new int[TelemetryTileData.MaxSparklineSamples];
            int n = data.CopyRecentSamples(samples);
            if (n < 2) return;

            int minV = samples[0];
            int maxV = samples[0];
            for (int i = 1; i < n; i++)
            {
                if (samples[i] < minV) minV = samples[i];
                if (samples[i] > maxV) maxV = samples[i];
            }
            int span = Math.Max(25, maxV - minV);
            PointF[] pts = new PointF[n];
            for (int i = 0; i < n; i++)
            {
                float t = (float)i / (n - 1);
                float norm = (samples[i] - minV) / (float)span;
                float py = r.Bottom - 1.5f - (1.0f - norm * 0.75f) * (r.Height - 3f);
                pts[i] = new PointF(r.X + t * (r.Width - 2f) + 1f, py);
            }

            using (Pen linePen = new Pen(Color.FromArgb(190, qualityColor.R, qualityColor.G, qualityColor.B), Math.Max(1.1f, 1.25f * scale)))
            {
                linePen.StartCap = LineCap.Round;
                linePen.EndCap = LineCap.Round;
                linePen.LineJoin = LineJoin.Round;
                g.DrawLines(linePen, pts);
            }
        }

        private static void DrawFourBarMeter(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            Color qualityColor,
            NetPulse7ResourceCache res)
        {
            if (r.Width <= 6 || r.Height <= 4) return;
            int bars = 4;
            int activeBars = NetPulse7Theme.GetLatencyQualityBars(data.LatencyMs, data.Health);
            int barGap = Math.Max(1, res.S(2));
            int barW = Math.Max(2, (r.Width - barGap * (bars - 1)) / bars);
            int totalW = barW * bars + barGap * (bars - 1);
            int startX = r.Right - totalW;

            Brush activeBr = res.ResolveBrushForColor(qualityColor);
            for (int i = 0; i < bars; i++)
            {
                float frac = 0.34f + (i * 0.22f);
                int bh = Math.Max(3, (int)Math.Round(r.Height * frac));
                int bx = startX + i * (barW + barGap);
                int by = r.Bottom - bh;
                g.FillRectangle(i < activeBars ? activeBr : res.InactiveBarBrush, bx, by, barW, bh);
            }
        }

        /// <summary>
        /// Computes the exact available pixel width for the Games/Anti-Cheat row title and subtitle
        /// given the table bounds and right-aligned status badge text.
        /// </summary>
        public static int ComputeGamesStripAvailableTitleWidth(
            Graphics g,
            Rectangle stripBounds,
            string badgeText,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || stripBounds.Width <= 10) return 0;
            int padL = res.S(12);
            int padR = res.S(14);
            string effectiveBadge = badgeText ?? "0 мс";
            SizeF badgeSz = g.MeasureString(effectiveBadge, res.HeroPillFont);
            int badgeW = Math.Min(stripBounds.Width / 2 + res.S(20), (int)Math.Ceiling(badgeSz.Width) + res.S(16));
            int badgeLeft = stripBounds.Right - padR - badgeW;
            int titleX = stripBounds.X + padL + res.S(22);
            return Math.Max(res.S(60), badgeLeft - titleX - res.S(8));
        }

        public static void DrawTelegramCtaButton(
            Graphics g,
            Rectangle bounds,
            bool hovered,
            string rightHint,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || bounds.Width <= 4 || bounds.Height <= 4) return;

            Color fill = hovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
            Color border = hovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            FillRoundedSolid(g, bounds, res.S(6), fill, border, res.SF(1.0f));

            float cy = bounds.Y + bounds.Height * 0.5f;
            int padL = res.S(12);
            int padR = res.S(10);

            bool showHint = !string.IsNullOrEmpty(rightHint) && bounds.Width >= res.S(210);
            int hintW = 0;
            if (showHint)
            {
                SizeF hSz = g.MeasureString(rightHint, res.MonoSmallFont);
                hintW = (int)Math.Ceiling(hSz.Width) + res.S(10);
                Rectangle hintRect = new Rectangle(bounds.Right - padR - hintW, bounds.Y + (bounds.Height - res.S(18)) / 2, hintW, res.S(18));
                FillRoundedSolid(g, hintRect, res.S(4), NetPulse7Theme.BgTop, NetPulse7Theme.CardBorder, res.SF(1.0f));
                g.DrawString(rightHint, res.MonoSmallFont, res.TextMutedBrush, hintRect, res.CenterFormat);
            }

            NetPulse7Icons.DrawTelegramPlane(
                g,
                bounds.X + padL,
                cy,
                res.Scale * 0.92f,
                hovered ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary,
                fill);

            int textX = bounds.X + padL + res.S(19);
            int rightLimit = showHint ? (bounds.Right - padR - hintW - res.S(6)) : (bounds.Right - padR);
            int availW = Math.Max(res.S(60), rightLimit - textX);
            g.DrawString("Подключить Telegram", res.CtaFont, res.TextPrimaryBrush,
                new RectangleF(textX, bounds.Y, availW, bounds.Height), res.LeftMidTrimFormat);
        }

        public static void DrawProbeActionButton(
            Graphics g,
            Rectangle bounds,
            bool hovered,
            bool busy,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || bounds.Width <= 4 || bounds.Height <= 4) return;

            Color fill = (!busy && hovered) ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
            Color border = (!busy && hovered) ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            FillRoundedSolid(g, bounds, res.S(6), fill, border, res.SF(1.0f));

            string label = busy ? "Проверка..." : "Проверить связь";
            SizeF textSz = g.MeasureString(label, res.CtaFont);
            int glyphW = res.S(12);
            int gap = res.S(6);
            float totalW = glyphW + gap + textSz.Width;
            float startX = bounds.X + Math.Max(res.S(8), (bounds.Width - totalW) * 0.5f);
            float cy = bounds.Y + bounds.Height * 0.5f;

            Color glyphColor = busy
                ? NetPulse7Theme.TextMuted
                : (hovered ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary);
            NetPulse7Icons.DrawButtonGlyph(g, PillGlyphKind.Probe, startX + glyphW * 0.5f, cy, glyphColor, res.Scale);

            float textX = startX + glyphW + gap;
            float availW = Math.Max(res.S(36), bounds.Right - textX - res.S(6));
            Brush textBr = busy
                ? res.TextMutedBrush
                : (hovered ? res.TextPrimaryBrush : res.TextSecondaryBrush);
            g.DrawString(label, res.CtaFont, textBr,
                new RectangleF(textX, bounds.Y, availW, bounds.Height), res.LeftMidTrimFormat);
        }

        public static void DrawStatusLineAndDrawerToggle(
            Graphics g,
            Rectangle statusBounds,
            string statusMessage,
            Color statusColor,
            Rectangle drawerBounds,
            bool drawerExpanded,
            bool drawerHovered,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady) return;

            if (statusBounds.Width > 8 && statusBounds.Height > 4)
            {
                Brush dotBrush = res.ResolveBrushForColor(statusColor);
                int dotSz = res.S(6);
                float dotY = statusBounds.Y + (statusBounds.Height - dotSz) * 0.5f;
                g.FillEllipse(dotBrush, statusBounds.X + res.S(2), dotY, dotSz, dotSz);

                // Keep status text calm & readable (#A1A1AA normally; restrained Amber/Rose only on warnings/errors)
                Brush textBrush = (statusColor == NetPulse7Theme.Rose || statusColor == NetPulse7Theme.Amber)
                    ? dotBrush
                    : res.TextSecondaryBrush;

                g.DrawString(
                    statusMessage ?? "",
                    res.StatusFont,
                    textBrush,
                    new RectangleF(statusBounds.X + res.S(14), statusBounds.Y, Math.Max(res.S(40), statusBounds.Width - res.S(16)), statusBounds.Height),
                    res.LeftMidTrimFormat);
            }

            if (drawerBounds.Width > 8 && drawerBounds.Height > 4)
            {
                Color fill = drawerHovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
                Color border = drawerHovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
                FillRoundedSolid(g, drawerBounds, res.S(6), fill, border, res.SF(1.0f));

                float cy = drawerBounds.Y + drawerBounds.Height * 0.5f;
                Color iconColor = drawerHovered ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted;
                NetPulse7Icons.DrawSlidersGlyph(g, drawerBounds.X + res.S(17), cy, iconColor, res.Scale);

                string label = drawerExpanded ? "Скрыть диагностику и настройки" : "Диагностика и настройки";
                g.DrawString(
                    label,
                    res.DrawerToggleFont,
                    drawerHovered ? res.TextPrimaryBrush : res.TextSecondaryBrush,
                    new RectangleF(drawerBounds.X + res.S(32), drawerBounds.Y, Math.Max(res.S(60), drawerBounds.Width - res.S(62)), drawerBounds.Height),
                    res.LeftMidTrimFormat);

                using (Pen chevPen = new Pen(iconColor, res.SF(1.5f)))
                {
                    chevPen.StartCap = LineCap.Round;
                    chevPen.EndCap = LineCap.Round;
                    chevPen.LineJoin = LineJoin.Round;
                    float cx = drawerBounds.Right - res.S(16);
                    float dx = res.SF(3.8f);
                    float dy = res.SF(2.1f);
                    if (drawerExpanded)
                    {
                        g.DrawLines(chevPen, new PointF[]
                        {
                            new PointF(cx - dx, cy + dy),
                            new PointF(cx, cy - dy),
                            new PointF(cx + dx, cy + dy)
                        });
                    }
                    else
                    {
                        g.DrawLines(chevPen, new PointF[]
                        {
                            new PointF(cx - dx, cy - dy),
                            new PointF(cx, cy + dy),
                            new PointF(cx + dx, cy - dy)
                        });
                    }
                }
            }
        }
    }

    /// <summary>
    /// Flat matte monochrome toggle row switch (crisp white thumb on #27272A / #22C55E track, zero GDI leaks).
    /// </summary>
    public sealed class NetPulseToggleSwitch : Control
    {
        private bool _checked;
        private bool _hovered;
        private string _subtitle = "";
        private float _dpiScale = 1.0f;
        private Font _titleFont;
        private Font _subFont;

        public event EventHandler CheckedChanged;

        public NetPulseToggleSwitch()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.UserPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw |
                ControlStyles.Selectable |
                ControlStyles.SupportsTransparentBackColor,
                true);
            UpdateStyles();
            BackColor = Color.Transparent;
            ForeColor = NetPulse7Theme.TextPrimary;
            Cursor = Cursors.Hand;
            TabStop = true;
            RebuildFonts();
        }

        public float DpiScale
        {
            get { return _dpiScale; }
            set
            {
                float clamped = Math.Max(0.75f, Math.Min(2.25f, value));
                if (Math.Abs(_dpiScale - clamped) > 0.01f)
                {
                    _dpiScale = clamped;
                    RebuildFonts();
                    Invalidate();
                }
            }
        }

        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked != value)
                {
                    _checked = value;
                    Invalidate();
                    EventHandler handler = CheckedChanged;
                    if (handler != null) handler(this, EventArgs.Empty);
                }
            }
        }

        public string Subtitle
        {
            get { return _subtitle; }
            set
            {
                _subtitle = value ?? "";
                Invalidate();
            }
        }

        private void RebuildFonts()
        {
            if (_titleFont != null) { try { _titleFont.Dispose(); } catch { } }
            if (_subFont != null) { try { _subFont.Dispose(); } catch { } }
            float fMul = _dpiScale < 1.0f ? _dpiScale : 1.0f;
            _titleFont = NetPulse7ResourceCache.CreateUiFont(8.3f * fMul, FontStyle.Regular, true);
            _subFont = NetPulse7ResourceCache.CreateUiFont(7.2f * fMul, FontStyle.Regular, false);
        }

        private int S(int px) { return (int)Math.Round(px * _dpiScale); }
        private float SF(float px) { return px * _dpiScale; }

        protected override void OnMouseEnter(EventArgs e)
        {
            base.OnMouseEnter(e);
            _hovered = true;
            Invalidate();
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _hovered = false;
            Invalidate();
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            if (Enabled && e.Button == MouseButtons.Left)
            {
                Checked = !Checked;
            }
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                Checked = !Checked;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (e == null || e.Graphics == null || Width <= 4 || Height <= 4) return;
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            Rectangle row = new Rectangle(0, 0, Width - 1, Height - 1);
            Color bg = _hovered && Enabled ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
            if (_hovered && Enabled)
            {
                NetPulse7Renderer.FillRoundedSolid(g, row, S(5), bg, Color.Transparent, 0f);
            }
            else
            {
                using (SolidBrush br = new SolidBrush(bg))
                {
                    g.FillRectangle(br, 0, 0, Width, Height);
                }
            }

            // Crisp pill track on right (#27272A off, #22C55E on) + solid white thumb (#F4F4F5)
            int swW = S(34);
            int swH = S(18);
            Rectangle swRect = new Rectangle(Width - S(8) - swW, (Height - swH) / 2, swW, swH);

            Color trackFill = !Enabled
                ? NetPulse7Theme.RowDivider
                : (_checked ? NetPulse7Theme.Emerald : NetPulse7Theme.CardBorder);
            Color trackBorder = !Enabled
                ? NetPulse7Theme.CardBorder
                : (_checked ? NetPulse7Theme.Emerald : (_hovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder));
            NetPulse7Renderer.FillRoundedSolid(g, swRect, swH / 2, trackFill, trackBorder, SF(1.0f));

            int thumbSz = swH - S(6);
            int thumbX = _checked ? (swRect.Right - thumbSz - S(3)) : (swRect.X + S(3));
            int thumbY = swRect.Y + (swH - thumbSz) / 2;
            Color thumbColor = Enabled ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted;
            using (SolidBrush tb = new SolidBrush(thumbColor))
            {
                g.FillEllipse(tb, thumbX, thumbY, thumbSz, thumbSz);
            }

            // Title + clean 1-line subtitle
            int textX = S(6);
            int textW = Math.Max(S(40), swRect.Left - textX - S(10));
            bool hasSub = !string.IsNullOrEmpty(_subtitle);

            using (SolidBrush primaryBr = new SolidBrush(Enabled ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted))
            using (SolidBrush subBr = new SolidBrush(NetPulse7Theme.TextMuted))
            using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
            {
                if (hasSub)
                {
                    g.DrawString(Text ?? "", _titleFont, primaryBr, new RectangleF(textX, S(3), textW, S(16)), sf);
                    g.DrawString(_subtitle, _subFont, subBr, new RectangleF(textX, S(19), textW, S(14)), sf);
                }
                else
                {
                    g.DrawString(Text ?? "", _titleFont, primaryBr, new RectangleF(textX, 0, textW, Height), sf);
                }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_titleFont != null) { try { _titleFont.Dispose(); } catch { } _titleFont = null; }
                if (_subFont != null) { try { _subFont.Dispose(); } catch { } _subFont = null; }
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// Flat matte architectural toolbar button for drawer actions (zero gradients, zero sheen).
    /// </summary>
    public sealed class NetPulsePillButton : Control
    {
        private bool _hovered;
        private bool _pressed;
        private float _dpiScale = 1.0f;
        private Color _accentColor = NetPulse7Theme.TextSecondary;
        private PillGlyphKind _glyph = PillGlyphKind.None;
        private Font _labelFont;

        public NetPulsePillButton()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.UserPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw |
                ControlStyles.Selectable |
                ControlStyles.SupportsTransparentBackColor,
                true);
            UpdateStyles();
            BackColor = Color.Transparent;
            ForeColor = NetPulse7Theme.TextPrimary;
            Cursor = Cursors.Hand;
            TabStop = true;
            _labelFont = NetPulse7ResourceCache.CreateUiFont(8.0f, FontStyle.Regular, true);
        }

        public float DpiScale
        {
            get { return _dpiScale; }
            set
            {
                float clamped = Math.Max(0.75f, Math.Min(2.25f, value));
                if (Math.Abs(_dpiScale - clamped) > 0.01f)
                {
                    _dpiScale = clamped;
                    if (_labelFont != null) { try { _labelFont.Dispose(); } catch { } }
                    float fMul = _dpiScale < 1.0f ? _dpiScale : 1.0f;
                    _labelFont = NetPulse7ResourceCache.CreateUiFont(8.0f * fMul, FontStyle.Regular, true);
                    Invalidate();
                }
            }
        }

        public Color AccentColor
        {
            get { return _accentColor; }
            set { _accentColor = value; Invalidate(); }
        }

        public PillGlyphKind Glyph
        {
            get { return _glyph; }
            set { _glyph = value; Invalidate(); }
        }

        public override string Text
        {
            get { return base.Text; }
            set { base.Text = value; Invalidate(); }
        }

        private int S(int px) { return (int)Math.Round(px * _dpiScale); }
        private float SF(float px) { return px * _dpiScale; }

        protected override void OnMouseEnter(EventArgs e)
        {
            base.OnMouseEnter(e);
            _hovered = true;
            Invalidate();
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _hovered = false;
            _pressed = false;
            Invalidate();
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (Enabled && e.Button == MouseButtons.Left)
            {
                _pressed = true;
                Invalidate();
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_pressed)
            {
                _pressed = false;
                Invalidate();
            }
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                OnClick(EventArgs.Empty);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (e == null || e.Graphics == null || Width <= 4 || Height <= 4) return;
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            Color fill;
            Color border;

            if (!Enabled)
            {
                fill = NetPulse7Theme.BgTop;
                border = NetPulse7Theme.RowDivider;
            }
            else if (_pressed)
            {
                fill = NetPulse7Theme.BgTop;
                border = NetPulse7Theme.CardBorderHover;
            }
            else if (_hovered)
            {
                fill = Color.FromArgb(36, 36, 42);
                border = NetPulse7Theme.CardBorderHover;
            }
            else
            {
                fill = NetPulse7Theme.CardHoverTop;
                border = NetPulse7Theme.CardBorder;
            }

            NetPulse7Renderer.FillRoundedSolid(g, r, S(6), fill, border, SF(1.0f));

            string label = Text ?? "";
            SizeF textSz = g.MeasureString(label, _labelFont);
            bool hasGlyph = (_glyph != PillGlyphKind.None);
            int glyphW = hasGlyph ? S(12) : 0;
            int gap = hasGlyph ? S(5) : 0;
            float totalW = glyphW + gap + textSz.Width;
            float startX = Math.Max(S(6), (Width - totalW) * 0.5f);
            float cy = Height * 0.5f + (_pressed ? 0.5f : 0f);

            if (hasGlyph)
            {
                Color gColor = !Enabled
                    ? NetPulse7Theme.TextMuted
                    : (_hovered ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary);
                NetPulse7Icons.DrawButtonGlyph(g, _glyph, startX + glyphW * 0.5f, cy, gColor, _dpiScale);
            }

            float textX = startX + glyphW + gap;
            float availW = Math.Max(S(24), Width - textX - S(5));
            using (SolidBrush tb = new SolidBrush(Enabled ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted))
            using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
            {
                g.DrawString(label, _labelFont, tb, new RectangleF(textX, _pressed ? 1 : 0, availW, Height), sf);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_labelFont != null) { try { _labelFont.Dispose(); } catch { } _labelFont = null; }
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// Flat matte #141416 diagnostics container panel with crisp 1px #27272A border, toggle row hairlines,
    /// and a recessed 1px #27272A frame around the monospace log console.
    /// </summary>
    public sealed class NetPulseDrawerPanel : Panel
    {
        private float _dpiScale = 1.0f;
        private Rectangle _logFrameBounds = Rectangle.Empty;
        private int[] _dividerYPositions;

        public NetPulseDrawerPanel()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.UserPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw |
                ControlStyles.SupportsTransparentBackColor,
                true);
            UpdateStyles();
            BackColor = NetPulse7Theme.BgTop;
        }

        public float DpiScale
        {
            get { return _dpiScale; }
            set
            {
                _dpiScale = Math.Max(0.75f, Math.Min(2.25f, value));
                Invalidate();
            }
        }

        public Rectangle LogFrameBounds
        {
            get { return _logFrameBounds; }
            set
            {
                _logFrameBounds = value;
                Invalidate();
            }
        }

        public int[] DividerYPositions
        {
            get { return _dividerYPositions; }
            set
            {
                _dividerYPositions = value;
                Invalidate();
            }
        }

        private int S(int px) { return (int)Math.Round(px * _dpiScale); }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (e == null || e.Graphics == null || Width <= 4 || Height <= 4) return;
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            using (SolidBrush canvas = new SolidBrush(NetPulse7Theme.BgTop))
            {
                g.FillRectangle(canvas, 0, 0, Width, Height);
            }

            Rectangle outer = new Rectangle(0, 0, Width - 1, Height - 1);
            NetPulse7Renderer.FillRoundedSolid(g, outer, S(8), NetPulse7Theme.CardTop, NetPulse7Theme.CardBorder, 1.0f);

            if (_dividerYPositions != null && _dividerYPositions.Length > 0)
            {
                using (Pen p = new Pen(NetPulse7Theme.RowDivider, 1.0f))
                {
                    int inset = S(10);
                    for (int i = 0; i < _dividerYPositions.Length; i++)
                    {
                        int y = _dividerYPositions[i];
                        if (y > 2 && y < Height - 2)
                        {
                            g.DrawLine(p, inset, y, Width - inset, y);
                        }
                    }
                }
            }

            if (_logFrameBounds.Width > 4 && _logFrameBounds.Height > 4)
            {
                g.SmoothingMode = SmoothingMode.None;
                using (SolidBrush logBg = new SolidBrush(NetPulse7Theme.LogSurface))
                using (Pen logBorder = new Pen(NetPulse7Theme.CardBorder, 1.0f))
                {
                    g.FillRectangle(logBg, _logFrameBounds);
                    g.DrawRectangle(logBorder, _logFrameBounds.X, _logFrameBounds.Y, _logFrameBounds.Width - 1, _logFrameBounds.Height - 1);
                }
            }
        }
    }

    /// <summary>
    /// Crisp severity-colored monospace log console (#0A0A0C surface, muted #71717A timestamps).
    /// </summary>
    public sealed class NetPulseMiniLogBox : ListBox
    {
        public NetPulseMiniLogBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            BackColor = NetPulse7Theme.LogSurface;
            ForeColor = NetPulse7Theme.TextSecondary;
            BorderStyle = BorderStyle.None;
            IntegralHeight = false;
            ItemHeight = 16;
            SelectionMode = SelectionMode.One;
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e == null || e.Graphics == null || e.Bounds.Width <= 0 || e.Bounds.Height <= 0) return;
            bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
            Color bg = selected ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.LogSurface;

            using (SolidBrush bgBrush = new SolidBrush(bg))
            {
                e.Graphics.FillRectangle(bgBrush, e.Bounds);
            }

            if (e.Index < 0 || e.Index >= Items.Count) return;
            object raw = Items[e.Index];
            string line = raw != null ? raw.ToString() : "";
            if (string.IsNullOrEmpty(line)) return;

            Color fg = ClassifyLogColor(line);
            Rectangle textRect = new Rectangle(e.Bounds.X + 6, e.Bounds.Y, Math.Max(1, e.Bounds.Width - 10), e.Bounds.Height);
            TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;

            // Render leading [HH:mm:ss] / [timestamp] prefix in muted zinc #71717A
            if (line.Length > 4 && line[0] == '[')
            {
                int closeIdx = line.IndexOf(']');
                if (closeIdx > 1 && closeIdx <= 24 && closeIdx + 1 < line.Length)
                {
                    string prefix = line.Substring(0, closeIdx + 1) + " ";
                    string rest = line.Substring(closeIdx + 1).TrimStart();
                    Size prefixSz = TextRenderer.MeasureText(e.Graphics, prefix, Font, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                    if (prefixSz.Width < textRect.Width - 16)
                    {
                        TextRenderer.DrawText(e.Graphics, prefix, Font, textRect, NetPulse7Theme.TextMuted, flags);
                        Rectangle restRect = new Rectangle(textRect.X + prefixSz.Width, textRect.Y, Math.Max(1, textRect.Width - prefixSz.Width), textRect.Height);
                        TextRenderer.DrawText(e.Graphics, rest, Font, restRect, fg, flags);
                        return;
                    }
                }
            }

            TextRenderer.DrawText(e.Graphics, line, Font, textRect, fg, flags);
        }

        private static Color ClassifyLogColor(string line)
        {
            if (line.IndexOf("[ERR]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("ошибка", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("сбой", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("FAIL", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return NetPulse7Theme.SoftRose;
            }
            if (line.IndexOf("[WARN]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("таймаут", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("повтор", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("предупр", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("не пройдена", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("резерв", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("откат", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return NetPulse7Theme.Amber;
            }
            if (line.IndexOf("поднят", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("актив", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("восстановлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("обновлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("OK", StringComparison.Ordinal) >= 0)
            {
                return NetPulse7Theme.Emerald;
            }
            return NetPulse7Theme.TextSecondary;
        }
    }

    // =========================================================================
    // Flat Matte Carbon Right-Click System Tray Context Menu Renderer (V2)
    // =========================================================================

    public sealed class NetPulse7TrayColorTable : ProfessionalColorTable
    {
        private static readonly Color Surface = Color.FromArgb(20, 20, 22);
        private static readonly Color Border = Color.FromArgb(39, 39, 42);
        private static readonly Color Hover = Color.FromArgb(34, 34, 39);

        public NetPulse7TrayColorTable()
        {
            UseSystemColors = false;
        }

        public override Color ToolStripDropDownBackground { get { return Surface; } }
        public override Color MenuBorder { get { return Border; } }
        public override Color MenuItemBorder { get { return Color.Transparent; } }
        public override Color MenuItemSelected { get { return Hover; } }
        public override Color MenuItemSelectedGradientBegin { get { return Hover; } }
        public override Color MenuItemSelectedGradientEnd { get { return Hover; } }
        public override Color MenuItemPressedGradientBegin { get { return Hover; } }
        public override Color MenuItemPressedGradientEnd { get { return Hover; } }
        public override Color ImageMarginGradientBegin { get { return Surface; } }
        public override Color ImageMarginGradientMiddle { get { return Surface; } }
        public override Color ImageMarginGradientEnd { get { return Surface; } }
        public override Color SeparatorDark { get { return NetPulse7Theme.Divider; } }
        public override Color SeparatorLight { get { return Color.Transparent; } }
        public override Color CheckBackground { get { return Color.Transparent; } }
        public override Color CheckSelectedBackground { get { return Color.Transparent; } }
        public override Color CheckPressedBackground { get { return Color.Transparent; } }
    }

    /// <summary>
    /// Flat Matte Carbon Tray Menu Renderer for NetPulse V2 (#141416 background, #27272A border,
    /// #222227 hover row, zero neon glow, zero gradients, zero GDI leaks).
    /// </summary>
    public class NetPulse7TrayRenderer : ToolStripProfessionalRenderer, IDisposable
    {
        private static readonly Color SurfaceFlat = Color.FromArgb(20, 20, 22);
        private static readonly Color HeaderFill = Color.FromArgb(24, 24, 28);
        private static readonly Color HoverBg = Color.FromArgb(34, 34, 39);
        private static readonly Color DangerHoverBg = Color.FromArgb(44, 22, 24);
        private static readonly Color OuterBorder = Color.FromArgb(39, 39, 42);
        private static readonly Color SepColor = Color.FromArgb(39, 39, 42);
        private static readonly Color SecondaryText = Color.FromArgb(212, 212, 216);

        private readonly Func<bool> _isActiveProvider;
        private readonly Func<bool> _isVpnSyncProvider;
        private readonly Func<bool> _isGameWintunProvider;
        private readonly float _scale;
        private readonly Font _fSemibold;
        private readonly Font _fRegular;
        private readonly SolidBrush _bSurface;
        private readonly SolidBrush _bHeaderFill;
        private readonly SolidBrush _bHover;
        private readonly SolidBrush _bDangerHover;
        private readonly SolidBrush _bEmerald;
        private readonly SolidBrush _bCyan;
        private readonly SolidBrush _bRose;
        private readonly SolidBrush _bZincAccent;
        private readonly Pen _pBorder;
        private readonly Pen _pSep;
        private bool _disposed;

        public NetPulse7TrayRenderer(
            Func<bool> isActiveProvider,
            Func<bool> isVpnSyncProvider,
            float dpiScale,
            Func<bool> isGameWintunProvider = null)
            : base(new NetPulse7TrayColorTable())
        {
            _isActiveProvider = isActiveProvider;
            _isVpnSyncProvider = isVpnSyncProvider;
            _isGameWintunProvider = isGameWintunProvider;
            _scale = Math.Max(1.0f, dpiScale);
            RoundedEdges = false;

            _fSemibold = NetPulse7ResourceCache.CreateUiFont(8.85f, FontStyle.Regular, true);
            _fRegular = NetPulse7ResourceCache.CreateUiFont(8.75f, FontStyle.Regular, false);
            _bSurface = new SolidBrush(SurfaceFlat);
            _bHeaderFill = new SolidBrush(HeaderFill);
            _bHover = new SolidBrush(HoverBg);
            _bDangerHover = new SolidBrush(DangerHoverBg);
            _bEmerald = new SolidBrush(NetPulse7Theme.Emerald);
            _bCyan = new SolidBrush(NetPulse7Theme.Cyan);
            _bRose = new SolidBrush(NetPulse7Theme.Rose);
            _bZincAccent = new SolidBrush(NetPulse7Theme.TextPrimary);
            _pBorder = new Pen(OuterBorder, 1.0f);
            _pSep = new Pen(SepColor, 1.0f);
        }

        public Font RegularFont { get { return _fRegular; } }
        public Font SemiboldFont { get { return _fSemibold; } }

        private int P(int px) { return (int)Math.Round(px * _scale); }
        private float PF(float px) { return px * _scale; }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.ToolStrip == null) return;
            Rectangle bounds = new Rectangle(Point.Empty, e.ToolStrip.Size);
            if (bounds.Width <= 1 || bounds.Height <= 1) return;
            e.Graphics.FillRectangle(_bSurface, bounds);
        }

        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
        {
            // Intentionally suppressed: eliminates legacy white/gray strip
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.ToolStrip == null) return;
            if (e.ToolStrip.Width <= 1 || e.ToolStrip.Height <= 1) return;
            Rectangle r = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
            e.Graphics.DrawRectangle(_pBorder, r);
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.Item == null || e.ToolStrip == null) return;
            if (e.ToolStrip.Width <= 2 || e.Item.Height <= 0) return;
            int y = e.Item.ContentRectangle.Height / 2;
            int inset = P(8);
            int x1 = Math.Max(0, inset - e.Item.Bounds.Left);
            int x2 = Math.Max(x1 + 1, x1 + e.ToolStrip.Width - inset * 2);
            e.Graphics.DrawLine(_pSep, x1, y, x2, y);
        }

        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            // Custom vector check rendered in OnRenderMenuItemBackground
        }

        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.Item == null || e.ToolStrip == null) return;
            if (e.ToolStrip.Width <= 2 || e.Item.Height <= 2) return;
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            ToolStripMenuItem mi = e.Item as ToolStripMenuItem;
            string tag = (e.Item.Tag as string) ?? "";
            bool active = _isActiveProvider != null && _isActiveProvider();
            bool vpnSync = _isVpnSyncProvider != null && _isVpnSyncProvider();
            bool gameWintun = _isGameWintunProvider != null && _isGameWintunProvider();

            int sideInset = P(4);
            int localX = Math.Max(0, sideInset - e.Item.Bounds.Left);
            int localW = Math.Max(8, e.ToolStrip.Width - sideInset * 2);
            Rectangle itemRect = new Rectangle(localX, P(1), localW, Math.Max(8, e.Item.Height - P(2)));

            if (tag == "header")
            {
                using (GraphicsPath hp = NetPulse7Icons.CreateRoundedPath(itemRect, P(5)))
                {
                    g.FillPath(_bHeaderFill, hp);
                    g.DrawPath(_pSep, hp);
                }
                DrawTrayGlyph(g, tag, e.Item.Height, active, vpnSync, gameWintun, false, false);
                return;
            }

            bool selected = e.Item.Selected && e.Item.Enabled;
            bool isDanger = (tag == "danger");

            if (selected)
            {
                using (GraphicsPath hp = NetPulse7Icons.CreateRoundedPath(itemRect, P(5)))
                {
                    g.FillPath(isDanger ? _bDangerHover : _bHover, hp);
                }

                Brush barBrush;
                if (isDanger || (tag == "toggle" && active)) barBrush = _bRose;
                else if (tag == "toggle" || tag == "autostart") barBrush = _bEmerald;
                else barBrush = _bZincAccent;

                Rectangle bar = new Rectangle(itemRect.X + 1, itemRect.Y + P(5), Math.Max(2, P(2)), Math.Max(6, itemRect.Height - P(10)));
                g.FillRectangle(barBrush, bar);
            }

            bool isChecked = mi != null && mi.Checked;
            DrawTrayGlyph(g, tag, e.Item.Height, active, vpnSync, gameWintun, selected, isChecked);
        }

        private void DrawTrayGlyph(Graphics g, string tag, int itemHeight, bool active, bool vpnSync, bool gameWintun, bool selected, bool isChecked)
        {
            int cx = P(16);
            int cy = itemHeight / 2;

            if (tag == "header")
            {
                Color c = active
                    ? (vpnSync ? NetPulse7Theme.Cyan : NetPulse7Theme.Emerald)
                    : NetPulse7Theme.TextMuted;
                NetPulse7Icons.DrawPulseWave(g, new RectangleF(cx - PF(7.0f), cy - PF(6.0f), PF(14f), PF(12f)), c, PF(1.65f));
                return;
            }

            if (tag == "toggle")
            {
                Color c = active ? NetPulse7Theme.Rose : NetPulse7Theme.Emerald;
                using (Pen pen = new Pen(c, PF(1.65f)))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    int r = P(5);
                    g.DrawArc(pen, cx - r, cy - r, r * 2, r * 2, -55, 290);
                    g.DrawLine(pen, cx, cy - r - 1, cx, cy);
                }
                return;
            }

            if (tag == "telegram")
            {
                NetPulse7Icons.DrawTelegramPlane(
                    g,
                    cx - PF(5.8f),
                    cy,
                    _scale * 0.86f,
                    selected ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary,
                    selected ? HoverBg : SurfaceFlat);
                return;
            }

            if (tag == "probe")
            {
                NetPulse7Icons.DrawButtonGlyph(g, PillGlyphKind.Probe, cx, cy, selected ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary, _scale);
                return;
            }

            if (tag == "refresh")
            {
                NetPulse7Icons.DrawButtonGlyph(g, PillGlyphKind.Refresh, cx, cy, selected ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextSecondary, _scale);
                return;
            }

            if (tag == "open")
            {
                using (Pen pen = new Pen(selected ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted, PF(1.35f)))
                {
                    int sz = P(10);
                    Rectangle box = new Rectangle(cx - sz / 2, cy - sz / 2, sz, sz);
                    using (GraphicsPath bp = NetPulse7Icons.CreateRoundedPath(box, P(2)))
                    {
                        g.DrawPath(pen, bp);
                    }
                    g.DrawLine(pen, box.X + 1, box.Y + P(3), box.Right - 1, box.Y + P(3));
                }
                return;
            }

            if (tag == "autostart")
            {
                int sz = P(12);
                Rectangle box = new Rectangle(cx - sz / 2, cy - sz / 2, sz, sz);
                using (GraphicsPath bp = NetPulse7Icons.CreateRoundedPath(box, P(3)))
                {
                    if (isChecked)
                    {
                        using (SolidBrush fill = new SolidBrush(NetPulse7Theme.EmeraldDeep))
                        using (Pen border = new Pen(NetPulse7Theme.Emerald, PF(1.2f)))
                        using (Pen chk = new Pen(NetPulse7Theme.Emerald, PF(1.75f)))
                        {
                            g.FillPath(fill, bp);
                            g.DrawPath(border, bp);
                            chk.StartCap = LineCap.Round;
                            chk.EndCap = LineCap.Round;
                            chk.LineJoin = LineJoin.Round;
                            g.DrawLines(chk, new PointF[]
                            {
                                new PointF(box.X + PF(3.0f), box.Y + PF(6.2f)),
                                new PointF(box.X + PF(5.2f), box.Y + PF(8.5f)),
                                new PointF(box.X + PF(9.2f), box.Y + PF(3.8f))
                            });
                        }
                    }
                    else
                    {
                        using (Pen border = new Pen(selected ? SecondaryText : NetPulse7Theme.TextMuted, PF(1.2f)))
                        {
                            g.DrawPath(border, bp);
                        }
                    }
                }
                return;
            }

            if (tag == "danger")
            {
                using (Pen pen = new Pen(selected ? NetPulse7Theme.SoftRose : NetPulse7Theme.TextMuted, PF(1.55f)))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    float d = PF(4.0f);
                    g.DrawLine(pen, cx - d, cy - d, cx + d, cy + d);
                    g.DrawLine(pen, cx + d, cy - d, cx - d, cy + d);
                }
            }
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.Item == null) return;
            if (e.Item.Width <= 1 || e.Item.Height <= 1) return;

            string tag = (e.Item.Tag as string) ?? "";
            bool active = _isActiveProvider != null && _isActiveProvider();
            bool vpnSync = _isVpnSyncProvider != null && _isVpnSyncProvider();
            bool selected = e.Item.Selected && e.Item.Enabled;

            Font font = (tag == "header" || tag == "toggle") ? _fSemibold : _fRegular;
            Color color;

            if (tag == "header")
            {
                color = active ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted;
            }
            else if (tag == "danger")
            {
                color = selected ? NetPulse7Theme.SoftRose : SecondaryText;
            }
            else if (tag == "toggle")
            {
                color = selected ? (active ? NetPulse7Theme.SoftRose : NetPulse7Theme.Emerald) : NetPulse7Theme.TextPrimary;
            }
            else if (!e.Item.Enabled)
            {
                color = NetPulse7Theme.TextMuted;
            }
            else
            {
                color = selected ? NetPulse7Theme.TextPrimary : SecondaryText;
            }

            Rectangle textRect = new Rectangle(e.TextRectangle.X, 0, Math.Max(1, e.Item.Width - e.TextRectangle.X - P(8)), e.Item.Height);
            TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;

            if (tag == "header" && !string.IsNullOrEmpty(e.Text) && e.Text.Length > 2 &&
                (e.Text[0] == '●' || e.Text[0] == '○' || e.Text[0] == '◌'))
            {
                string prefix = e.Text.Substring(0, 2);
                string rest = e.Text.Substring(2);
                Color dotColor;
                if (e.Text[0] == '●')
                {
                    dotColor = vpnSync ? NetPulse7Theme.Cyan : NetPulse7Theme.Emerald;
                }
                else if (e.Text[0] == '◌')
                {
                    dotColor = NetPulse7Theme.Amber;
                }
                else
                {
                    dotColor = NetPulse7Theme.TextMuted;
                }

                Size prefixSz = TextRenderer.MeasureText(e.Graphics, prefix, font, Size.Empty, flags | TextFormatFlags.NoPadding);
                TextRenderer.DrawText(e.Graphics, prefix, font, textRect, dotColor, flags);
                Rectangle restRect = new Rectangle(textRect.X + prefixSz.Width, textRect.Y, Math.Max(1, textRect.Width - prefixSz.Width), textRect.Height);
                TextRenderer.DrawText(e.Graphics, rest, font, restRect, color, flags);
                return;
            }

            TextRenderer.DrawText(e.Graphics, e.Text, font, textRect, color, flags);
        }

        private static void SafeDispose(IDisposable obj)
        {
            if (obj != null)
            {
                try { obj.Dispose(); } catch { }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            SafeDispose(_fSemibold);
            SafeDispose(_fRegular);
            SafeDispose(_bSurface);
            SafeDispose(_bHeaderFill);
            SafeDispose(_bHover);
            SafeDispose(_bDangerHover);
            SafeDispose(_bEmerald);
            SafeDispose(_bCyan);
            SafeDispose(_bRose);
            SafeDispose(_bZincAccent);
            SafeDispose(_pBorder);
            SafeDispose(_pSep);
        }
    }
}
