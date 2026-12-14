using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse 7.0 Flagship Obsidian-Glass Design System &amp; Palette.
    /// High-contrast dark obsidian surfaces with luminous emerald/cyan accents.
    /// </summary>
    public static class NetPulse7Theme
    {
        // Obsidian Canvas Gradient (#090D16 -> #0F1624)
        public static readonly Color BgTop = Color.FromArgb(9, 13, 22);
        public static readonly Color BgMid = Color.FromArgb(12, 18, 30);
        public static readonly Color BgBottom = Color.FromArgb(15, 22, 36);

        // Glass Card Surfaces
        public static readonly Color CardTop = Color.FromArgb(19, 28, 46);
        public static readonly Color CardBottom = Color.FromArgb(14, 21, 36);
        public static readonly Color CardHoverTop = Color.FromArgb(25, 37, 61);
        public static readonly Color CardHoverBottom = Color.FromArgb(18, 28, 48);
        public static readonly Color CardSubtle = Color.FromArgb(13, 20, 34);
        public static readonly Color LogSurface = Color.FromArgb(8, 13, 24);

        // Luminous 1px Borders & Specular Sheen
        public static readonly Color CardBorder = Color.FromArgb(34, 49, 78);
        public static readonly Color CardBorderHover = Color.FromArgb(58, 88, 136);
        public static readonly Color Divider = Color.FromArgb(28, 41, 66);
        public static readonly Color TopSheen = Color.FromArgb(32, 255, 255, 255);

        // Signature Neon Accents
        public static readonly Color Emerald = Color.FromArgb(0, 230, 168);
        public static readonly Color EmeraldDeep = Color.FromArgb(10, 56, 48);
        public static readonly Color Cyan = Color.FromArgb(56, 189, 248);
        public static readonly Color CyanDeep = Color.FromArgb(13, 42, 68);
        public static readonly Color Indigo = Color.FromArgb(129, 140, 248);
        public static readonly Color Amber = Color.FromArgb(251, 191, 36);
        public static readonly Color Rose = Color.FromArgb(251, 113, 133);
        public static readonly Color SoftRose = Color.FromArgb(253, 164, 175);

        // Typography Hierarchy
        public static readonly Color TextPrimary = Color.FromArgb(241, 245, 249);
        public static readonly Color TextSecondary = Color.FromArgb(156, 172, 194);
        public static readonly Color TextMuted = Color.FromArgb(100, 116, 139);

        // Window Logical Dimensions (96 DPI)
        public const int WindowLogicalWidth = 496;
        public const int CompactLogicalHeight = 548;
        public const int ExpandedLogicalHeight = 832;

        // Compact Games/Anti-Cheat strip subtitle (149px <= 176px available width at 96 DPI — zero truncation)
        public const string GamesStripSubtitle = "EAC · BattlEye · Vanguard · Steam";

        /// <summary>
        /// Latency quality color mapping: &lt;80ms emerald, 80-150ms cyan, &gt;150ms amber.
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
        GamesAntiCheat = 4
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
    /// Live telemetry model for each service card with bounded zero-allocation sparkline history.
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
    /// Snapshot model rendered into the Hero Protection Card.
    /// </summary>
    public sealed class PowerHeroRenderModel
    {
        public PowerHeroVisualState State { get; set; }
        public string MainTitle { get; set; }
        public string EnginePillText { get; set; }
        public string SubLine { get; set; }
        public string MetaLine { get; set; }
        public float PulsePhase { get; set; }
        public bool IsHovered { get; set; }
        public bool IsPressed { get; set; }

        public PowerHeroRenderModel()
        {
            State = PowerHeroVisualState.Off;
            MainTitle = "ЗАЩИТА ВЫКЛЮЧЕНА";
            EnginePillText = "Единый драйвер · Wintun";
            SubLine = "YouTube · Shorts · Discord · Telegram · Игры";
            MetaLine = "Нажмите для мгновенного запуска без задержек";
            PulsePhase = 0f;
        }
    }

    /// <summary>
    /// Safe Windows 10/11 DWM dark titlebar, caption color, dynamic border accent &amp; DPI helpers.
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
        /// Applies dark titlebar, seamless obsidian caption color, rounded corners and luminous border accent on Windows 10/11.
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

        // Cached Brushes
        public SolidBrush TextPrimaryBrush { get; private set; }
        public SolidBrush TextSecondaryBrush { get; private set; }
        public SolidBrush TextMutedBrush { get; private set; }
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

        // Cached Pens
        public Pen CardBorderPen { get; private set; }
        public Pen CardBorderHoverPen { get; private set; }
        public Pen DividerPen { get; private set; }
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
                Font f = new Font("Cascadia Mono", pt, FontStyle.Regular);
                if (string.Equals(f.Name, "Cascadia Mono", StringComparison.OrdinalIgnoreCase))
                    return f;
                f.Dispose();
            }
            catch { }
            try
            {
                Font f = new Font("Consolas", pt, FontStyle.Regular);
                if (string.Equals(f.Name, "Consolas", StringComparison.OrdinalIgnoreCase))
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
            TitleFont = CreateUiFont(14.5f * fMul, FontStyle.Bold, false);
            VersionBadgeFont = CreateUiFont(7.6f * fMul, FontStyle.Regular, true);
            SubtitleFont = CreateUiFont(7.9f * fMul, FontStyle.Regular, false);
            HeroTitleFont = CreateUiFont(12.2f * fMul, FontStyle.Bold, false);
            HeroTitleCompactFont = CreateUiFont(10.2f * fMul, FontStyle.Bold, false);
            HeroPillFont = CreateUiFont(7.4f * fMul, FontStyle.Regular, true);
            HeroSubFont = CreateUiFont(8.15f * fMul, FontStyle.Regular, false);
            HeroMetaFont = CreateUiFont(7.45f * fMul, FontStyle.Regular, false);
            TileNameFont = CreateUiFont(8.55f * fMul, FontStyle.Regular, true);
            TileLatencyFont = CreateUiFont(8.2f * fMul, FontStyle.Regular, true);
            TileSubFont = CreateUiFont(7.25f * fMul, FontStyle.Regular, false);
            CtaFont = CreateUiFont(8.8f * fMul, FontStyle.Regular, true);
            StatusFont = CreateUiFont(8.1f * fMul, FontStyle.Regular, false);
            DrawerToggleFont = CreateUiFont(8.35f * fMul, FontStyle.Regular, true);
            MonoFont = CreateMonoFont(7.9f * fMul);

            TextPrimaryBrush = new SolidBrush(NetPulse7Theme.TextPrimary);
            TextSecondaryBrush = new SolidBrush(NetPulse7Theme.TextSecondary);
            TextMutedBrush = new SolidBrush(NetPulse7Theme.TextMuted);
            EmeraldBrush = new SolidBrush(NetPulse7Theme.Emerald);
            CyanBrush = new SolidBrush(NetPulse7Theme.Cyan);
            IndigoBrush = new SolidBrush(NetPulse7Theme.Indigo);
            AmberBrush = new SolidBrush(NetPulse7Theme.Amber);
            RoseBrush = new SolidBrush(NetPulse7Theme.Rose);
            EmeraldGlowBrush = new SolidBrush(Color.FromArgb(46, 0, 230, 168));
            CyanGlowBrush = new SolidBrush(Color.FromArgb(46, 56, 189, 248));
            IndigoGlowBrush = new SolidBrush(Color.FromArgb(48, 129, 140, 248));
            AmberGlowBrush = new SolidBrush(Color.FromArgb(46, 251, 191, 36));
            RoseGlowBrush = new SolidBrush(Color.FromArgb(46, 251, 113, 133));
            CardSubtleBrush = new SolidBrush(NetPulse7Theme.CardSubtle);

            CardBorderPen = new Pen(NetPulse7Theme.CardBorder, SF(1.0f));
            CardBorderHoverPen = new Pen(NetPulse7Theme.CardBorderHover, SF(1.0f));
            DividerPen = new Pen(NetPulse7Theme.Divider, SF(1.0f));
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
            if (c == NetPulse7Theme.Indigo) return IndigoGlowBrush;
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

            SafeDispose(TextPrimaryBrush); TextPrimaryBrush = null;
            SafeDispose(TextSecondaryBrush); TextSecondaryBrush = null;
            SafeDispose(TextMutedBrush); TextMutedBrush = null;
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

            SafeDispose(CardBorderPen); CardBorderPen = null;
            SafeDispose(CardBorderHoverPen); CardBorderHoverPen = null;
            SafeDispose(DividerPen); DividerPen = null;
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
    /// Crisp DPI-aware vector icons &amp; dynamic tray icon generator.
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
        /// Generates a crisp 32x32 anti-aliased NetPulse 7.0 tray/window icon:
        /// 0 = Idle, 1 = Active Emerald, 2 = VPN Sync Cyan, 3 = Anti-Cheat Game Mode (Wintun Indigo/Emerald).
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
                if (visualState == 1)
                {
                    borderColor = NetPulse7Theme.Emerald;
                    waveColor = NetPulse7Theme.Emerald;
                }
                else if (visualState == 2)
                {
                    borderColor = NetPulse7Theme.Cyan;
                    waveColor = NetPulse7Theme.Cyan;
                }
                else if (visualState == 3)
                {
                    borderColor = NetPulse7Theme.Indigo;
                    waveColor = NetPulse7Theme.Emerald;
                }
                else
                {
                    borderColor = NetPulse7Theme.TextMuted;
                    waveColor = NetPulse7Theme.TextSecondary;
                }

                Rectangle box = new Rectangle(2, 2, 28, 28);
                using (GraphicsPath path = CreateRoundedPath(box, 8))
                using (LinearGradientBrush bg = new LinearGradientBrush(
                    box,
                    Color.FromArgb(16, 26, 46),
                    Color.FromArgb(8, 13, 24),
                    LinearGradientMode.ForwardDiagonal))
                using (Pen border = new Pen(borderColor, 2.0f))
                using (Pen wavePen = new Pen(waveColor, 2.5f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(border, path);
                    wavePen.StartCap = LineCap.Round;
                    wavePen.EndCap = LineCap.Round;
                    wavePen.LineJoin = LineJoin.Round;
                    g.DrawLines(wavePen, new PointF[]
                    {
                        new PointF(6f, 17.5f),
                        new PointF(10.8f, 17.5f),
                        new PointF(13.8f, 8.8f),
                        new PointF(18.0f, 23.5f),
                        new PointF(21.4f, 14.5f),
                        new PointF(26.0f, 14.5f)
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
                new PointF(x + 13.8f * scale, cy - 5.6f * scale),
                new PointF(x + 11.2f * scale, cy + 5.6f * scale),
                new PointF(x + 5.8f * scale, cy + 2.0f * scale)
            };
            using (SolidBrush br = new SolidBrush(fillColor))
            using (Pen crease = new Pen(creaseColor, Math.Max(1.0f, 1.1f * scale)))
            {
                g.FillPolygon(br, plane);
                g.DrawLine(crease,
                    x + 5.8f * scale, cy + 2.0f * scale,
                    x + 11.4f * scale, cy - 3.3f * scale);
            }
        }

        public static void DrawServiceGlyph(Graphics g, TelemetryTileKind kind, RectangleF r, Color accent, float scale)
        {
            if (g == null || r.Width <= 2f || r.Height <= 2f) return;
            float cx = r.X + r.Width * 0.5f;
            float cy = r.Y + r.Height * 0.5f;

            if (kind == TelemetryTileKind.YouTube)
            {
                RectangleF box = new RectangleF(r.X + 0.5f * scale, r.Y + 2.0f * scale, r.Width - 1.0f * scale, r.Height - 4.0f * scale);
                using (GraphicsPath bp = CreateRoundedPathF(box, 3.0f * scale))
                using (Pen pen = new Pen(accent, 1.35f * scale))
                using (SolidBrush br = new SolidBrush(accent))
                {
                    g.DrawPath(pen, bp);
                    PointF[] tri = new PointF[]
                    {
                        new PointF(cx - 1.7f * scale, cy - 2.4f * scale),
                        new PointF(cx - 1.7f * scale, cy + 2.4f * scale),
                        new PointF(cx + 2.7f * scale, cy)
                    };
                    g.FillPolygon(br, tri);
                }
                return;
            }

            if (kind == TelemetryTileKind.Shorts)
            {
                using (SolidBrush br = new SolidBrush(accent))
                {
                    PointF[] bolt = new PointF[]
                    {
                        new PointF(cx + 1.2f * scale, r.Y + 1.2f * scale),
                        new PointF(cx - 3.8f * scale, cy + 0.6f * scale),
                        new PointF(cx + 0.2f * scale, cy + 0.6f * scale),
                        new PointF(cx - 1.4f * scale, r.Bottom - 1.2f * scale),
                        new PointF(cx + 3.8f * scale, cy - 0.8f * scale),
                        new PointF(cx - 0.2f * scale, cy - 0.8f * scale)
                    };
                    g.FillPolygon(br, bolt);
                }
                return;
            }

            if (kind == TelemetryTileKind.DiscordVoice)
            {
                using (Pen pen = new Pen(accent, 1.45f * scale))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    // Headset arc + mic dot
                    float rad = r.Width * 0.36f;
                    g.DrawArc(pen, cx - rad, cy - rad, rad * 2f, rad * 2f, 185f, 170f);
                    g.DrawLine(pen, cx - rad, cy + 0.2f * scale, cx - rad, cy + 3.2f * scale);
                    g.DrawLine(pen, cx + rad, cy + 0.2f * scale, cx + rad, cy + 3.2f * scale);
                    // Voice waves center
                    g.DrawLine(pen, cx, cy - 1.2f * scale, cx, cy + 3.8f * scale);
                    g.DrawLine(pen, cx - 2.3f * scale, cy + 0.4f * scale, cx - 2.3f * scale, cy + 2.4f * scale);
                    g.DrawLine(pen, cx + 2.3f * scale, cy + 0.4f * scale, cx + 2.3f * scale, cy + 2.4f * scale);
                }
                return;
            }

            if (kind == TelemetryTileKind.Telegram)
            {
                DrawTelegramPlane(g, r.X + 0.5f * scale, cy, 0.88f * scale, accent, NetPulse7Theme.CardBottom);
                return;
            }

            // GamesAntiCheat: crisp Shield + Spark
            using (Pen pen = new Pen(accent, 1.45f * scale))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                PointF[] shield = new PointF[]
                {
                    new PointF(cx, r.Y + 1.0f * scale),
                    new PointF(r.Right - 1.6f * scale, r.Y + 3.2f * scale),
                    new PointF(r.Right - 2.2f * scale, cy + 1.8f * scale),
                    new PointF(cx, r.Bottom - 1.0f * scale),
                    new PointF(r.X + 2.2f * scale, cy + 1.8f * scale),
                    new PointF(r.X + 1.6f * scale, r.Y + 3.2f * scale)
                };
                g.DrawPolygon(pen, shield);
                // Small check/bolt inside shield
                g.DrawLines(pen, new PointF[]
                {
                    new PointF(cx - 2.2f * scale, cy + 0.3f * scale),
                    new PointF(cx - 0.5f * scale, cy + 2.0f * scale),
                    new PointF(cx + 2.6f * scale, cy - 1.6f * scale)
                });
            }
        }

        public static void DrawButtonGlyph(Graphics g, PillGlyphKind kind, float cx, float cy, Color color, float scale)
        {
            if (g == null || kind == PillGlyphKind.None) return;
            if (kind == PillGlyphKind.Telegram)
            {
                DrawTelegramPlane(g, cx - 6.0f * scale, cy, 0.82f * scale, color, NetPulse7Theme.CardBottom);
                return;
            }

            using (Pen pen = new Pen(color, 1.45f * scale))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;

                if (kind == PillGlyphKind.Probe)
                {
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx - 5.5f * scale, cy + 0.8f * scale),
                        new PointF(cx - 2.4f * scale, cy + 0.8f * scale),
                        new PointF(cx - 0.6f * scale, cy - 4.0f * scale),
                        new PointF(cx + 1.6f * scale, cy + 3.8f * scale),
                        new PointF(cx + 3.4f * scale, cy - 0.8f * scale),
                        new PointF(cx + 5.5f * scale, cy - 0.8f * scale)
                    });
                }
                else if (kind == PillGlyphKind.Refresh)
                {
                    float r = 4.5f * scale;
                    g.DrawArc(pen, cx - r, cy - r, r * 2f, r * 2f, -45f, 285f);
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx + 1.6f * scale, cy - 5.0f * scale),
                        new PointF(cx + 4.7f * scale, cy - 3.8f * scale),
                        new PointF(cx + 3.3f * scale, cy - 0.8f * scale)
                    });
                }
                else if (kind == PillGlyphKind.Copy)
                {
                    float s = 4.2f * scale;
                    g.DrawRectangle(pen, cx - s, cy - s + 1.4f * scale, s * 1.45f, s * 1.65f);
                    g.DrawLines(pen, new PointF[]
                    {
                        new PointF(cx - s + 2.2f * scale, cy - s + 1.4f * scale),
                        new PointF(cx - s + 2.2f * scale, cy - s - 0.6f * scale),
                        new PointF(cx + s, cy - s - 0.6f * scale),
                        new PointF(cx + s, cy + s - 0.4f * scale),
                        new PointF(cx + s - 1.8f * scale, cy + s - 0.4f * scale)
                    });
                }
            }
        }

        public static void DrawSlidersGlyph(Graphics g, float cx, float cy, Color color, float scale)
        {
            if (g == null) return;
            using (Pen pen = new Pen(color, 1.35f * scale))
            using (SolidBrush br = new SolidBrush(color))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                float hw = 5.2f * scale;
                float y1 = cy - 2.6f * scale;
                float y2 = cy + 2.6f * scale;
                g.DrawLine(pen, cx - hw, y1, cx + hw, y1);
                g.DrawLine(pen, cx - hw, y2, cx + hw, y2);
                float d = 3.2f * scale;
                g.FillEllipse(br, cx - 2.6f * scale - d * 0.5f, y1 - d * 0.5f, d, d);
                g.FillEllipse(br, cx + 2.4f * scale - d * 0.5f, y2 - d * 0.5f, d, d);
            }
        }
    }

    /// <summary>
    /// High-craft GDI+ Renderer for NetPulse 7.0 main canvas components.
    /// Every geometry helper validates positive bounds before constructing gradients (0x0 safe).
    /// </summary>
    public static class NetPulse7Renderer
    {
        public static void FillRoundedSolid(Graphics g, Rectangle r, int radius, Color fill, Color border, float borderWidth)
        {
            if (g == null || r.Width <= 1 || r.Height <= 1) return;
            using (GraphicsPath path = NetPulse7Icons.CreateRoundedPath(r, radius))
            using (SolidBrush brush = new SolidBrush(fill))
            using (Pen pen = new Pen(border, borderWidth))
            {
                g.FillPath(brush, path);
                g.DrawPath(pen, path);
            }
        }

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
            if (g == null || r.Width <= 1 || r.Height <= 1) return;
            using (GraphicsPath path = NetPulse7Icons.CreateRoundedPath(r, radius))
            using (LinearGradientBrush grad = new LinearGradientBrush(r, topColor, bottomColor, LinearGradientMode.Vertical))
            using (Pen pen = new Pen(borderColor, borderWidth))
            {
                g.FillPath(grad, path);
                g.DrawPath(pen, path);
            }

            if (drawTopSheen && sheenPen != null && r.Width > radius * 2 + 4)
            {
                int inset = Math.Max(6, radius);
                g.DrawLine(sheenPen, r.X + inset, r.Y + 1, r.Right - inset, r.Y + 1);
            }
        }

        public static void DrawObsidianCanvas(
            Graphics g,
            Rectangle clientRect,
            PowerHeroVisualState heroState,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || clientRect.Width <= 1 || clientRect.Height <= 1) return;

            using (LinearGradientBrush bgBrush = new LinearGradientBrush(
                clientRect,
                NetPulse7Theme.BgTop,
                NetPulse7Theme.BgBottom,
                LinearGradientMode.Vertical))
            {
                ColorBlend blend = new ColorBlend(3);
                blend.Colors = new Color[] { NetPulse7Theme.BgTop, NetPulse7Theme.BgMid, NetPulse7Theme.BgBottom };
                blend.Positions = new float[] { 0.0f, 0.45f, 1.0f };
                bgBrush.InterpolationColors = blend;
                g.FillRectangle(bgBrush, clientRect);
            }

            // Ambient radial top aurora glow matching current engine state
            Rectangle glowRect = new Rectangle(-res.S(48), -res.S(95), clientRect.Width + res.S(96), res.S(230));
            if (glowRect.Width > 2 && glowRect.Height > 2)
            {
                Color aurora;
                if (heroState == PowerHeroVisualState.ActiveKernel)
                {
                    aurora = Color.FromArgb(30, 0, 230, 168);
                }
                else if (heroState == PowerHeroVisualState.ActiveGameWintun)
                {
                    aurora = Color.FromArgb(32, 92, 168, 255);
                }
                else if (heroState == PowerHeroVisualState.ActiveVpnSync || heroState == PowerHeroVisualState.Busy)
                {
                    aurora = Color.FromArgb(28, 56, 189, 248);
                }
                else if (heroState == PowerHeroVisualState.ActiveFallbackProxy)
                {
                    aurora = Color.FromArgb(24, 251, 191, 36);
                }
                else
                {
                    aurora = Color.FromArgb(18, 56, 189, 248);
                }

                using (GraphicsPath gp = new GraphicsPath())
                {
                    gp.AddEllipse(glowRect);
                    using (PathGradientBrush pgb = new PathGradientBrush(gp))
                    {
                        pgb.CenterColor = aurora;
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, 9, 13, 22) };
                        g.FillPath(pgb, gp);
                    }
                }
            }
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
            if (g == null || res == null || !res.IsReady || clientWidth <= res.S(120)) return;

            int margin = res.S(22);
            bool activeEmerald = (heroState == PowerHeroVisualState.ActiveKernel);
            bool activeGame = (heroState == PowerHeroVisualState.ActiveGameWintun);
            bool activeCyan = (heroState == PowerHeroVisualState.ActiveVpnSync || heroState == PowerHeroVisualState.Busy);
            bool activeAmber = (heroState == PowerHeroVisualState.ActiveFallbackProxy);
            bool isRunning = (heroState != PowerHeroVisualState.Off);

            Color accent = activeEmerald
                ? NetPulse7Theme.Emerald
                : (activeGame
                    ? NetPulse7Theme.Indigo
                    : (activeAmber ? NetPulse7Theme.Amber : NetPulse7Theme.Cyan));

            // Glowing vector pulse emblem
            Rectangle logoRect = new Rectangle(margin, res.S(16), res.S(34), res.S(34));
            if (isRunning)
            {
                Rectangle halo = Rectangle.Inflate(logoRect, res.S(3), res.S(3));
                using (GraphicsPath hp = NetPulse7Icons.CreateRoundedPath(halo, res.S(12)))
                using (Pen hPen = new Pen(Color.FromArgb(44, accent.R, accent.G, accent.B), res.SF(2.5f)))
                {
                    g.DrawPath(hPen, hp);
                }
            }

            FillRoundedSolid(
                g,
                logoRect,
                res.S(10),
                Color.FromArgb(isRunning ? 32 : 22, accent.R, accent.G, accent.B),
                isRunning ? accent : NetPulse7Theme.CardBorderHover,
                res.SF(1.2f));
            NetPulse7Icons.DrawPulseWave(
                g,
                new RectangleF(logoRect.X + res.SF(3.5f), logoRect.Y + res.SF(3.5f), logoRect.Width - res.SF(7f), logoRect.Height - res.SF(7f)),
                isRunning ? accent : NetPulse7Theme.Cyan,
                res.SF(2.0f));

            string title = string.IsNullOrEmpty(productName) ? "NetPulse" : productName;
            string ver = string.IsNullOrEmpty(shortVersion) ? "7.0" : shortVersion;
            int textX = margin + res.S(44);
            g.DrawString(title, res.TitleFont, res.TextPrimaryBrush, textX, res.S(12));

            int titleW = (int)Math.Ceiling(g.MeasureString(title, res.TitleFont).Width);
            Rectangle verPill = new Rectangle(textX + titleW + res.S(4), res.S(17), res.S(36), res.S(19));
            FillRoundedSolid(
                g,
                verPill,
                res.S(9),
                Color.FromArgb(28, accent.R, accent.G, accent.B),
                Color.FromArgb(110, accent.R, accent.G, accent.B),
                res.SF(1.0f));
            g.DrawString(ver, res.VersionBadgeFont, res.ResolveBrushForColor(accent), verPill, res.CenterFormat);

            g.DrawString(
                "0 мс в играх · YouTube, Discord и Telegram без задержек",
                res.SubtitleFont,
                res.TextMutedBrush,
                new RectangleF(textX, res.S(39), Math.Max(res.S(120), clientWidth - margin - textX), res.S(18)),
                res.LeftTrimFormat);

            // Admin elevation pill (ONLY shown when running without Administrator rights)
            if (!isAdmin && elevateBounds.Width > 2 && elevateBounds.Height > 2)
            {
                Color elevFill = elevateHovered ? Color.FromArgb(72, 52, 18) : Color.FromArgb(48, 35, 14);
                FillRoundedSolid(g, elevateBounds, res.S(11), elevFill, NetPulse7Theme.Amber, res.SF(1.0f));
                g.DrawString("Админ", res.VersionBadgeFont, res.AmberBrush, elevateBounds, res.CenterFormat);
            }

            // Right-aligned live status pill
            int pillW = res.S(104);
            Rectangle statusPill = new Rectangle(clientWidth - margin - pillW, res.S(17), pillW, res.S(24));
            Color pillFill;
            Color pillBorder;
            Brush pillBrush;

            if (activeCyan)
            {
                pillFill = Color.FromArgb(34, 56, 189, 248);
                pillBorder = NetPulse7Theme.Cyan;
                pillBrush = res.CyanBrush;
            }
            else if (activeGame)
            {
                pillFill = Color.FromArgb(36, 129, 140, 248);
                pillBorder = NetPulse7Theme.Indigo;
                pillBrush = res.IndigoBrush;
            }
            else if (activeEmerald)
            {
                pillFill = Color.FromArgb(34, 0, 230, 168);
                pillBorder = NetPulse7Theme.Emerald;
                pillBrush = res.EmeraldBrush;
            }
            else if (activeAmber)
            {
                pillFill = Color.FromArgb(34, 251, 191, 36);
                pillBorder = NetPulse7Theme.Amber;
                pillBrush = res.AmberBrush;
            }
            else
            {
                pillFill = Color.FromArgb(24, 100, 116, 139);
                pillBorder = NetPulse7Theme.CardBorder;
                pillBrush = res.TextSecondaryBrush;
            }

            FillRoundedSolid(g, statusPill, res.S(12), pillFill, pillBorder, res.SF(1.1f));
            g.DrawString(statusPillText ?? "○ ВЫКЛЮЧЕН", res.VersionBadgeFont, pillBrush, statusPill, res.CenterFormat);
        }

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
            bool gameWintun = (model.State == PowerHeroVisualState.ActiveGameWintun);
            bool fallbackProxy = (model.State == PowerHeroVisualState.ActiveFallbackProxy);
            bool activeKernel = (model.State == PowerHeroVisualState.ActiveKernel);
            bool isOn = (model.State != PowerHeroVisualState.Off && !busy);

            Color accent;
            Color gradTop;
            Color gradBottom;

            if (busy || vpnSync)
            {
                accent = NetPulse7Theme.Cyan;
                gradTop = hover ? Color.FromArgb(17, 50, 76) : Color.FromArgb(13, 39, 60);
                gradBottom = Color.FromArgb(9, 23, 40);
            }
            else if (gameWintun)
            {
                accent = NetPulse7Theme.Emerald;
                gradTop = hover ? Color.FromArgb(22, 46, 74) : Color.FromArgb(17, 37, 60);
                gradBottom = Color.FromArgb(11, 24, 42);
            }
            else if (activeKernel)
            {
                accent = NetPulse7Theme.Emerald;
                gradTop = hover ? Color.FromArgb(15, 64, 56) : Color.FromArgb(12, 50, 45);
                gradBottom = Color.FromArgb(9, 28, 32);
            }
            else if (fallbackProxy)
            {
                accent = NetPulse7Theme.Amber;
                gradTop = hover ? Color.FromArgb(52, 42, 22) : Color.FromArgb(40, 33, 18);
                gradBottom = Color.FromArgb(20, 20, 28);
            }
            else
            {
                accent = hover ? NetPulse7Theme.Cyan : NetPulse7Theme.TextSecondary;
                gradTop = hover ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop;
                gradBottom = hover ? NetPulse7Theme.CardHoverBottom : NetPulse7Theme.CardBottom;
            }

            // Soft dual luminous outer halo when protection is active
            if (isOn)
            {
                Color haloTint = gameWintun ? NetPulse7Theme.Indigo : accent;
                Rectangle outerHalo = Rectangle.Inflate(bounds, res.S(5), res.S(5));
                using (GraphicsPath hp1 = NetPulse7Icons.CreateRoundedPath(outerHalo, res.S(23)))
                using (Pen p1 = new Pen(Color.FromArgb(22, haloTint.R, haloTint.G, haloTint.B), res.SF(5.0f)))
                {
                    g.DrawPath(p1, hp1);
                }
                Rectangle innerHalo = Rectangle.Inflate(bounds, res.S(2), res.S(2));
                using (GraphicsPath hp2 = NetPulse7Icons.CreateRoundedPath(innerHalo, res.S(20)))
                using (Pen p2 = new Pen(Color.FromArgb(48, accent.R, accent.G, accent.B), res.SF(2.0f)))
                {
                    g.DrawPath(p2, hp2);
                }
            }

            Color cardBorder = (isOn || busy) ? accent : (hover ? NetPulse7Theme.Cyan : NetPulse7Theme.CardBorder);
            FillRoundedGradient(
                g,
                bounds,
                res.S(18),
                gradTop,
                gradBottom,
                cardBorder,
                res.SF(isOn ? 1.55f : 1.1f),
                true,
                res.TopSheenPen);

            // Tactile Animated Power Orb on the left
            int orbSize = res.S(70);
            int orbPadX = res.S(20);
            int orbY = bounds.Y + (bounds.Height - orbSize) / 2;
            if (model.IsPressed) orbY += 1;
            Rectangle orb = new Rectangle(bounds.X + orbPadX, orbY, orbSize, orbSize);

            // Subtle breathing radial pulse ring when active (zero CPU when idle/minimized)
            if (isOn || busy)
            {
                float phase = model.PulsePhase;
                if (phase < 0f) phase = 0f;
                if (phase > 1f) phase = phase - (float)Math.Floor(phase);

                float expand = res.SF(3.0f + phase * 10.0f);
                int pulseAlpha = (int)Math.Round((1.0f - phase) * 85.0f);
                if (pulseAlpha > 4)
                {
                    RectangleF pulseRect = new RectangleF(
                        orb.X - expand,
                        orb.Y - expand,
                        orb.Width + expand * 2f,
                        orb.Height + expand * 2f);
                    using (Pen pulsePen = new Pen(Color.FromArgb(pulseAlpha, accent.R, accent.G, accent.B), res.SF(1.6f)))
                    {
                        g.DrawEllipse(pulsePen, pulseRect);
                    }
                }
            }

            // Ambient orb glow aura
            if (isOn || hover || busy)
            {
                Rectangle aura = Rectangle.Inflate(orb, res.S(6), res.S(6));
                using (GraphicsPath auraPath = new GraphicsPath())
                {
                    auraPath.AddEllipse(aura);
                    using (PathGradientBrush pgb = new PathGradientBrush(auraPath))
                    {
                        pgb.CenterColor = Color.FromArgb(hover ? 76 : 56, accent.R, accent.G, accent.B);
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, accent.R, accent.G, accent.B) };
                        g.FillPath(pgb, auraPath);
                    }
                }
            }

            // Orb body with subtle metallic radial depth
            Color orbTop = isOn
                ? Color.FromArgb(56, accent.R, accent.G, accent.B)
                : (hover ? Color.FromArgb(36, 56, 189, 248) : Color.FromArgb(24, 40, 66));
            Color orbBot = isOn
                ? Color.FromArgb(22, accent.R, accent.G, accent.B)
                : Color.FromArgb(14, 22, 38);

            using (LinearGradientBrush orbBg = new LinearGradientBrush(orb, orbTop, orbBot, LinearGradientMode.Vertical))
            using (Pen orbRing = new Pen(isOn || busy ? accent : (hover ? NetPulse7Theme.Cyan : NetPulse7Theme.CardBorderHover), res.SF(2.2f)))
            {
                g.FillEllipse(orbBg, orb);
                g.DrawEllipse(orbRing, orb);
            }

            // Inner specular ring
            Rectangle innerOrb = Rectangle.Inflate(orb, -res.S(4), -res.S(4));
            using (Pen innerPen = new Pen(Color.FromArgb(28, 255, 255, 255), res.SF(1.0f)))
            {
                g.DrawEllipse(innerPen, innerOrb);
            }

            // Rotating busy indicator arc OR crisp Power Symbol
            using (Pen symPen = new Pen(isOn || busy ? accent : (hover ? NetPulse7Theme.Cyan : NetPulse7Theme.TextPrimary), res.SF(2.4f)))
            {
                symPen.StartCap = LineCap.Round;
                symPen.EndCap = LineCap.Round;
                Rectangle arcRect = new Rectangle(orb.X + res.S(19), orb.Y + res.S(20), res.S(32), res.S(32));
                if (busy)
                {
                    float startAngle = (model.PulsePhase * 360f) % 360f;
                    g.DrawArc(symPen, arcRect, startAngle, 250f);
                }
                else
                {
                    g.DrawArc(symPen, arcRect, -56f, 292f);
                    float stemX = orb.X + orb.Width * 0.5f;
                    g.DrawLine(symPen, stemX, orb.Y + res.S(15), stemX, orb.Y + res.S(32));
                }
            }

            // Right Content Block inside Hero Card
            int textX = orb.Right + res.S(18);
            int textW = Math.Max(res.S(140), bounds.Right - textX - res.S(16));

            // Sleek Engine Pill (e.g. "Единый драйвер · Wintun" / "VPN-синхронизация")
            string pillText = string.IsNullOrEmpty(model.EnginePillText) ? "Единый драйвер · Wintun" : model.EnginePillText;
            SizeF pillMeasure = g.MeasureString(pillText, res.HeroPillFont);
            int pillW = Math.Min(textW, (int)Math.Ceiling(pillMeasure.Width) + res.S(20));
            Rectangle enginePill = new Rectangle(textX, bounds.Y + res.S(16), pillW, res.S(20));
            Color pillAccent = gameWintun ? NetPulse7Theme.Indigo : (isOn || busy ? accent : NetPulse7Theme.TextSecondary);

            FillRoundedSolid(
                g,
                enginePill,
                res.S(10),
                Color.FromArgb(isOn || busy ? 30 : 20, pillAccent.R, pillAccent.G, pillAccent.B),
                Color.FromArgb(isOn || busy ? 115 : 64, pillAccent.R, pillAccent.G, pillAccent.B),
                res.SF(1.0f));
            g.DrawString(pillText, res.HeroPillFont, res.ResolveBrushForColor(pillAccent), enginePill, res.CenterFormat);

            // Main Hero Status Headline
            string mainTitle = model.MainTitle ?? "ЗАЩИТА ВЫКЛЮЧЕНА";
            Font titleFont = (g.MeasureString(mainTitle, res.HeroTitleFont).Width <= textW)
                ? res.HeroTitleFont
                : res.HeroTitleCompactFont;
            Brush titleBrush = (isOn || busy) ? res.ResolveBrushForColor(accent) : res.TextPrimaryBrush;
            g.DrawString(mainTitle, titleFont, titleBrush,
                new RectangleF(textX, bounds.Y + res.S(42), textW, res.S(26)), res.LeftMidTrimFormat);

            // SubLine + MetaLine
            string subLine = model.SubLine ?? "";
            Font subFont = (g.MeasureString(subLine, res.HeroSubFont).Width <= textW)
                ? res.HeroSubFont
                : res.HeroMetaFont;
            g.DrawString(subLine, subFont, res.TextSecondaryBrush,
                new RectangleF(textX, bounds.Y + res.S(70), textW, res.S(19)), res.LeftMidTrimFormat);

            string metaLine = model.MetaLine ?? "";
            Brush metaBrush = isOn ? res.CyanBrush : res.TextMutedBrush;
            g.DrawString(metaLine, res.HeroMetaFont, metaBrush,
                new RectangleF(textX, bounds.Y + res.S(91), textW, res.S(18)), res.LeftMidTrimFormat);
        }

        /// <summary>
        /// Draws the 5 flagship telemetry tiles: 2x2 live service cards (YouTube, Shorts, Discord Voice, Telegram)
        /// with sparklines/quality bars + full-width bottom Games/Anti-Cheat live strip.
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
            if (g == null || res == null || !res.IsReady || gridBounds.Width <= 20 || gridBounds.Height <= 20) return;

            int gap = res.S(9);
            int stripH = res.S(44);
            int topGridH = Math.Max(res.S(80), gridBounds.Height - stripH - gap);
            int tileH = Math.Max(res.S(36), (topGridH - gap) / 2);
            int colW = (gridBounds.Width - gap) / 2;
            int rightW = gridBounds.Width - colW - gap;

            Rectangle rYt = new Rectangle(gridBounds.X, gridBounds.Y, colW, tileH);
            Rectangle rShorts = new Rectangle(gridBounds.X + colW + gap, gridBounds.Y, rightW, tileH);
            Rectangle rDisc = new Rectangle(gridBounds.X, gridBounds.Y + tileH + gap, colW, tileH);
            Rectangle rTg = new Rectangle(gridBounds.X + colW + gap, gridBounds.Y + tileH + gap, rightW, tileH);
            Rectangle rGames = new Rectangle(gridBounds.X, gridBounds.Y + topGridH + gap, gridBounds.Width, stripH);

            DrawServiceTelemetryTile(g, rYt, yt, isHovered, res);
            DrawServiceTelemetryTile(g, rShorts, shorts, isHovered, res);
            DrawServiceTelemetryTile(g, rDisc, discordVoice, isHovered, res);
            DrawServiceTelemetryTile(g, rTg, telegram, isHovered, res);
            DrawGamesAntiCheatStrip(g, rGames, gamesStrip, isHovered, res);
        }

        private static void DrawServiceTelemetryTile(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            bool hovered,
            NetPulse7ResourceCache res)
        {
            if (data == null || r.Width <= 4 || r.Height <= 4) return;

            Color qualityColor = NetPulse7Theme.GetLatencyQualityColor(data.LatencyMs, data.Health);
            Color borderColor = hovered
                ? NetPulse7Theme.CardBorderHover
                : (data.Health == TelemetryTileHealth.Healthy
                    ? Color.FromArgb(58, qualityColor.R, qualityColor.G, qualityColor.B)
                    : NetPulse7Theme.CardBorder);

            FillRoundedGradient(
                g,
                r,
                res.S(13),
                hovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop,
                hovered ? NetPulse7Theme.CardHoverBottom : NetPulse7Theme.CardBottom,
                borderColor,
                res.SF(1.0f),
                true,
                res.TopSheenPen);

            int padX = res.S(11);
            int padY = res.S(9);

            // Service vector icon + title on top-left
            RectangleF iconRect = new RectangleF(r.X + padX, r.Y + padY + res.SF(1f), res.SF(15f), res.SF(15f));
            NetPulse7Icons.DrawServiceGlyph(g, data.Kind, iconRect, qualityColor, res.Scale);

            // Status glowing dot + latency text aligned tightly on top-right
            string statusStr = data.StatusText ?? "Ожидание";
            SizeF statusSz = g.MeasureString(statusStr, res.TileLatencyFont);
            int textW = Math.Min(r.Width / 2, (int)Math.Ceiling(statusSz.Width) + res.S(2));
            int dotSz = res.S(6);
            int dotGap = res.S(6);
            int badgeW = dotSz + dotGap + textW;
            Rectangle badgeRect = new Rectangle(r.Right - padX - badgeW, r.Y + padY - res.S(1), badgeW, res.S(19));

            int nameX = r.X + padX + res.S(20);
            int nameW = Math.Max(res.S(40), badgeRect.Left - nameX - res.S(6));
            g.DrawString(data.Title ?? "", res.TileNameFont, res.TextPrimaryBrush,
                new RectangleF(nameX, r.Y + padY - res.S(1), nameW, res.S(19)), res.LeftMidTrimFormat);

            float dotX = badgeRect.X;
            float dotY = badgeRect.Y + (badgeRect.Height - dotSz) * 0.5f;
            SolidBrush glow = res.ResolveGlowBrushForColor(qualityColor);
            if (glow != null && data.Health != TelemetryTileHealth.Unknown)
            {
                float hp = res.SF(2.5f);
                g.FillEllipse(glow, dotX - hp, dotY - hp, dotSz + hp * 2f, dotSz + hp * 2f);
            }
            g.FillEllipse(res.ResolveBrushForColor(qualityColor), dotX, dotY, dotSz, dotSz);
            g.DrawString(statusStr, res.TileLatencyFont, res.ResolveBrushForColor(qualityColor),
                new RectangleF(dotX + dotSz + dotGap, badgeRect.Y, Math.Max(res.S(20), badgeRect.Right - (dotX + dotSz + dotGap)), badgeRect.Height),
                res.LeftMidTrimFormat);

            // Bottom strip: subtle caption left + micro-sparkline / quality bars right
            int bottomY = r.Bottom - res.S(21);
            int vizW = res.S(64);
            int vizH = res.S(13);
            Rectangle vizRect = new Rectangle(r.Right - padX - vizW, bottomY + res.S(1), vizW, vizH);

            int subW = Math.Max(res.S(40), vizRect.Left - (r.X + padX) - res.S(6));
            g.DrawString(data.SubText ?? "", res.TileSubFont, res.TextMutedBrush,
                new RectangleF(r.X + padX, bottomY, subW, res.S(16)), res.LeftMidTrimFormat);

            DrawSparklineOrQualityBars(g, vizRect, data, qualityColor, res.Scale);
        }

        private static void DrawSparklineOrQualityBars(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            Color qualityColor,
            float scale)
        {
            if (r.Width <= 8 || r.Height <= 4) return;

            if (data.SampleCount >= 2 && data.Health != TelemetryTileHealth.Unknown && data.Health != TelemetryTileHealth.Down)
            {
                int[] samples = new int[TelemetryTileData.MaxSparklineSamples];
                int n = data.CopyRecentSamples(samples);
                if (n >= 2)
                {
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
                        // Lower latency = higher curve (better)
                        float py = r.Bottom - 2f - (1.0f - norm * 0.72f) * (r.Height - 4f);
                        pts[i] = new PointF(r.X + t * (r.Width - 2f) + 1f, py);
                    }

                    using (GraphicsPath area = new GraphicsPath())
                    {
                        area.AddLines(pts);
                        area.AddLine(pts[n - 1].X, r.Bottom, pts[0].X, r.Bottom);
                        area.CloseFigure();
                        using (LinearGradientBrush fill = new LinearGradientBrush(
                            r,
                            Color.FromArgb(62, qualityColor.R, qualityColor.G, qualityColor.B),
                            Color.FromArgb(4, qualityColor.R, qualityColor.G, qualityColor.B),
                            LinearGradientMode.Vertical))
                        {
                            g.FillPath(fill, area);
                        }
                    }

                    using (Pen linePen = new Pen(qualityColor, Math.Max(1.2f, 1.45f * scale)))
                    {
                        linePen.StartCap = LineCap.Round;
                        linePen.EndCap = LineCap.Round;
                        linePen.LineJoin = LineJoin.Round;
                        g.DrawLines(linePen, pts);
                    }
                    return;
                }
            }

            // Sleek 4-segment latency quality bars
            int bars = 4;
            int activeBars = NetPulse7Theme.GetLatencyQualityBars(data.LatencyMs, data.Health);
            int barGap = Math.Max(2, (int)Math.Round(3f * scale));
            int barW = Math.Max(4, (r.Width - barGap * (bars - 1)) / bars);
            int totalW = barW * bars + barGap * (bars - 1);
            int startX = r.Right - totalW;

            using (SolidBrush inactiveBr = new SolidBrush(Color.FromArgb(32, 100, 116, 139)))
            using (SolidBrush activeBr = new SolidBrush(qualityColor))
            {
                for (int i = 0; i < bars; i++)
                {
                    float frac = 0.36f + (i * 0.21f);
                    int bh = Math.Max(3, (int)Math.Round(r.Height * frac));
                    int bx = startX + i * (barW + barGap);
                    int by = r.Bottom - bh;
                    Rectangle br = new Rectangle(bx, by, barW, bh);
                    using (GraphicsPath bp = NetPulse7Icons.CreateRoundedPath(br, Math.Max(1, (int)Math.Round(2f * scale))))
                    {
                        g.FillPath(i < activeBars ? activeBr : inactiveBr, bp);
                    }
                }
            }
        }

        /// <summary>
        /// Computes the exact available pixel width for the Games/Anti-Cheat strip title and subtitle
        /// given the strip bounds and right-aligned status badge text.
        /// </summary>
        public static int ComputeGamesStripAvailableTitleWidth(
            Graphics g,
            Rectangle stripBounds,
            string badgeText,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || stripBounds.Width <= 10) return 0;
            int padX = res.S(12);
            string effectiveBadge = badgeText ?? "0 мс · Прямой канал";
            SizeF badgeSz = g.MeasureString(effectiveBadge, res.HeroPillFont);
            int badgeW = Math.Min(stripBounds.Width / 2 + res.S(56), (int)Math.Ceiling(badgeSz.Width) + res.S(28));
            int badgeLeft = stripBounds.Right - padX - badgeW;
            int titleX = stripBounds.X + padX + res.S(24);
            return Math.Max(res.S(60), badgeLeft - titleX - res.S(8));
        }

        private static void DrawGamesAntiCheatStrip(
            Graphics g,
            Rectangle r,
            TelemetryTileData data,
            bool hovered,
            NetPulse7ResourceCache res)
        {
            if (data == null || r.Width <= 10 || r.Height <= 6) return;

            bool isAcWintun = data.IsAntiCheatWintun;
            Color accent = isAcWintun
                ? NetPulse7Theme.Indigo
                : NetPulse7Theme.GetLatencyQualityColor(data.LatencyMs, data.Health);

            Color borderColor = hovered
                ? NetPulse7Theme.CardBorderHover
                : (data.Health == TelemetryTileHealth.Healthy
                    ? Color.FromArgb(72, accent.R, accent.G, accent.B)
                    : NetPulse7Theme.CardBorder);

            FillRoundedGradient(
                g,
                r,
                res.S(12),
                hovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop,
                hovered ? NetPulse7Theme.CardHoverBottom : NetPulse7Theme.CardBottom,
                borderColor,
                res.SF(1.0f),
                true,
                res.TopSheenPen);

            int padX = res.S(12);
            RectangleF iconRect = new RectangleF(r.X + padX, r.Y + (r.Height - res.SF(18f)) * 0.5f, res.SF(18f), res.SF(18f));
            NetPulse7Icons.DrawServiceGlyph(g, TelemetryTileKind.GamesAntiCheat, iconRect, accent, res.Scale);

            string badgeText = data.StatusText ?? "0 мс · Прямой канал";
            SizeF badgeSz = g.MeasureString(badgeText, res.HeroPillFont);
            int badgeW = Math.Min(r.Width / 2 + res.S(56), (int)Math.Ceiling(badgeSz.Width) + res.S(28));
            Rectangle badgeRect = new Rectangle(r.Right - padX - badgeW, r.Y + (r.Height - res.S(24)) / 2, badgeW, res.S(24));

            FillRoundedSolid(
                g,
                badgeRect,
                res.S(11),
                Color.FromArgb(data.Health == TelemetryTileHealth.Unknown ? 18 : 30, accent.R, accent.G, accent.B),
                Color.FromArgb(data.Health == TelemetryTileHealth.Unknown ? 54 : 112, accent.R, accent.G, accent.B),
                res.SF(1.0f));

            int dotSz = res.S(6);
            float dotX = badgeRect.X + res.S(9);
            float dotY = badgeRect.Y + (badgeRect.Height - dotSz) * 0.5f;
            g.FillEllipse(res.ResolveBrushForColor(accent), dotX, dotY, dotSz, dotSz);

            g.DrawString(
                badgeText,
                res.HeroPillFont,
                res.ResolveBrushForColor(accent),
                new RectangleF(dotX + dotSz + res.S(5), badgeRect.Y, Math.Max(res.S(30), badgeRect.Right - (dotX + dotSz + res.S(9))), badgeRect.Height),
                res.LeftMidTrimFormat);

            int titleX = r.X + padX + res.S(24);
            int titleW = Math.Max(res.S(60), badgeRect.Left - titleX - res.S(8));
            g.DrawString(
                data.Title ?? "Игры / Античиты",
                res.TileNameFont,
                res.TextPrimaryBrush,
                new RectangleF(titleX, r.Y + res.S(5), titleW, res.S(17)),
                res.LeftMidTrimFormat);
            g.DrawString(
                data.SubText ?? NetPulse7Theme.GamesStripSubtitle,
                res.TileSubFont,
                res.TextMutedBrush,
                new RectangleF(titleX, r.Y + res.S(22), titleW, res.S(15)),
                res.LeftMidTrimFormat);
        }

        public static void DrawTelegramCtaButton(
            Graphics g,
            Rectangle bounds,
            bool hovered,
            string rightHint,
            NetPulse7ResourceCache res)
        {
            if (g == null || res == null || !res.IsReady || bounds.Width <= 4 || bounds.Height <= 4) return;

            Color fillTop = hovered ? Color.FromArgb(20, 58, 102) : Color.FromArgb(14, 38, 70);
            Color fillBot = hovered ? Color.FromArgb(14, 42, 76) : Color.FromArgb(10, 27, 50);
            Color border = hovered ? NetPulse7Theme.Cyan : Color.FromArgb(46, 102, 162);

            if (hovered)
            {
                Rectangle glow = Rectangle.Inflate(bounds, res.S(2), res.S(2));
                using (GraphicsPath gp = NetPulse7Icons.CreateRoundedPath(glow, res.S(15)))
                using (Pen gPen = new Pen(Color.FromArgb(42, 56, 189, 248), res.SF(3.0f)))
                {
                    g.DrawPath(gPen, gp);
                }
            }

            FillRoundedGradient(g, bounds, res.S(13), fillTop, fillBot, border, res.SF(hovered ? 1.3f : 1.05f), true, res.TopSheenPen);

            string label = "Подключить Telegram";
            SizeF labelSz = g.MeasureString(label, res.CtaFont);
            int iconW = res.S(16);
            int gap = res.S(9);
            float cy = bounds.Y + bounds.Height * 0.5f;

            bool showHint = !string.IsNullOrEmpty(rightHint) && bounds.Width >= res.S(340);
            int hintPillW = showHint
                ? Math.Max(res.S(92), (int)Math.Ceiling(g.MeasureString(rightHint, res.HeroPillFont).Width) + res.S(18))
                : 0;
            int hintReserve = showHint ? (hintPillW + res.S(14)) : 0;
            float contentW = iconW + gap + labelSz.Width;
            float startX = bounds.X + Math.Max(res.S(16), (bounds.Width - hintReserve - contentW) * 0.5f);

            NetPulse7Icons.DrawTelegramPlane(
                g,
                startX,
                cy,
                res.Scale,
                hovered ? NetPulse7Theme.Cyan : Color.FromArgb(220, 56, 189, 248),
                fillBot);

            float textX = startX + iconW + gap;
            float availW = Math.Max(res.S(60), bounds.Right - hintReserve - textX - res.S(8));
            g.DrawString(label, res.CtaFont, res.TextPrimaryBrush,
                new RectangleF(textX, bounds.Y, availW, bounds.Height), res.LeftMidTrimFormat);

            if (showHint)
            {
                Rectangle hintPill = new Rectangle(bounds.Right - res.S(12) - hintPillW, bounds.Y + (bounds.Height - res.S(22)) / 2, hintPillW, res.S(22));
                FillRoundedSolid(g, hintPill, res.S(11), Color.FromArgb(32, 56, 189, 248), Color.FromArgb(88, 56, 189, 248), res.SF(1.0f));
                g.DrawString(rightHint, res.HeroPillFont, res.CyanBrush, hintPill, res.CenterFormat);
            }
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
                Brush stBrush = res.ResolveBrushForColor(statusColor);
                int dotSz = res.S(6);
                float dotY = statusBounds.Y + (statusBounds.Height - dotSz) * 0.5f;
                SolidBrush glow = res.ResolveGlowBrushForColor(statusColor);
                if (glow != null)
                {
                    float hp = res.SF(2.5f);
                    g.FillEllipse(glow, statusBounds.X + res.S(2) - hp, dotY - hp, dotSz + hp * 2f, dotSz + hp * 2f);
                }
                g.FillEllipse(stBrush, statusBounds.X + res.S(2), dotY, dotSz, dotSz);

                g.DrawString(
                    statusMessage ?? "",
                    res.StatusFont,
                    stBrush,
                    new RectangleF(statusBounds.X + res.S(15), statusBounds.Y, Math.Max(res.S(40), statusBounds.Width - res.S(16)), statusBounds.Height),
                    res.LeftMidTrimFormat);
            }

            if (drawerBounds.Width > 8 && drawerBounds.Height > 4)
            {
                FillRoundedGradient(
                    g,
                    drawerBounds,
                    res.S(12),
                    drawerHovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.CardTop,
                    drawerHovered ? NetPulse7Theme.CardHoverBottom : NetPulse7Theme.CardBottom,
                    drawerHovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder,
                    res.SF(1.0f),
                    true,
                    res.TopSheenPen);

                float cy = drawerBounds.Y + drawerBounds.Height * 0.5f;
                Color iconColor = drawerHovered ? NetPulse7Theme.Cyan : NetPulse7Theme.TextSecondary;
                NetPulse7Icons.DrawSlidersGlyph(g, drawerBounds.X + res.S(18), cy, iconColor, res.Scale);

                string label = drawerExpanded ? "Скрыть диагностику и настройки" : "Диагностика и настройки";
                g.DrawString(
                    label,
                    res.DrawerToggleFont,
                    drawerHovered ? res.TextPrimaryBrush : res.TextSecondaryBrush,
                    new RectangleF(drawerBounds.X + res.S(34), drawerBounds.Y, Math.Max(res.S(60), drawerBounds.Width - res.S(68)), drawerBounds.Height),
                    res.LeftMidTrimFormat);

                // Crisp vector chevron on the right
                using (Pen chevPen = new Pen(iconColor, res.SF(1.6f)))
                {
                    chevPen.StartCap = LineCap.Round;
                    chevPen.EndCap = LineCap.Round;
                    chevPen.LineJoin = LineJoin.Round;
                    float cx = drawerBounds.Right - res.S(18);
                    float dx = res.SF(4.2f);
                    float dy = res.SF(2.3f);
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
    /// Sleek custom double-buffered dark-glass pill toggle switch (zero flicker, zero GDI leaks).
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
            _titleFont = NetPulse7ResourceCache.CreateUiFont(8.4f * fMul, FontStyle.Regular, true);
            _subFont = NetPulse7ResourceCache.CreateUiFont(7.25f * fMul, FontStyle.Regular, false);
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
            Color bg = _hovered && Enabled ? Color.FromArgb(24, 36, 58) : NetPulse7Theme.CardSubtle;
            Color border = _hovered && Enabled ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            NetPulse7Renderer.FillRoundedSolid(g, row, S(10), bg, border, SF(1.0f));

            // Pill switch on the right
            int swW = S(38);
            int swH = S(20);
            Rectangle swRect = new Rectangle(Width - S(12) - swW, (Height - swH) / 2, swW, swH);

            Color trackFill = !Enabled
                ? Color.FromArgb(26, 36, 54)
                : (_checked ? Color.FromArgb(46, 0, 230, 168) : Color.FromArgb(22, 34, 56));
            Color trackBorder = !Enabled
                ? NetPulse7Theme.CardBorder
                : (_checked ? NetPulse7Theme.Emerald : (_hovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder));
            NetPulse7Renderer.FillRoundedSolid(g, swRect, swH / 2, trackFill, trackBorder, SF(1.1f));

            int thumbSz = swH - S(6);
            int thumbX = _checked ? (swRect.Right - thumbSz - S(3)) : (swRect.X + S(3));
            int thumbY = swRect.Y + (swH - thumbSz) / 2;
            Color thumbColor = !Enabled
                ? NetPulse7Theme.TextMuted
                : (_checked ? NetPulse7Theme.Emerald : NetPulse7Theme.TextSecondary);
            using (SolidBrush tb = new SolidBrush(thumbColor))
            {
                g.FillEllipse(tb, thumbX, thumbY, thumbSz, thumbSz);
            }

            // Title + optional subtitle on the left
            int textX = S(11);
            int textW = Math.Max(S(40), swRect.Left - textX - S(10));
            bool hasSub = !string.IsNullOrEmpty(_subtitle);

            using (SolidBrush primaryBr = new SolidBrush(Enabled ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted))
            using (SolidBrush subBr = new SolidBrush(NetPulse7Theme.TextMuted))
            using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
            {
                if (hasSub)
                {
                    g.DrawString(Text ?? "", _titleFont, primaryBr, new RectangleF(textX, S(4), textW, S(17)), sf);
                    g.DrawString(_subtitle, _subFont, subBr, new RectangleF(textX, S(21), textW, S(14)), sf);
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
    /// Sleek custom double-buffered rounded glass action button for drawer quick actions.
    /// </summary>
    public sealed class NetPulsePillButton : Control
    {
        private bool _hovered;
        private bool _pressed;
        private float _dpiScale = 1.0f;
        private Color _accentColor = NetPulse7Theme.Cyan;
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
            _labelFont = NetPulse7ResourceCache.CreateUiFont(8.15f, FontStyle.Regular, true);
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
                    _labelFont = NetPulse7ResourceCache.CreateUiFont(8.15f * fMul, FontStyle.Regular, true);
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
            Color top;
            Color bot;
            Color border;

            if (!Enabled)
            {
                top = Color.FromArgb(14, 21, 35);
                bot = Color.FromArgb(11, 17, 29);
                border = NetPulse7Theme.Divider;
            }
            else if (_pressed)
            {
                top = Color.FromArgb(
                    Math.Min(255, 12 + _accentColor.R / 5),
                    Math.Min(255, 19 + _accentColor.G / 5),
                    Math.Min(255, 34 + _accentColor.B / 5));
                bot = Color.FromArgb(10, 17, 30);
                border = _accentColor;
            }
            else if (_hovered)
            {
                top = Color.FromArgb(
                    Math.Min(255, 18 + _accentColor.R / 7),
                    Math.Min(255, 28 + _accentColor.G / 7),
                    Math.Min(255, 48 + _accentColor.B / 7));
                bot = Color.FromArgb(14, 24, 42);
                border = _accentColor;
            }
            else
            {
                top = Color.FromArgb(
                    Math.Min(255, 14 + _accentColor.R / 11),
                    Math.Min(255, 22 + _accentColor.G / 11),
                    Math.Min(255, 38 + _accentColor.B / 11));
                bot = Color.FromArgb(11, 18, 32);
                border = Color.FromArgb(90, _accentColor.R, _accentColor.G, _accentColor.B);
            }

            using (Pen sheen = new Pen(NetPulse7Theme.TopSheen, SF(1.0f)))
            {
                NetPulse7Renderer.FillRoundedGradient(g, r, S(10), top, bot, border, SF(_hovered && Enabled ? 1.2f : 1.0f), true, sheen);
            }

            string label = Text ?? "";
            SizeF textSz = g.MeasureString(label, _labelFont);
            bool hasGlyph = (_glyph != PillGlyphKind.None);
            int glyphW = hasGlyph ? S(13) : 0;
            int gap = hasGlyph ? S(6) : 0;
            float totalW = glyphW + gap + textSz.Width;
            float startX = Math.Max(S(7), (Width - totalW) * 0.5f);
            float cy = Height * 0.5f + (_pressed ? 0.5f : 0f);

            if (hasGlyph)
            {
                Color gColor = Enabled ? (_hovered ? _accentColor : Color.FromArgb(215, _accentColor.R, _accentColor.G, _accentColor.B)) : NetPulse7Theme.TextMuted;
                NetPulse7Icons.DrawButtonGlyph(g, _glyph, startX + glyphW * 0.5f, cy, gColor, _dpiScale);
            }

            float textX = startX + glyphW + gap;
            float availW = Math.Max(S(24), Width - textX - S(6));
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
    /// Double-buffered transparent container panel for flicker-free collapsible drawer rendering.
    /// </summary>
    public sealed class NetPulseDrawerPanel : Panel
    {
        public NetPulseDrawerPanel()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw |
                ControlStyles.SupportsTransparentBackColor,
                true);
            UpdateStyles();
            BackColor = Color.Transparent;
        }
    }

    /// <summary>
    /// Color-coded dark obsidian monospace log viewer for the NetPulse 7.0 diagnostics drawer.
    /// </summary>
    public sealed class NetPulseMiniLogBox : ListBox
    {
        public NetPulseMiniLogBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            BackColor = NetPulse7Theme.LogSurface;
            ForeColor = Color.FromArgb(168, 200, 238);
            BorderStyle = BorderStyle.FixedSingle;
            IntegralHeight = false;
            ItemHeight = 16;
            SelectionMode = SelectionMode.One;
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e == null || e.Graphics == null || e.Bounds.Width <= 0 || e.Bounds.Height <= 0) return;
            bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
            Color bg = selected ? Color.FromArgb(24, 40, 68) : NetPulse7Theme.LogSurface;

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
            TextRenderer.DrawText(
                e.Graphics,
                line,
                Font,
                textRect,
                fg,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        private static Color ClassifyLogColor(string line)
        {
            if (line.IndexOf("Ошибка", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("сбой", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("FAIL", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return NetPulse7Theme.SoftRose;
            }
            if (line.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("античит", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("VPN", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return NetPulse7Theme.Cyan;
            }
            if (line.IndexOf("не пройдена", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("резерв", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("откат", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return NetPulse7Theme.Amber;
            }
            if (line.IndexOf("актив", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("восстановлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("обновлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("OK", StringComparison.Ordinal) >= 0)
            {
                return NetPulse7Theme.Emerald;
            }
            return Color.FromArgb(165, 196, 232);
        }
    }

    // =========================================================================
    // Flagship Obsidian-Glass Right-Click System Tray Context Menu Renderer (7.0)
    // =========================================================================

    public sealed class NetPulse7TrayColorTable : ProfessionalColorTable
    {
        private static readonly Color Surface = Color.FromArgb(12, 19, 34);
        private static readonly Color Border = Color.FromArgb(38, 56, 88);
        private static readonly Color Hover = Color.FromArgb(24, 38, 64);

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
    /// Flagship Dark Obsidian Tray Menu Renderer for NetPulse 7.0.
    /// Zero GDI leaks, zero white/gray strips, crisp vector icons, status header card &amp; rounded hover accents.
    /// </summary>
    public class NetPulse7TrayRenderer : ToolStripProfessionalRenderer, IDisposable
    {
        private static readonly Color SurfaceTop = Color.FromArgb(15, 24, 42);
        private static readonly Color SurfaceBottom = Color.FromArgb(10, 16, 29);
        private static readonly Color HeaderFill = Color.FromArgb(19, 30, 52);
        private static readonly Color HoverBg = Color.FromArgb(25, 40, 68);
        private static readonly Color DangerHoverBg = Color.FromArgb(52, 22, 38);
        private static readonly Color OuterBorder = Color.FromArgb(40, 58, 92);
        private static readonly Color SepColor = Color.FromArgb(30, 44, 72);
        private static readonly Color SecondaryText = Color.FromArgb(203, 213, 225);

        private readonly Func<bool> _isActiveProvider;
        private readonly Func<bool> _isVpnSyncProvider;
        private readonly Func<bool> _isGameWintunProvider;
        private readonly float _scale;
        private readonly Font _fSemibold;
        private readonly Font _fRegular;
        private readonly SolidBrush _bHeaderFill;
        private readonly SolidBrush _bHover;
        private readonly SolidBrush _bDangerHover;
        private readonly SolidBrush _bEmerald;
        private readonly SolidBrush _bCyan;
        private readonly SolidBrush _bRose;
        private readonly Pen _pBorder;
        private readonly Pen _pSheen;
        private readonly Pen _pSep;
        private readonly Pen _pEmeraldHeaderBorder;
        private readonly Pen _pCyanHeaderBorder;
        private readonly Pen _pIndigoHeaderBorder;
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

            _fSemibold = NetPulse7ResourceCache.CreateUiFont(9.0f, FontStyle.Regular, true);
            _fRegular = NetPulse7ResourceCache.CreateUiFont(8.85f, FontStyle.Regular, false);
            _bHeaderFill = new SolidBrush(HeaderFill);
            _bHover = new SolidBrush(HoverBg);
            _bDangerHover = new SolidBrush(DangerHoverBg);
            _bEmerald = new SolidBrush(NetPulse7Theme.Emerald);
            _bCyan = new SolidBrush(NetPulse7Theme.Cyan);
            _bRose = new SolidBrush(NetPulse7Theme.Rose);
            _pBorder = new Pen(OuterBorder, 1.0f);
            _pSheen = new Pen(Color.FromArgb(28, 255, 255, 255), 1.0f);
            _pSep = new Pen(SepColor, 1.0f);
            _pEmeraldHeaderBorder = new Pen(Color.FromArgb(80, 0, 230, 168), 1.0f);
            _pCyanHeaderBorder = new Pen(Color.FromArgb(82, 56, 189, 248), 1.0f);
            _pIndigoHeaderBorder = new Pen(Color.FromArgb(88, 129, 140, 248), 1.0f);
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

            using (LinearGradientBrush bg = new LinearGradientBrush(bounds, SurfaceTop, SurfaceBottom, LinearGradientMode.Vertical))
            {
                e.Graphics.FillRectangle(bg, bounds);
            }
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
            e.Graphics.DrawLine(_pSheen, 1, 1, Math.Max(1, e.ToolStrip.Width - 2), 1);
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            if (_disposed || e == null || e.Graphics == null || e.Item == null || e.ToolStrip == null) return;
            if (e.ToolStrip.Width <= 2 || e.Item.Height <= 0) return;
            int y = e.Item.ContentRectangle.Height / 2;
            int inset = P(10);
            int x1 = Math.Max(0, inset - e.Item.Bounds.Left);
            int x2 = Math.Max(x1 + 1, x1 + e.ToolStrip.Width - inset * 2);
            e.Graphics.DrawLine(_pSep, x1, y, x2, y);
        }

        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            // Custom vector check/toggle rendered in OnRenderMenuItemBackground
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

            int sideInset = P(5);
            int localX = Math.Max(0, sideInset - e.Item.Bounds.Left);
            int localW = Math.Max(8, e.ToolStrip.Width - sideInset * 2);
            Rectangle itemRect = new Rectangle(localX, P(2), localW, Math.Max(8, e.Item.Height - P(4)));

            if (tag == "header")
            {
                using (GraphicsPath hp = NetPulse7Icons.CreateRoundedPath(itemRect, P(7)))
                {
                    g.FillPath(_bHeaderFill, hp);
                    Pen hdrBorder = _pSep;
                    if (active)
                    {
                        hdrBorder = vpnSync ? _pCyanHeaderBorder : (gameWintun ? _pIndigoHeaderBorder : _pEmeraldHeaderBorder);
                    }
                    g.DrawPath(hdrBorder, hp);
                }
                DrawTrayGlyph(g, tag, e.Item.Height, active, vpnSync, gameWintun, false, false);
                return;
            }

            bool selected = e.Item.Selected && e.Item.Enabled;
            bool isDanger = (tag == "danger");

            if (selected)
            {
                using (GraphicsPath hp = NetPulse7Icons.CreateRoundedPath(itemRect, P(7)))
                {
                    g.FillPath(isDanger ? _bDangerHover : _bHover, hp);
                }

                Brush barBrush;
                if (isDanger || (tag == "toggle" && active)) barBrush = _bRose;
                else if (tag == "toggle" || tag == "autostart") barBrush = _bEmerald;
                else barBrush = _bCyan;

                Rectangle bar = new Rectangle(itemRect.X + 1, itemRect.Y + P(4), Math.Max(2, P(3)), Math.Max(6, itemRect.Height - P(8)));
                using (GraphicsPath bp = NetPulse7Icons.CreateRoundedPath(bar, Math.Max(1, P(2))))
                {
                    g.FillPath(barBrush, bp);
                }
            }

            bool isChecked = mi != null && mi.Checked;
            DrawTrayGlyph(g, tag, e.Item.Height, active, vpnSync, gameWintun, selected, isChecked);
        }

        private void DrawTrayGlyph(Graphics g, string tag, int itemHeight, bool active, bool vpnSync, bool gameWintun, bool selected, bool isChecked)
        {
            int cx = P(17);
            int cy = itemHeight / 2;

            if (tag == "header")
            {
                Color c = active
                    ? (vpnSync ? NetPulse7Theme.Cyan : (gameWintun ? NetPulse7Theme.Indigo : NetPulse7Theme.Emerald))
                    : NetPulse7Theme.TextMuted;
                NetPulse7Icons.DrawPulseWave(g, new RectangleF(cx - PF(7.5f), cy - PF(6.5f), PF(15f), PF(13f)), c, PF(1.7f));
                return;
            }

            if (tag == "toggle")
            {
                Color c = active ? NetPulse7Theme.Rose : NetPulse7Theme.Emerald;
                using (Pen pen = new Pen(c, PF(1.75f)))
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
                    cx - PF(6.2f),
                    cy,
                    _scale * 0.90f,
                    selected ? NetPulse7Theme.Cyan : Color.FromArgb(210, 56, 189, 248),
                    SurfaceBottom);
                return;
            }

            if (tag == "probe")
            {
                NetPulse7Icons.DrawButtonGlyph(g, PillGlyphKind.Probe, cx, cy, selected ? NetPulse7Theme.Cyan : SecondaryText, _scale);
                return;
            }

            if (tag == "refresh")
            {
                NetPulse7Icons.DrawButtonGlyph(g, PillGlyphKind.Refresh, cx, cy, selected ? NetPulse7Theme.Emerald : NetPulse7Theme.Cyan, _scale);
                return;
            }

            if (tag == "open")
            {
                using (Pen pen = new Pen(selected ? NetPulse7Theme.TextPrimary : NetPulse7Theme.TextMuted, PF(1.4f)))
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
                        using (SolidBrush fill = new SolidBrush(Color.FromArgb(38, 0, 230, 168)))
                        using (Pen border = new Pen(NetPulse7Theme.Emerald, PF(1.3f)))
                        using (Pen chk = new Pen(NetPulse7Theme.Emerald, PF(1.85f)))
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
                        using (Pen border = new Pen(selected ? SecondaryText : NetPulse7Theme.TextMuted, PF(1.25f)))
                        {
                            g.DrawPath(border, bp);
                        }
                    }
                }
                return;
            }

            if (tag == "danger")
            {
                using (Pen pen = new Pen(selected ? NetPulse7Theme.Rose : Color.FromArgb(195, 251, 113, 133), PF(1.65f)))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    float d = PF(4.2f);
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
            bool gameWintun = _isGameWintunProvider != null && _isGameWintunProvider();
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
                    dotColor = vpnSync ? NetPulse7Theme.Cyan : (gameWintun ? NetPulse7Theme.Indigo : NetPulse7Theme.Emerald);
                }
                else if (e.Text[0] == '◌')
                {
                    dotColor = NetPulse7Theme.Cyan;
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
            SafeDispose(_bHeaderFill);
            SafeDispose(_bHover);
            SafeDispose(_bDangerHover);
            SafeDispose(_bEmerald);
            SafeDispose(_bCyan);
            SafeDispose(_bRose);
            SafeDispose(_pBorder);
            SafeDispose(_pSheen);
            SafeDispose(_pSep);
            SafeDispose(_pEmeraldHeaderBorder);
            SafeDispose(_pCyanHeaderBorder);
            SafeDispose(_pIndigoHeaderBorder);
        }
    }
}
