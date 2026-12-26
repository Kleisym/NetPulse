using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace NetPulse.V6
{
    /// <summary>
    /// NetPulse v7.0 — Sculpted Monochrome Hardware UI Kit (Linear / Apple / Mullvad restraint).
    /// Zero neon glow slop, zero idle CPU, zero GDI leaks.
    /// </summary>
    public static class ObsidianTheme
    {
        public const int WindowLogicalWidth = 448;
        public const int WindowLogicalHeight = 668;

        // Neutral Warm Charcoal Surfaces
        public static readonly Color Canvas = Color.FromArgb(17, 17, 19);          // #111113
        public static readonly Color Card = Color.FromArgb(24, 24, 27);            // #18181B
        public static readonly Color Elevated = Color.FromArgb(32, 32, 37);        // #202025
        public static readonly Color InputSurface = Color.FromArgb(18, 18, 21);    // #121215

        // Crisp 1px Hairline Borders
        public static readonly Color Border = Color.FromArgb(39, 39, 42);          // #27272A
        public static readonly Color BorderHover = Color.FromArgb(63, 63, 70);     // #3F3F46
        public static readonly Color RowDivider = Color.FromArgb(34, 34, 38);      // #222226

        // Restrained Signal Palette (no neon sci-fi cyan)
        public static readonly Color Emerald = Color.FromArgb(34, 197, 94);        // #22C55E
        public static readonly Color EmeraldDeep = Color.FromArgb(20, 42, 28);
        public static readonly Color EmeraldBorder = Color.FromArgb(34, 84, 52);

        public static readonly Color Sky = Color.FromArgb(56, 189, 248);           // #38BDF8
        public static readonly Color SkyDeep = Color.FromArgb(18, 36, 48);
        public static readonly Color SkyBorder = Color.FromArgb(32, 74, 98);

        public static readonly Color Amber = Color.FromArgb(245, 158, 11);         // #F59E0B
        public static readonly Color AmberDeep = Color.FromArgb(44, 32, 12);
        public static readonly Color AmberBorder = Color.FromArgb(88, 62, 20);

        public static readonly Color Rose = Color.FromArgb(239, 68, 68);           // #EF4444
        public static readonly Color RoseDeep = Color.FromArgb(42, 21, 25);        // #2A1519
        public static readonly Color RoseBorder = Color.FromArgb(84, 36, 42);

        // Typography Inks
        public static readonly Color TextPrimary = Color.FromArgb(244, 244, 245);  // #F4F4F5
        public static readonly Color TextSecondary = Color.FromArgb(161, 161, 170);// #A1A1AA
        public static readonly Color TextMuted = Color.FromArgb(113, 113, 122);    // #71717A
        public static readonly Color DarkInk = Color.FromArgb(9, 9, 11);           // #09090B

        public static Color GetLatencyColor(int rttMs, ServiceHealth health)
        {
            if (health == ServiceHealth.Down) return Rose;
            if (health == ServiceHealth.Degraded) return Amber;
            if (health == ServiceHealth.Checking) return TextSecondary;
            if (health == ServiceHealth.Unknown) return TextMuted;
            // Honest geographic RTT thresholds (local GGC 5-30ms, EU ~60-140ms)
            if (rttMs <= 0 || rttMs <= 140) return Emerald;
            if (rttMs <= 220) return Sky;
            return Amber;
        }
    }

    public enum ServiceHealth
    {
        Unknown = 0,
        Checking = 1,
        Healthy = 2,
        Degraded = 3,
        Down = 4
    }

    public enum ServiceGlyphKind
    {
        None = 0,
        YouTube = 1,
        Shorts = 2,
        SoundCloud = 3,
        Discord = 4,
        Telegram = 5,
        Instagram = 6,
        X = 7,
        Game = 8,
        Refresh = 9,
        Copy = 10,
        Trash = 11,
        Power = 12,
        Warning = 13
    }

    public enum ObsidianButtonStyle
    {
        Primary = 0,
        Secondary = 1,
        Danger = 2,
        Ghost = 3
    }

    public sealed class ServiceRowModel
    {
        public ServiceGlyphKind Kind { get; private set; }
        public string Title { get; private set; }
        public string StatusText { get; set; }
        public string TooltipDetail { get; set; }
        public ServiceHealth Health { get; set; }
        public int LatencyMs { get; set; }
        public DateTime LastCheckedUtc { get; set; }

        public ServiceRowModel(ServiceGlyphKind kind, string title)
        {
            Kind = kind;
            Title = title ?? "";
            StatusText = "—";
            TooltipDetail = "";
            Health = ServiceHealth.Unknown;
            LastCheckedUtc = DateTime.MinValue;
        }
    }

    public static class ObsidianDwm
    {
        private const int DwmwaUseImmersiveDarkModeOld = 19;
        private const int DwmwaUseImmersiveDarkMode = 20;
        private const int DwmwaCornerPreference = 33;
        private const int DwmwaBorderColor = 34;
        private const int DwmwaCaptionColor = 35;
        private const int DwmwcpRound = 2;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("user32.dll")]
        private static extern uint GetDpiForSystem();

        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hwnd);

        public static float GetSystemDpiScale()
        {
            try
            {
                uint dpi = GetDpiForSystem();
                if (dpi >= 72 && dpi <= 480) return ClampScale(dpi / 96f);
            }
            catch { }
            try
            {
                using (var g = Graphics.FromHwnd(IntPtr.Zero))
                {
                    if (g.DpiX >= 72f && g.DpiX <= 480f) return ClampScale(g.DpiX / 96f);
                }
            }
            catch { }
            return 1.0f;
        }

        public static float GetWindowDpiScale(IntPtr hwnd)
        {
            if (hwnd != IntPtr.Zero)
            {
                try
                {
                    uint dpi = GetDpiForWindow(hwnd);
                    if (dpi >= 72 && dpi <= 480) return ClampScale(dpi / 96f);
                }
                catch { }
            }
            return GetSystemDpiScale();
        }

        public static float ClampScale(float scale)
        {
            if (float.IsNaN(scale) || float.IsInfinity(scale)) return 1.0f;
            if (scale < 0.85f) return 0.85f;
            if (scale > 2.5f) return 2.5f;
            return scale;
        }

        public static float FitScaleToWorkingArea(float rawScale, int logicalW, int logicalH)
        {
            float s = ClampScale(rawScale);
            try
            {
                Rectangle wa = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.WorkingArea : Rectangle.Empty;
                if (wa.Width > 0 && wa.Height > 0)
                {
                    float maxH = (wa.Height - 40f) / Math.Max(1f, logicalH);
                    float maxW = (wa.Width - 20f) / Math.Max(1f, logicalW);
                    float cap = Math.Min(maxH, maxW);
                    if (cap > 0.7f && s > cap) s = cap;
                }
            }
            catch { }
            return s;
        }

        public static void ApplyDarkChrome(IntPtr hwnd, Color captionColor, Color borderColor)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int dark = 1;
                if (DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int)) != 0)
                    DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeOld, ref dark, sizeof(int));

                int corner = DwmwcpRound;
                DwmSetWindowAttribute(hwnd, DwmwaCornerPreference, ref corner, sizeof(int));

                int capRef = ColorTranslator.ToWin32(captionColor);
                DwmSetWindowAttribute(hwnd, DwmwaCaptionColor, ref capRef, sizeof(int));

                int brdRef = ColorTranslator.ToWin32(borderColor);
                DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref brdRef, sizeof(int));
            }
            catch { }
        }
    }

    public sealed class ObsidianRes : IDisposable
    {
        private bool _disposed;
        private float _scale;

        public float Scale { get { return _scale > 0f ? _scale : 1.0f; } }

        public Font BrandFont { get; private set; }
        public Font StatusTitleFont { get; private set; }
        public Font SectionFont { get; private set; }
        public Font BodyFont { get; private set; }
        public Font BodySemiFont { get; private set; }
        public Font SmallFont { get; private set; }
        public Font BadgeFont { get; private set; }
        public Font MonoFont { get; private set; }
        public Font MonoSmallFont { get; private set; }

        public SolidBrush TextPrimaryBrush { get; private set; }
        public SolidBrush TextSecondaryBrush { get; private set; }
        public SolidBrush TextMutedBrush { get; private set; }
        public SolidBrush EmeraldBrush { get; private set; }
        public SolidBrush SkyBrush { get; private set; }
        public SolidBrush AmberBrush { get; private set; }
        public SolidBrush RoseBrush { get; private set; }

        public Pen BorderPen { get; private set; }
        public Pen RowDividerPen { get; private set; }

        public StringFormat LeftMidTrim { get; private set; }
        public StringFormat RightMidTrim { get; private set; }
        public StringFormat CenterMid { get; private set; }

        public int S(int px) { return (int)Math.Round(px * Scale); }

        public void EnsureReady(float dpiScale)
        {
            if (_disposed) return;
            float clamped = ObsidianDwm.ClampScale(dpiScale);
            if (BodyFont != null && Math.Abs(_scale - clamped) < 0.01f) return;
            ReleaseResources();
            _scale = clamped;
            AllocateResources();
        }

        private Font MakeFont(string family, float pt, FontStyle style)
        {
            float px = Math.Max(9f, pt * (96f / 72f) * _scale);
            try { return new Font(family, px, style, GraphicsUnit.Pixel); }
            catch { return new Font(FontFamily.GenericSansSerif, px, style, GraphicsUnit.Pixel); }
        }

        private void AllocateResources()
        {
            BrandFont = MakeFont("Segoe UI Semibold", 11.5f, FontStyle.Bold);
            StatusTitleFont = MakeFont("Segoe UI Semibold", 14.5f, FontStyle.Bold);
            SectionFont = MakeFont("Segoe UI Semibold", 7.8f, FontStyle.Bold);
            BodyFont = MakeFont("Segoe UI", 9.2f, FontStyle.Regular);
            BodySemiFont = MakeFont("Segoe UI Semibold", 9.2f, FontStyle.Bold);
            SmallFont = MakeFont("Segoe UI", 8.0f, FontStyle.Regular);
            BadgeFont = MakeFont("Segoe UI", 7.5f, FontStyle.Regular);
            MonoFont = MakeFont("Consolas", 8.5f, FontStyle.Regular);
            MonoSmallFont = MakeFont("Consolas", 7.8f, FontStyle.Regular);

            TextPrimaryBrush = new SolidBrush(ObsidianTheme.TextPrimary);
            TextSecondaryBrush = new SolidBrush(ObsidianTheme.TextSecondary);
            TextMutedBrush = new SolidBrush(ObsidianTheme.TextMuted);
            EmeraldBrush = new SolidBrush(ObsidianTheme.Emerald);
            SkyBrush = new SolidBrush(ObsidianTheme.Sky);
            AmberBrush = new SolidBrush(ObsidianTheme.Amber);
            RoseBrush = new SolidBrush(ObsidianTheme.Rose);

            BorderPen = new Pen(ObsidianTheme.Border, 1f);
            RowDividerPen = new Pen(ObsidianTheme.RowDivider, 1f);

            LeftMidTrim = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Near,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            };
            RightMidTrim = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Far,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            };
            CenterMid = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            };
        }

        public SolidBrush GetAccentBrush(Color c)
        {
            if (c == ObsidianTheme.Emerald) return EmeraldBrush;
            if (c == ObsidianTheme.Sky) return SkyBrush;
            if (c == ObsidianTheme.Amber) return AmberBrush;
            if (c == ObsidianTheme.Rose) return RoseBrush;
            if (c == ObsidianTheme.TextSecondary) return TextSecondaryBrush;
            if (c == ObsidianTheme.TextMuted) return TextMutedBrush;
            return TextPrimaryBrush;
        }

        private void ReleaseResources()
        {
            SafeDispose(BrandFont); BrandFont = null;
            SafeDispose(StatusTitleFont); StatusTitleFont = null;
            SafeDispose(SectionFont); SectionFont = null;
            SafeDispose(BodyFont); BodyFont = null;
            SafeDispose(BodySemiFont); BodySemiFont = null;
            SafeDispose(SmallFont); SmallFont = null;
            SafeDispose(BadgeFont); BadgeFont = null;
            SafeDispose(MonoFont); MonoFont = null;
            SafeDispose(MonoSmallFont); MonoSmallFont = null;

            SafeDispose(TextPrimaryBrush); TextPrimaryBrush = null;
            SafeDispose(TextSecondaryBrush); TextSecondaryBrush = null;
            SafeDispose(TextMutedBrush); TextMutedBrush = null;
            SafeDispose(EmeraldBrush); EmeraldBrush = null;
            SafeDispose(SkyBrush); SkyBrush = null;
            SafeDispose(AmberBrush); AmberBrush = null;
            SafeDispose(RoseBrush); RoseBrush = null;

            SafeDispose(BorderPen); BorderPen = null;
            SafeDispose(RowDividerPen); RowDividerPen = null;

            SafeDispose(LeftMidTrim); LeftMidTrim = null;
            SafeDispose(RightMidTrim); RightMidTrim = null;
            SafeDispose(CenterMid); CenterMid = null;
        }

        private static void SafeDispose(IDisposable d)
        {
            if (d != null) { try { d.Dispose(); } catch { } }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            ReleaseResources();
        }
    }

    public static class ObsidianDraw
    {
        public static GraphicsPath CreateRoundedPath(RectangleF r, float radius)
        {
            var path = new GraphicsPath();
            if (r.Width <= 0f || r.Height <= 0f)
            {
                path.AddRectangle(r);
                return path;
            }
            float maxR = Math.Min(r.Width, r.Height) * 0.5f;
            float rad = Math.Max(0f, Math.Min(radius, maxR));
            if (rad <= 0.25f)
            {
                path.AddRectangle(r);
                return path;
            }
            float d = rad * 2f;
            path.AddArc(r.X, r.Y, d, d, 180f, 90f);
            path.AddArc(r.Right - d, r.Y, d, d, 270f, 90f);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0f, 90f);
            path.AddArc(r.X, r.Bottom - d, d, d, 90f, 90f);
            path.CloseFigure();
            return path;
        }

        public static void FillRounded(Graphics g, Rectangle rect, float radius, Color fill, Color border, float borderW = 1f)
        {
            if (rect.Width <= 0 || rect.Height <= 0) return;
            RectangleF rf = new RectangleF(rect.X, rect.Y, rect.Width - 1f, rect.Height - 1f);
            using (GraphicsPath path = CreateRoundedPath(rf, radius))
            {
                if (fill.A > 0)
                {
                    using (var br = new SolidBrush(fill))
                        g.FillPath(br, path);
                }
                if (border.A > 0 && borderW > 0f)
                {
                    using (var pen = new Pen(border, borderW))
                        g.DrawPath(pen, path);
                }
            }
        }
    }

    public static class ObsidianIcons
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static void DrawAppLogo(Graphics g, RectangleF r, Color pulseColor)
        {
            float cx = r.X;
            float cy = r.Y + r.Height * 0.52f;
            float w = r.Width;
            float h = r.Height;
            PointF[] wave = new PointF[]
            {
                new PointF(cx + w * 0.08f, cy),
                new PointF(cx + w * 0.28f, cy),
                new PointF(cx + w * 0.41f, cy - h * 0.34f),
                new PointF(cx + w * 0.55f, cy + h * 0.28f),
                new PointF(cx + w * 0.68f, cy - h * 0.14f),
                new PointF(cx + w * 0.77f, cy),
                new PointF(cx + w * 0.92f, cy)
            };
            using (var pen = new Pen(pulseColor, Math.Max(1.6f, w * 0.11f)))
            {
                pen.LineJoin = LineJoin.Round;
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                g.DrawLines(pen, wave);
            }
        }

        /// <summary>state: 0=stopped gray, 1=active emerald, 2=VPN sky, 3=conflict amber</summary>
        public static Icon CreateStatusIcon(int state)
        {
            Color accent = ObsidianTheme.TextMuted;
            if (state == 1) accent = ObsidianTheme.Emerald;
            else if (state == 2) accent = ObsidianTheme.Sky;
            else if (state == 3) accent = ObsidianTheme.Amber;

            using (var bmp = new Bitmap(32, 32))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.Clear(Color.Transparent);
                    using (var bgPath = ObsidianDraw.CreateRoundedPath(new RectangleF(1f, 1f, 29f, 29f), 8f))
                    {
                        using (var bg = new SolidBrush(ObsidianTheme.Card))
                            g.FillPath(bg, bgPath);
                        using (var brd = new Pen(state == 0 ? ObsidianTheme.BorderHover : accent, 1.8f))
                            g.DrawPath(brd, bgPath);
                    }
                    DrawAppLogo(g, new RectangleF(5f, 5f, 22f, 22f), accent);
                }
                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (var tmp = Icon.FromHandle(hIcon))
                        return (Icon)tmp.Clone();
                }
                finally { DestroyIcon(hIcon); }
            }
        }

        public static void DrawServiceGlyph(Graphics g, ServiceGlyphKind kind, RectangleF r, Color color)
        {
            if (r.Width <= 4f || r.Height <= 4f) return;
            float stroke = Math.Max(1.1f, Math.Min(1.7f, r.Width * 0.105f));
            float x = r.X, y = r.Y, w = r.Width, h = r.Height;

            switch (kind)
            {
                case ServiceGlyphKind.YouTube:
                {
                    using (var p = ObsidianDraw.CreateRoundedPath(new RectangleF(x + w * 0.06f, y + h * 0.18f, w * 0.88f, h * 0.64f), w * 0.22f))
                    using (var pen = new Pen(color, stroke)) g.DrawPath(pen, p);
                    PointF[] tri =
                    {
                        new PointF(x + w * 0.42f, y + h * 0.34f),
                        new PointF(x + w * 0.42f, y + h * 0.66f),
                        new PointF(x + w * 0.68f, y + h * 0.50f)
                    };
                    using (var br = new SolidBrush(color)) g.FillPolygon(br, tri);
                    break;
                }
                case ServiceGlyphKind.Shorts:
                {
                    PointF[] bolt =
                    {
                        new PointF(x + w * 0.56f, y + h * 0.08f),
                        new PointF(x + w * 0.22f, y + h * 0.54f),
                        new PointF(x + w * 0.48f, y + h * 0.54f),
                        new PointF(x + w * 0.42f, y + h * 0.92f),
                        new PointF(x + w * 0.78f, y + h * 0.46f),
                        new PointF(x + w * 0.52f, y + h * 0.46f)
                    };
                    using (var pen = new Pen(color, stroke)) { pen.LineJoin = LineJoin.Round; g.DrawPolygon(pen, bolt); }
                    break;
                }
                case ServiceGlyphKind.SoundCloud:
                {
                    float[] barH = { 0.26f, 0.44f, 0.36f, 0.56f, 0.48f };
                    using (var pen = new Pen(color, Math.Max(1.1f, w * 0.095f)))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        for (int i = 0; i < barH.Length; i++)
                        {
                            float bx = x + w * (0.14f + i * 0.18f);
                            g.DrawLine(pen, bx, y + h * 0.78f - h * barH[i], bx, y + h * 0.78f);
                        }
                    }
                    break;
                }
                case ServiceGlyphKind.Discord:
                {
                    using (var p = ObsidianDraw.CreateRoundedPath(new RectangleF(x + w * 0.10f, y + h * 0.22f, w * 0.80f, h * 0.56f), w * 0.24f))
                    using (var pen = new Pen(color, stroke)) g.DrawPath(pen, p);
                    float ed = w * 0.13f;
                    using (var br = new SolidBrush(color))
                    {
                        g.FillEllipse(br, x + w * 0.30f, y + h * 0.44f, ed, ed);
                        g.FillEllipse(br, x + w * 0.57f, y + h * 0.44f, ed, ed);
                    }
                    break;
                }
                case ServiceGlyphKind.Telegram:
                {
                    PointF[] plane =
                    {
                        new PointF(x + w * 0.90f, y + h * 0.14f),
                        new PointF(x + w * 0.10f, y + h * 0.48f),
                        new PointF(x + w * 0.42f, y + h * 0.60f),
                        new PointF(x + w * 0.66f, y + h * 0.86f)
                    };
                    using (var pen = new Pen(color, stroke))
                    {
                        pen.LineJoin = LineJoin.Round;
                        g.DrawPolygon(pen, plane);
                        g.DrawLine(pen, x + w * 0.90f, y + h * 0.14f, x + w * 0.42f, y + h * 0.60f);
                    }
                    break;
                }
                case ServiceGlyphKind.Instagram:
                {
                    using (var p = ObsidianDraw.CreateRoundedPath(new RectangleF(x + w * 0.14f, y + h * 0.14f, w * 0.72f, h * 0.72f), w * 0.22f))
                    using (var pen = new Pen(color, stroke)) g.DrawPath(pen, p);
                    using (var pen = new Pen(color, stroke)) g.DrawEllipse(pen, x + w * 0.33f, y + h * 0.33f, w * 0.34f, h * 0.34f);
                    using (var br = new SolidBrush(color)) g.FillEllipse(br, x + w * 0.66f, y + h * 0.24f, w * 0.11f, h * 0.11f);
                    break;
                }
                case ServiceGlyphKind.X:
                {
                    using (var pen = new Pen(color, Math.Max(1.2f, stroke * 1.15f)))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        g.DrawLine(pen, x + w * 0.20f, y + h * 0.18f, x + w * 0.80f, y + h * 0.82f);
                        g.DrawLine(pen, x + w * 0.80f, y + h * 0.18f, x + w * 0.20f, y + h * 0.82f);
                    }
                    break;
                }
                case ServiceGlyphKind.Game:
                {
                    using (var pen = new Pen(color, stroke))
                    {
                        g.DrawEllipse(pen, x + w * 0.18f, y + h * 0.18f, w * 0.64f, h * 0.64f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.08f, x + w * 0.50f, y + h * 0.28f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.72f, x + w * 0.50f, y + h * 0.92f);
                        g.DrawLine(pen, x + w * 0.08f, y + h * 0.50f, x + w * 0.28f, y + h * 0.50f);
                        g.DrawLine(pen, x + w * 0.72f, y + h * 0.50f, x + w * 0.92f, y + h * 0.50f);
                    }
                    break;
                }
                case ServiceGlyphKind.Refresh:
                {
                    RectangleF arc = new RectangleF(x + w * 0.16f, y + h * 0.16f, w * 0.68f, h * 0.68f);
                    using (var pen = new Pen(color, stroke))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        g.DrawArc(pen, arc, -35f, 290f);
                        g.DrawLine(pen, x + w * 0.74f, y + h * 0.14f, x + w * 0.78f, y + h * 0.34f);
                        g.DrawLine(pen, x + w * 0.59f, y + h * 0.32f, x + w * 0.78f, y + h * 0.34f);
                    }
                    break;
                }
                case ServiceGlyphKind.Copy:
                {
                    using (var pen = new Pen(color, stroke))
                    {
                        g.DrawRectangle(pen, x + w * 0.32f, y + h * 0.16f, w * 0.50f, h * 0.56f);
                        g.DrawLine(pen, x + w * 0.18f, y + h * 0.32f, x + w * 0.18f, y + h * 0.84f);
                        g.DrawLine(pen, x + w * 0.18f, y + h * 0.84f, x + w * 0.66f, y + h * 0.84f);
                    }
                    break;
                }
                case ServiceGlyphKind.Trash:
                {
                    using (var pen = new Pen(color, stroke))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        g.DrawLine(pen, x + w * 0.18f, y + h * 0.28f, x + w * 0.82f, y + h * 0.28f);
                        g.DrawLine(pen, x + w * 0.38f, y + h * 0.16f, x + w * 0.62f, y + h * 0.16f);
                        g.DrawRectangle(pen, x + w * 0.26f, y + h * 0.28f, w * 0.48f, h * 0.56f);
                    }
                    break;
                }
                case ServiceGlyphKind.Power:
                {
                    using (var pen = new Pen(color, Math.Max(1.8f, stroke * 1.35f)))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        g.DrawArc(pen, x + w * 0.18f, y + h * 0.20f, w * 0.64f, h * 0.64f, -52f, 284f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.10f, x + w * 0.50f, y + h * 0.48f);
                    }
                    break;
                }
                case ServiceGlyphKind.Warning:
                {
                    PointF[] tri =
                    {
                        new PointF(x + w * 0.50f, y + h * 0.12f),
                        new PointF(x + w * 0.12f, y + h * 0.86f),
                        new PointF(x + w * 0.88f, y + h * 0.86f)
                    };
                    using (var pen = new Pen(color, stroke))
                    {
                        pen.LineJoin = LineJoin.Round;
                        g.DrawPolygon(pen, tri);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.38f, x + w * 0.50f, y + h * 0.62f);
                    }
                    using (var br = new SolidBrush(color)) g.FillEllipse(br, x + w * 0.44f, y + h * 0.68f, w * 0.12f, h * 0.12f);
                    break;
                }
            }
        }
    }

    public sealed class BufferedPanel : Panel
    {
        public BufferedPanel()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            UpdateStyles();
        }
    }

    /// <summary>
    /// Interactive 3D Machined Colexit Gyro-Core with perspective mouse-tilt, extruded bevel,
    /// moving specular reflection, dual 3D orbital titanium rings, drag/wheel flywheel spin,
    /// and click 3D shockwave. Pauses completely during window drag or when hidden (0% tray CPU).
    /// </summary>
    public sealed class SculptedPowerOrb : Control
    {
        private const float Focal = 260f;
        private const int RingSegments = 36;

        private readonly Timer _animTimer;
        private float _hoverAmt;
        private float _pressAmt;
        private float _activeAmt;
        private float _targetHover;
        private float _targetPress;
        private float _targetActive;

        // 3D tilt & flywheel spin state
        private float _tiltX;
        private float _tiltY;
        private float _targetTiltX;
        private float _targetTiltY;
        private float _spinYaw = 0.45f;
        private float _spinPitch = 0.28f;
        private float _velYaw;
        private float _velPitch;
        private float _orbitPhase;
        private float _shockwaveT = 1f;
        private float _pulseFlare;

        // Drag vs click tracking
        private bool _mouseDown;
        private bool _isDragging;
        private Point _downPt;
        private Point _lastDragPt;

        private int _visualState; // 0=off, 1=emerald, 2=vpn sky, 3=conflict amber
        private bool _focused;
        private bool _pausedForMove;

        public float DpiScale { get; set; }
        public event EventHandler PowerClicked;

        public SculptedPowerOrb()
        {
            DpiScale = 1.0f;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            BackColor = ObsidianTheme.Canvas;
            UpdateStyles();

            _animTimer = new Timer { Interval = 33 };
            _animTimer.Tick += OnAnimTick;
        }

        public void SetVisualState(int state)
        {
            bool changed = (_visualState != state);
            _visualState = state;
            _targetActive = state > 0 ? 1f : 0f;
            if (changed)
            {
                EnsureAnimating(fast: true);
                Invalidate();
            }
            else if (state > 0 && !_pausedForMove && Visible && !_animTimer.Enabled)
            {
                EnsureAnimating(fast: false);
            }
        }

        public void SetPausedForWindowMove(bool paused)
        {
            _pausedForMove = paused;
            if (paused)
            {
                if (_animTimer.Enabled) _animTimer.Stop();
            }
            else if (NeedsAnimation())
            {
                EnsureAnimating(fast: IsHighMotion());
            }
        }

        public void TriggerPulse()
        {
            _pulseFlare = 1f;
            if (!_pausedForMove && Visible)
                EnsureAnimating(fast: true);
        }

        public void StopAnimation()
        {
            if (_animTimer.Enabled) _animTimer.Stop();
            _hoverAmt = _targetHover;
            _pressAmt = _targetPress;
            _activeAmt = _targetActive;
            _tiltX = _targetTiltX;
            _tiltY = _targetTiltY;
            _velYaw = 0f;
            _velPitch = 0f;
            _shockwaveT = 1f;
            _pulseFlare = 0f;
        }

        private bool IsHighMotion()
        {
            return _mouseDown || _shockwaveT < 0.99f || _pulseFlare > 0.04f ||
                   Math.Abs(_velYaw) > 0.004f || Math.Abs(_velPitch) > 0.004f ||
                   Math.Abs(_tiltX - _targetTiltX) > 0.008f ||
                   Math.Abs(_tiltY - _targetTiltY) > 0.008f ||
                   Math.Abs(_hoverAmt - _targetHover) > 0.015f ||
                   Math.Abs(_pressAmt - _targetPress) > 0.015f ||
                   Math.Abs(_activeAmt - _targetActive) > 0.015f;
        }

        private bool NeedsAnimation()
        {
            return _visualState > 0 || IsHighMotion();
        }

        private void EnsureAnimating(bool fast)
        {
            if (_pausedForMove || IsDisposed || Disposing || !Visible) return;
            int targetInterval = fast ? 16 : 33;
            if (_animTimer.Interval != targetInterval) _animTimer.Interval = targetInterval;
            if (!_animTimer.Enabled) _animTimer.Start();
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            if (_pausedForMove || IsDisposed || Disposing || !Visible) { _animTimer.Stop(); return; }

            _hoverAmt += (_targetHover - _hoverAmt) * 0.24f;
            _pressAmt += (_targetPress - _pressAmt) * 0.42f;
            _activeAmt += (_targetActive - _activeAmt) * 0.16f;
            _tiltX += (_targetTiltX - _tiltX) * 0.20f;
            _tiltY += (_targetTiltY - _tiltY) * 0.20f;

            // Flywheel spin + gentle orbital precession when ON
            float baseSpin = _visualState > 0 ? 0.0085f : 0f;
            _spinYaw += _velYaw + baseSpin;
            _spinPitch += _velPitch;
            _velYaw *= 0.94f;
            _velPitch *= 0.94f;
            if (Math.Abs(_velYaw) < 0.0005f) _velYaw = 0f;
            if (Math.Abs(_velPitch) < 0.0005f) _velPitch = 0f;

            if (_visualState > 0)
                _orbitPhase += 0.026f;

            if (_shockwaveT < 1f)
            {
                _shockwaveT += 0.045f;
                if (_shockwaveT > 1f) _shockwaveT = 1f;
            }
            if (_pulseFlare > 0f)
            {
                _pulseFlare *= 0.90f;
                if (_pulseFlare < 0.01f) _pulseFlare = 0f;
            }

            if (!NeedsAnimation())
            {
                _hoverAmt = _targetHover;
                _pressAmt = _targetPress;
                _activeAmt = _targetActive;
                _tiltX = _targetTiltX;
                _tiltY = _targetTiltY;
                _animTimer.Stop();
            }
            else
            {
                int want = IsHighMotion() ? 16 : 33;
                if (_animTimer.Interval != want) _animTimer.Interval = want;
            }
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _targetHover = 1f;
            EnsureAnimating(fast: true);
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _targetHover = 0f;
            _targetPress = 0f;
            _targetTiltX = 0f;
            _targetTiltY = 0f;
            _mouseDown = false;
            _isDragging = false;
            EnsureAnimating(fast: true);
            base.OnMouseLeave(e);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            float cx = Math.Max(1f, Width * 0.5f);
            float cy = Math.Max(1f, Height * 0.5f);
            float nx = Math.Max(-1f, Math.Min(1f, (e.X - cx) / cx));
            float ny = Math.Max(-1f, Math.Min(1f, (e.Y - cy) / cy));
            _targetTiltX = nx * 0.38f;
            _targetTiltY = ny * 0.38f;

            if (_mouseDown && Enabled)
            {
                int dx = e.X - _downPt.X;
                int dy = e.Y - _downPt.Y;
                if (!_isDragging && (dx * dx + dy * dy) > 36)
                {
                    _isDragging = true;
                    _targetPress = 0f;
                }
                if (_isDragging)
                {
                    float mx = e.X - _lastDragPt.X;
                    float my = e.Y - _lastDragPt.Y;
                    _spinYaw += mx * 0.014f;
                    _spinPitch += my * 0.012f;
                    _velYaw = mx * 0.0085f;
                    _velPitch = my * 0.0075f;
                    _lastDragPt = e.Location;
                }
            }
            EnsureAnimating(fast: true);
            base.OnMouseMove(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && Enabled)
            {
                _mouseDown = true;
                _isDragging = false;
                _downPt = e.Location;
                _lastDragPt = e.Location;
                _targetPress = 1f;
                EnsureAnimating(fast: true);
            }
            base.OnMouseDown(e);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && _mouseDown)
            {
                bool wasDrag = _isDragging;
                _mouseDown = false;
                _isDragging = false;
                _targetPress = 0f;
                if (!wasDrag && Enabled)
                {
                    _shockwaveT = 0f;
                    _velYaw += 0.06f;
                    var h = PowerClicked;
                    if (h != null) h(this, EventArgs.Empty);
                }
                EnsureAnimating(fast: true);
            }
            base.OnMouseUp(e);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            float delta = e.Delta > 0 ? 0.075f : -0.075f;
            _velYaw += delta;
            _velPitch += delta * 0.35f;
            EnsureAnimating(fast: true);
            base.OnMouseWheel(e);
        }

        protected override void OnGotFocus(EventArgs e) { _focused = true; Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { _focused = false; Invalidate(); base.OnLostFocus(e); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                _shockwaveT = 0f;
                EnsureAnimating(fast: true);
                var h = PowerClicked;
                if (h != null) h(this, EventArgs.Empty);
                return;
            }
            base.OnKeyDown(e);
        }

        private Color AccentColor()
        {
            if (_visualState == 2) return ObsidianTheme.Sky;
            if (_visualState == 3) return ObsidianTheme.Amber;
            return ObsidianTheme.Emerald;
        }

        private static PointF Project3D(float x, float y, float z, float cx, float cy, out float zOut)
        {
            zOut = z;
            float inv = Focal / Math.Max(60f, Focal + z);
            return new PointF(cx + x * inv, cy + y * inv);
        }

        private void RotateRingPoint(float angle, float radius, float inclX, float yawOffset,
            out float rx, out float ry, out float rz)
        {
            float x0 = (float)Math.Cos(angle) * radius;
            float y0 = (float)Math.Sin(angle) * radius;
            float z0 = 0f;

            // Ring inclination around X
            float cx1 = (float)Math.Cos(inclX);
            float sx1 = (float)Math.Sin(inclX);
            float y1 = y0 * cx1 - z0 * sx1;
            float z1 = y0 * sx1 + z0 * cx1;
            float x1 = x0;

            // Global spin yaw + mouse tilt X
            float yaw = _spinYaw + yawOffset + _tiltX * 0.9f;
            float cy2 = (float)Math.Cos(yaw);
            float sy2 = (float)Math.Sin(yaw);
            float x2 = x1 * cy2 + z1 * sy2;
            float z2 = -x1 * sy2 + z1 * cy2;
            float y2 = y1;

            // Global spin pitch + mouse tilt Y
            float pitch = _spinPitch + _tiltY * 0.9f;
            float cp = (float)Math.Cos(pitch);
            float sp = (float)Math.Sin(pitch);
            ry = y2 * cp - z2 * sp;
            rz = y2 * sp + z2 * cp;
            rx = x2;
        }

        private void DrawGyroRingHalf(Graphics g, float cx, float cy, float radius, float inclX, float yawOffset,
            bool frontHalf, Color col, float width, float nodePhase)
        {
            PointF[] pts = new PointF[RingSegments + 1];
            float[] zs = new float[RingSegments + 1];
            for (int i = 0; i <= RingSegments; i++)
            {
                float a = (float)(i * Math.PI * 2.0 / RingSegments);
                float rx, ry, rz;
                RotateRingPoint(a, radius, inclX, yawOffset, out rx, out ry, out rz);
                pts[i] = Project3D(rx, ry, rz, cx, cy, out zs[i]);
            }

            using (var pen = new Pen(col, width))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                for (int i = 0; i < RingSegments; i++)
                {
                    bool segFront = (zs[i] + zs[i + 1]) * 0.5f >= 0f;
                    if (segFront == frontHalf)
                        g.DrawLine(pen, pts[i], pts[i + 1]);
                }
            }

            if (frontHalf && _activeAmt > 0.08f)
            {
                float nx, ny, nz;
                RotateRingPoint(nodePhase, radius, inclX, yawOffset, out nx, out ny, out nz);
                if (nz >= -2f)
                {
                    float zo;
                    PointF np = Project3D(nx, ny, nz, cx, cy, out zo);
                    float d = 3.8f * Math.Max(0.85f, DpiScale);
                    using (var halo = new SolidBrush(Color.FromArgb((int)(95 * _activeAmt), col)))
                        g.FillEllipse(halo, np.X - d * 1.4f, np.Y - d * 1.4f, d * 2.8f, d * 2.8f);
                    using (var core = new SolidBrush(Color.FromArgb((int)(235 * _activeAmt), Color.White)))
                        g.FillEllipse(core, np.X - d * 0.45f, np.Y - d * 0.45f, d * 0.9f, d * 0.9f);
                }
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.Clear(Parent != null ? Parent.BackColor : ObsidianTheme.Canvas);

            float size = Math.Min(Width, Height) - 6f;
            if (size < 48f) return;
            float cx = Width * 0.5f;
            float cy = Height * 0.5f;
            float s = Math.Max(0.85f, DpiScale);
            Color accent = AccentColor();

            float outerRingR = size * 0.46f;
            float innerRingR = size * 0.415f;

            // 1. Subtle radial ambient glow when ON (soft hardware light, zero neon slop)
            float glowStrength = Math.Max(_activeAmt, _pulseFlare * 0.55f);
            if (glowStrength > 0.02f)
            {
                float haloSz = size * 0.96f;
                RectangleF haloR = new RectangleF(cx - haloSz * 0.5f, cy - haloSz * 0.5f, haloSz, haloSz);
                using (var hp = new GraphicsPath())
                {
                    hp.AddEllipse(haloR);
                    using (var pgb = new PathGradientBrush(hp))
                    {
                        pgb.CenterColor = Color.FromArgb((int)((30 + _pulseFlare * 28) * glowStrength), accent);
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, accent) };
                        g.FillPath(pgb, hp);
                    }
                }
            }

            // 2. Back halves of the 2 machined 3D orbital gyro-rings
            Color backOuterCol = BlendColor(Color.FromArgb(55, 58, 66), Color.FromArgb(115, accent), _activeAmt * 0.45f);
            Color backInnerCol = BlendColor(Color.FromArgb(46, 48, 56), Color.FromArgb(100, 185, 195, 205), _activeAmt * 0.4f);
            DrawGyroRingHalf(g, cx, cy, outerRingR, 1.08f, 0f, false, backOuterCol, Math.Max(1.0f, 1.1f * s), _orbitPhase);
            DrawGyroRingHalf(g, cx, cy, innerRingR, -0.78f, 1.15f, false, backInnerCol, Math.Max(0.95f, 1.0f * s), -_orbitPhase * 1.35f);

            // 3. Recessed shadow + 3D extruded metallic disc (bevel thickness shifts opposite cursor tilt)
            float wellSz = size * 0.68f;
            float dx = _tiltX * 9f * s;
            float dy = _tiltY * 9f * s;
            float pressOff = _pressAmt * 2.0f * s;

            float shSz = wellSz * (0.98f - _pressAmt * 0.04f);
            RectangleF shR = new RectangleF(cx - shSz * 0.5f - dx * 0.35f, cy - shSz * 0.5f + 5f * s + pressOff * 0.5f, shSz, shSz);
            using (var sp = new GraphicsPath())
            {
                sp.AddEllipse(shR);
                using (var pgb = new PathGradientBrush(sp))
                {
                    pgb.CenterColor = Color.FromArgb((int)(145 - _pressAmt * 35), 0, 0, 0);
                    pgb.SurroundColors = new Color[] { Color.FromArgb(0, 0, 0, 0) };
                    g.FillPath(pgb, sp);
                }
            }

            float discSz = wellSz * (0.89f - _pressAmt * 0.025f);
            float faceCx = cx + dx * 0.45f;
            float faceCy = cy + dy * 0.45f + pressOff;

            // Extruded brushed-titanium side wall
            float sideOffX = -_tiltX * 6.5f * s;
            float sideOffY = (2.6f * s) - _tiltY * 5.0f * s;
            RectangleF sideR = new RectangleF(faceCx - discSz * 0.5f + sideOffX, faceCy - discSz * 0.5f + sideOffY, discSz, discSz);
            using (var sideBr = new LinearGradientBrush(sideR, Color.FromArgb(44, 46, 54), Color.FromArgb(14, 15, 18), 115f))
                g.FillEllipse(sideBr, sideR);
            using (var sidePen = new Pen(Color.FromArgb(62, 65, 75), 1f))
                g.DrawEllipse(sidePen, sideR);

            // Top domed face
            RectangleF discR = new RectangleF(faceCx - discSz * 0.5f, faceCy - discSz * 0.5f, discSz, discSz);
            int hoverBoost = (int)(_hoverAmt * 12);
            Color topFace = Color.FromArgb(46 + hoverBoost, 48 + hoverBoost, 56 + hoverBoost);
            Color botFace = Color.FromArgb(19 + hoverBoost / 2, 20 + hoverBoost / 2, 24 + hoverBoost / 2);
            using (var discBr = new LinearGradientBrush(discR, topFace, botFace, 128f))
                g.FillEllipse(discBr, discR);

            // Dynamic moving specular dome light (glides opposite tilt angle)
            using (var clipPath = new GraphicsPath())
            {
                clipPath.AddEllipse(discR);
                Region prevClip = g.Clip;
                g.SetClip(clipPath, CombineMode.Intersect);
                float specSz = discSz * 0.85f;
                float specX = faceCx - _tiltX * 26f * s - specSz * 0.5f;
                float specY = faceCy - discSz * 0.24f - _tiltY * 22f * s - specSz * 0.5f;
                using (var sp2 = new GraphicsPath())
                {
                    sp2.AddEllipse(specX, specY, specSz, specSz);
                    using (var pgb = new PathGradientBrush(sp2))
                    {
                        pgb.CenterColor = Color.FromArgb(34 + (int)(_hoverAmt * 20), 255, 255, 255);
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, 255, 255, 255) };
                        g.FillPath(pgb, sp2);
                    }
                }
                g.Clip = prevClip;
            }

            // Chamfered rim highlight
            using (var rimBr = new LinearGradientBrush(discR,
                _focused && ShowFocusCues ? ObsidianTheme.Sky : Color.FromArgb(115, 255, 255, 255),
                Color.FromArgb(20, 0, 0, 0), 128f))
            using (var rimPen = new Pen(rimBr, 1.15f))
                g.DrawEllipse(rimPen, discR);

            // Precision inlaid LED status ring
            float ringInset = 7.2f * s;
            RectangleF ledR = new RectangleF(discR.X + ringInset, discR.Y + ringInset, discR.Width - ringInset * 2f, discR.Height - ringInset * 2f);
            Color ledCol = BlendColor(Color.FromArgb(56, 58, 68), accent, Math.Max(_activeAmt, _pulseFlare * 0.6f));
            float ledW = Math.Max(1.4f, 1.75f * s);
            if (_activeAmt > 0.05f || _pulseFlare > 0.04f)
            {
                int glowA = (int)Math.Min(120, 48 * _activeAmt + 52 * _pulseFlare);
                using (var softPen = new Pen(Color.FromArgb(glowA, accent), ledW + 2.4f))
                    g.DrawEllipse(softPen, ledR);
            }
            using (var ledPen = new Pen(ledCol, ledW))
                g.DrawEllipse(ledPen, ledR);

            // Parallax power glyph (floats slightly above the face plane)
            float gSz = 24f * s;
            float gx = faceCx + _tiltX * 4.5f * s - gSz * 0.5f;
            float gy = faceCy + _tiltY * 4.5f * s - gSz * 0.5f;
            Color glyphColor = BlendColor(Color.FromArgb(140, 142, 152), Color.White, _activeAmt);
            if (_activeAmt > 0.5f && _hoverAmt > 0.1f) glyphColor = BlendColor(Color.White, accent, _hoverAmt * 0.25f);
            ObsidianIcons.DrawServiceGlyph(g, ServiceGlyphKind.Power, new RectangleF(gx, gy, gSz, gSz), glyphColor);

            // 4. Front halves of the 2 machined 3D orbital gyro-rings + luminous orbiting nodes
            Color frontOuterCol = BlendColor(Color.FromArgb(95, 100, 114), Color.FromArgb(205, accent), _activeAmt * 0.72f);
            Color frontInnerCol = BlendColor(Color.FromArgb(80, 84, 96), Color.FromArgb(175, 228, 232, 240), _activeAmt * 0.65f);
            DrawGyroRingHalf(g, cx, cy, innerRingR, -0.78f, 1.15f, true, frontInnerCol, Math.Max(1.1f, 1.25f * s), -_orbitPhase * 1.35f);
            DrawGyroRingHalf(g, cx, cy, outerRingR, 1.08f, 0f, true, frontOuterCol, Math.Max(1.3f, 1.55f * s), _orbitPhase);

            // 5. Click 3D expanding shockwave ring
            if (_shockwaveT < 0.99f)
            {
                float swR = wellSz * (0.42f + _shockwaveT * 0.34f);
                float swH = swR * 0.88f;
                int swAlpha = (int)((1f - _shockwaveT) * 185f);
                using (var swPen = new Pen(Color.FromArgb(swAlpha, accent), Math.Max(1.0f, (1f - _shockwaveT) * 2.4f * s)))
                    g.DrawEllipse(swPen, cx - swR, cy - swH, swR * 2f, swH * 2f);
            }
        }

        private static Color BlendColor(Color a, Color b, float t)
        {
            if (t <= 0f) return a;
            if (t >= 1f) return b;
            return Color.FromArgb(
                (int)(a.A + (b.A - a.A) * t),
                (int)(a.R + (b.R - a.R) * t),
                (int)(a.G + (b.G - a.G) * t),
                (int)(a.B + (b.B - a.B) * t));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { _animTimer.Stop(); _animTimer.Dispose(); } catch { }
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// Razor-thin live micro-oscilloscope strip reacting to real Colexit handshake events.
    /// Zero idle CPU: stops its timer immediately once the wave energy settles.
    /// </summary>
    public sealed class PulseWaveformStrip : Control
    {
        private readonly Timer _timer;
        private float _energy;
        private float _phase;
        private bool _paused;
        private Color _accent = ObsidianTheme.Emerald;

        public PulseWaveformStrip()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = ObsidianTheme.Canvas;
            UpdateStyles();
            _timer = new Timer { Interval = 24 };
            _timer.Tick += OnTick;
        }

        public void SetAccent(Color c)
        {
            if (_accent != c) { _accent = c; Invalidate(); }
        }

        public void SetPaused(bool paused)
        {
            _paused = paused;
            if (paused) _timer.Stop();
            else if (_energy > 0.01f && Visible && !IsDisposed) _timer.Start();
        }

        public void NotifyActivity(int deltaWins)
        {
            float boost = Math.Min(1f, 0.35f + deltaWins * 0.14f);
            if (boost > _energy) _energy = boost;
            if (!_paused && Visible && !IsDisposed && !_timer.Enabled) _timer.Start();
        }

        public void StopAnimation()
        {
            _energy = 0f;
            if (_timer.Enabled) _timer.Stop();
            Invalidate();
        }

        private void OnTick(object sender, EventArgs e)
        {
            if (_paused || !Visible || IsDisposed || Disposing) { _timer.Stop(); return; }
            _phase += 0.36f;
            _energy *= 0.93f;
            if (_energy < 0.01f)
            {
                _energy = 0f;
                _timer.Stop();
            }
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : ObsidianTheme.Canvas);
            int w = Width;
            int h = Height;
            if (w < 16 || h < 6) return;
            float midY = h * 0.5f;

            using (var basePen = new Pen(ObsidianTheme.Border, 1f))
                g.DrawLine(basePen, 0, midY, w, midY);

            if (_energy < 0.015f) return;

            const int samples = 44;
            PointF[] pts = new PointF[samples];
            float amp = (h * 0.42f) * _energy;
            for (int i = 0; i < samples; i++)
            {
                float t = i / (float)(samples - 1);
                float env = (float)Math.Sin(t * Math.PI);
                env = env * env;
                float y = midY + (float)Math.Sin(t * 14f - _phase) * env * amp;
                pts[i] = new PointF(t * (w - 1), y);
            }
            using (var wavePen = new Pen(Color.FromArgb((int)(195 * Math.Min(1f, _energy + 0.25f)), _accent), 1.35f))
            {
                wavePen.LineJoin = LineJoin.Round;
                g.DrawLines(wavePen, pts);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { try { _timer.Stop(); _timer.Dispose(); } catch { } }
            base.Dispose(disposing);
        }
    }

    public sealed class ObsidianButton : Control
    {
        private bool _hover;
        private bool _pressed;
        private bool _focused;
        private Point _mousePt;

        public ObsidianButtonStyle Style { get; set; }
        public ServiceGlyphKind Glyph { get; set; }
        public float DpiScale { get; set; }

        public ObsidianButton()
        {
            Style = ObsidianButtonStyle.Secondary;
            Glyph = ServiceGlyphKind.None;
            DpiScale = 1.0f;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable | ControlStyles.StandardClick, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            UpdateStyles();
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            _mousePt = e.Location;
            if (_hover && Enabled) Invalidate();
            base.OnMouseMove(e);
        }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && Enabled) { _pressed = true; Invalidate(); }
            base.OnMouseDown(e);
        }
        protected override void OnMouseUp(MouseEventArgs e)
        {
            if (_pressed) { _pressed = false; Invalidate(); }
            base.OnMouseUp(e);
        }
        protected override void OnGotFocus(EventArgs e) { _focused = true; Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { _focused = false; Invalidate(); base.OnLostFocus(e); }
        protected override void OnEnabledChanged(EventArgs e) { Cursor = Enabled ? Cursors.Hand : Cursors.Default; Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                OnClick(EventArgs.Empty);
                return;
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear(Parent != null ? Parent.BackColor : ObsidianTheme.Canvas);

            Color fill, border, fg;
            switch (Style)
            {
                case ObsidianButtonStyle.Primary:
                    fill = !Enabled ? ObsidianTheme.Elevated : (_pressed ? Color.FromArgb(215, 215, 220) : (_hover ? Color.White : ObsidianTheme.TextPrimary));
                    border = fill;
                    fg = !Enabled ? ObsidianTheme.TextMuted : ObsidianTheme.DarkInk;
                    break;
                case ObsidianButtonStyle.Danger:
                    fill = !Enabled ? ObsidianTheme.Card : (_pressed ? Color.FromArgb(36, 17, 20) : (_hover ? Color.FromArgb(56, 24, 29) : ObsidianTheme.RoseDeep));
                    border = !Enabled ? ObsidianTheme.Border : (_hover ? ObsidianTheme.Rose : ObsidianTheme.RoseBorder);
                    fg = !Enabled ? ObsidianTheme.TextMuted : Color.FromArgb(252, 165, 165);
                    break;
                case ObsidianButtonStyle.Ghost:
                    fill = (_hover && Enabled) ? ObsidianTheme.Elevated : Color.Transparent;
                    border = (_hover && Enabled) ? ObsidianTheme.BorderHover : Color.Transparent;
                    fg = !Enabled ? ObsidianTheme.TextMuted : (_hover ? ObsidianTheme.TextPrimary : ObsidianTheme.TextSecondary);
                    break;
                default:
                    fill = !Enabled ? ObsidianTheme.Card : (_pressed ? Color.FromArgb(24, 24, 28) : (_hover ? Color.FromArgb(38, 38, 44) : Color.FromArgb(29, 29, 34)));
                    border = !Enabled ? ObsidianTheme.Border : (_hover ? ObsidianTheme.BorderHover : Color.FromArgb(46, 46, 52));
                    fg = !Enabled ? ObsidianTheme.TextMuted : ObsidianTheme.TextPrimary;
                    break;
            }
            if (_focused && Enabled && ShowFocusCues) border = ObsidianTheme.TextSecondary;

            float rad = 6f * Math.Max(0.85f, DpiScale);
            ObsidianDraw.FillRounded(g, new Rectangle(0, 0, Width, Height), rad, fill, border, 1f);

            // Cursor-tracking Fluent Reveal specular sheen on hover
            if (_hover && Enabled && Style != ObsidianButtonStyle.Primary)
            {
                using (var bp = ObsidianDraw.CreateRoundedPath(new RectangleF(1f, 1f, Width - 2f, Height - 2f), rad))
                using (var sp = new GraphicsPath())
                {
                    float sr = Math.Max(Width, Height) * 0.65f;
                    sp.AddEllipse(_mousePt.X - sr, _mousePt.Y - sr, sr * 2f, sr * 2f);
                    Region prev = g.Clip;
                    g.SetClip(bp, CombineMode.Intersect);
                    using (var pgb = new PathGradientBrush(sp))
                    {
                        pgb.CenterColor = Color.FromArgb(Style == ObsidianButtonStyle.Danger ? 34 : 26, 255, 255, 255);
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, 255, 255, 255) };
                        g.FillPath(pgb, sp);
                    }
                    g.Clip = prev;
                }
                float hx0 = Math.Max(rad, _mousePt.X - 36f);
                float hx1 = Math.Min(Width - rad, _mousePt.X + 36f);
                if (hx1 > hx0 + 4f)
                {
                    using (var topPen = new Pen(Color.FromArgb(65, 255, 255, 255), 1f))
                        g.DrawLine(topPen, hx0, 0.5f, hx1, 0.5f);
                }
            }

            string txt = Text ?? "";
            int glyphSz = Glyph != ServiceGlyphKind.None ? (int)Math.Round(12 * Math.Max(0.85f, DpiScale)) : 0;
            int gap = glyphSz > 0 && txt.Length > 0 ? (int)Math.Round(6 * Math.Max(0.85f, DpiScale)) : 0;
            int yShift = _pressed ? 1 : 0;

            using (var fmt = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            })
            using (var br = new SolidBrush(fg))
            {
                if (glyphSz > 0 && txt.Length == 0)
                {
                    ObsidianIcons.DrawServiceGlyph(g, Glyph,
                        new RectangleF((Width - glyphSz) * 0.5f, (Height - glyphSz) * 0.5f + yShift, glyphSz, glyphSz), fg);
                }
                else if (glyphSz > 0)
                {
                    float textW = g.MeasureString(txt, Font).Width;
                    float totalW = glyphSz + gap + textW;
                    float startX = Math.Max(6f, (Width - totalW) * 0.5f);
                    ObsidianIcons.DrawServiceGlyph(g, Glyph,
                        new RectangleF(startX, (Height - glyphSz) * 0.5f + yShift, glyphSz, glyphSz), fg);
                    using (var leftFmt = new StringFormat(fmt) { Alignment = StringAlignment.Near })
                        g.DrawString(txt, Font, br, new RectangleF(startX + glyphSz + gap, yShift, Math.Max(10f, Width - startX - glyphSz - gap - 4f), Height), leftFmt);
                }
                else
                {
                    g.DrawString(txt, Font, br, new RectangleF(4f, yShift, Width - 8f, Height), fmt);
                }
            }
        }
    }

    public sealed class ObsidianToggle : Control
    {
        private bool _checked;
        private bool _hover;
        private bool _focused;

        public string Subtitle { get; set; }
        public float DpiScale { get; set; }
        public Font TitleFont { get; set; }
        public Font SubtitleFont { get; set; }
        public event EventHandler CheckedChanged;

        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked == value) return;
                _checked = value;
                Invalidate();
                var h = CheckedChanged;
                if (h != null) h(this, EventArgs.Empty);
            }
        }

        public ObsidianToggle()
        {
            Subtitle = "";
            DpiScale = 1.0f;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            UpdateStyles();
        }

        public void SetCheckedSilent(bool value)
        {
            if (_checked == value) return;
            _checked = value;
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnGotFocus(EventArgs e) { _focused = true; Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { _focused = false; Invalidate(); base.OnLostFocus(e); }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            if (Enabled && e.Button == MouseButtons.Left) Checked = !Checked;
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                Checked = !Checked;
                return;
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear((_hover && Enabled) ? ObsidianTheme.Elevated : ObsidianTheme.Card);

            if (_focused && Enabled && ShowFocusCues)
            {
                using (var pen = new Pen(ObsidianTheme.BorderHover, 1f))
                    g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
            }

            float s = Math.Max(0.85f, DpiScale);
            int padX = (int)Math.Round(12 * s);
            int pillW = (int)Math.Round(32 * s);
            int pillH = (int)Math.Round(18 * s);
            int pillX = Width - padX - pillW;
            int pillY = (Height - pillH) / 2;

            Color trackFill = _checked ? ObsidianTheme.Emerald : ObsidianTheme.InputSurface;
            Color trackBorder = _checked ? ObsidianTheme.Emerald : ObsidianTheme.BorderHover;
            if (!Enabled) { trackFill = ObsidianTheme.Card; trackBorder = ObsidianTheme.Border; }
            ObsidianDraw.FillRounded(g, new Rectangle(pillX, pillY, pillW, pillH), pillH * 0.5f, trackFill, trackBorder, 1f);

            int knobSz = Math.Max(10, pillH - (int)Math.Round(6 * s));
            int knobPad = (pillH - knobSz) / 2;
            int knobX = _checked ? (pillX + pillW - knobPad - knobSz) : (pillX + knobPad);
            using (var br = new SolidBrush(Enabled ? (_checked ? Color.White : ObsidianTheme.TextSecondary) : ObsidianTheme.BorderHover))
                g.FillEllipse(br, knobX, pillY + knobPad, knobSz, knobSz);

            int textW = Math.Max(60, pillX - padX - (int)Math.Round(10 * s));
            using (var fmt = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Near,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            })
            using (var tb = new SolidBrush(Enabled ? ObsidianTheme.TextPrimary : ObsidianTheme.TextMuted))
            using (var sb = new SolidBrush(ObsidianTheme.TextMuted))
            {
                if (!string.IsNullOrEmpty(Subtitle))
                {
                    int mid = Height / 2;
                    g.DrawString(Text ?? "", TitleFont ?? Font, tb, new RectangleF(padX, mid - (int)Math.Round(14 * s), textW, (int)Math.Round(15 * s)), fmt);
                    g.DrawString(Subtitle, SubtitleFont ?? Font, sb, new RectangleF(padX, mid + (int)Math.Round(1 * s), textW, (int)Math.Round(13 * s)), fmt);
                }
                else
                {
                    g.DrawString(Text ?? "", TitleFont ?? Font, tb, new RectangleF(padX, 0, textW, Height), fmt);
                }
            }
        }
    }

    public sealed class ObsidianTabBar : Control
    {
        private readonly Timer _slideTimer;
        private string[] _tabs = new string[0];
        private int _selectedIndex;
        private int _hoverIndex = -1;
        private Rectangle[] _rects = new Rectangle[0];
        private float _pillX;
        private float _pillW;
        private bool _pillInit;

        public float DpiScale { get; set; }
        public event EventHandler SelectedIndexChanged;

        public string[] Tabs
        {
            get { return _tabs; }
            set { _tabs = value ?? new string[0]; ComputeRects(); Invalidate(); }
        }

        public int SelectedIndex
        {
            get { return _selectedIndex; }
            set
            {
                if (_tabs.Length == 0) return;
                int clamped = Math.Max(0, Math.Min(_tabs.Length - 1, value));
                if (_selectedIndex == clamped) return;
                _selectedIndex = clamped;
                if (_pillInit && !IsDisposed && Visible && !_slideTimer.Enabled) _slideTimer.Start();
                Invalidate();
                var h = SelectedIndexChanged;
                if (h != null) h(this, EventArgs.Empty);
            }
        }

        public ObsidianTabBar()
        {
            DpiScale = 1.0f;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            UpdateStyles();
            _slideTimer = new Timer { Interval = 16 };
            _slideTimer.Tick += OnSlideTick;
        }

        private void OnSlideTick(object sender, EventArgs e)
        {
            if (IsDisposed || Disposing || _selectedIndex < 0 || _selectedIndex >= _rects.Length)
            {
                _slideTimer.Stop();
                return;
            }
            Rectangle target = _rects[_selectedIndex];
            _pillX += (target.X - _pillX) * 0.28f;
            _pillW += (target.Width - _pillW) * 0.28f;
            if (Math.Abs(target.X - _pillX) < 0.5f && Math.Abs(target.Width - _pillW) < 0.5f)
            {
                _pillX = target.X;
                _pillW = target.Width;
                _slideTimer.Stop();
            }
            Invalidate();
        }

        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            ComputeRects();
        }

        private void ComputeRects()
        {
            int n = _tabs.Length;
            if (n == 0) { _rects = new Rectangle[0]; return; }
            _rects = new Rectangle[n];
            int pad = (int)Math.Round(2 * Math.Max(0.85f, DpiScale));
            int gap = (int)Math.Round(2 * Math.Max(0.85f, DpiScale));
            int avail = Math.Max(n * 24, Width - pad * 2 - gap * (n - 1));
            int w = avail / n;
            int x = pad;
            for (int i = 0; i < n; i++)
            {
                int cw = (i == n - 1) ? Math.Max(20, Width - pad - x) : w;
                _rects[i] = new Rectangle(x, pad, cw, Math.Max(14, Height - pad * 2));
                x += cw + gap;
            }
            if (_selectedIndex >= 0 && _selectedIndex < _rects.Length)
            {
                _pillX = _rects[_selectedIndex].X;
                _pillW = _rects[_selectedIndex].Width;
                _pillInit = true;
            }
        }

        private int HitTab(Point pt)
        {
            for (int i = 0; i < _rects.Length; i++)
                if (_rects[i].Contains(pt)) return i;
            return -1;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            int idx = HitTab(e.Location);
            if (idx != _hoverIndex) { _hoverIndex = idx; Invalidate(); }
            base.OnMouseMove(e);
        }
        protected override void OnMouseLeave(EventArgs e) { if (_hoverIndex != -1) { _hoverIndex = -1; Invalidate(); } base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left) return;
            int idx = HitTab(e.Location);
            if (idx >= 0) SelectedIndex = idx;
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Left) { SelectedIndex = _selectedIndex - 1; e.Handled = true; return; }
            if (e.KeyCode == Keys.Right) { SelectedIndex = _selectedIndex + 1; e.Handled = true; return; }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear(ObsidianTheme.Canvas);

            float s = Math.Max(0.85f, DpiScale);
            ObsidianDraw.FillRounded(g, new Rectangle(0, 0, Width, Height), 7f * s, ObsidianTheme.Card, ObsidianTheme.Border, 1f);

            if (_pillInit && _rects.Length > 0 && _selectedIndex < _rects.Length)
            {
                Rectangle activeRect = new Rectangle((int)Math.Round(_pillX), _rects[_selectedIndex].Y, Math.Max(14, (int)Math.Round(_pillW)), _rects[_selectedIndex].Height);
                ObsidianDraw.FillRounded(g, activeRect, 5f * s, Color.FromArgb(42, 42, 48), Color.FromArgb(62, 62, 70), 1f);
            }

            using (var fmt = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            })
            {
                for (int i = 0; i < _rects.Length && i < _tabs.Length; i++)
                {
                    Rectangle r = _rects[i];
                    bool active = (i == _selectedIndex);
                    bool hov = (i == _hoverIndex);

                    if (!active && hov)
                        ObsidianDraw.FillRounded(g, r, 5f * s, Color.FromArgb(29, 29, 34), Color.Transparent, 0f);

                    Color fg = active ? ObsidianTheme.TextPrimary : (hov ? ObsidianTheme.TextSecondary : ObsidianTheme.TextMuted);
                    using (var br = new SolidBrush(fg))
                        g.DrawString(_tabs[i], Font, br, r, fmt);
                }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { try { _slideTimer.Stop(); _slideTimer.Dispose(); } catch { } }
            base.Dispose(disposing);
        }
    }

    public sealed class ObsidianLogBox : ListBox
    {
        private string _lastTailLine = "";
        private int _lastCount;

        public ObsidianLogBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            BorderStyle = BorderStyle.None;
            BackColor = ObsidianTheme.InputSurface;
            ForeColor = ObsidianTheme.TextSecondary;
            IntegralHeight = false;
            HorizontalScrollbar = false;
            SelectionMode = SelectionMode.One;
        }

        public void SyncLogs(System.Collections.Generic.IList<string> logs)
        {
            if (IsDisposed || Disposing) return;
            if (logs == null || logs.Count == 0)
            {
                if (Items.Count > 0) { Items.Clear(); _lastTailLine = ""; _lastCount = 0; }
                return;
            }
            string newTail = logs[logs.Count - 1] ?? "";
            if (logs.Count == _lastCount && string.Equals(newTail, _lastTailLine, StringComparison.Ordinal)) return;

            int visible = Math.Max(1, ClientSize.Height / Math.Max(1, ItemHeight));
            bool atBottom = Items.Count == 0 || (TopIndex + visible >= Items.Count - 1);
            int savedTop = TopIndex;

            int appendStart = -1;
            if (_lastCount > 0 && !string.IsNullOrEmpty(_lastTailLine))
            {
                for (int i = logs.Count - 1; i >= 0; i--)
                    if (string.Equals(logs[i], _lastTailLine, StringComparison.Ordinal)) { appendStart = i + 1; break; }
            }

            BeginUpdate();
            try
            {
                if (appendStart < 0 || Items.Count == 0)
                {
                    Items.Clear();
                    for (int i = 0; i < logs.Count; i++) Items.Add(logs[i] ?? "");
                }
                else
                {
                    for (int i = appendStart; i < logs.Count; i++) Items.Add(logs[i] ?? "");
                    int trimmed = 0;
                    while (Items.Count > 300) { Items.RemoveAt(0); trimmed++; }
                    if (!atBottom && trimmed > 0) savedTop = Math.Max(0, savedTop - trimmed);
                }
                if (atBottom && Items.Count > 0) TopIndex = Math.Max(0, Items.Count - visible);
                else if (Items.Count > 0) TopIndex = Math.Max(0, Math.Min(Items.Count - 1, savedTop));
            }
            finally { EndUpdate(); }

            _lastCount = logs.Count;
            _lastTailLine = newTail;
        }

        public void ResetLogView() { Items.Clear(); _lastTailLine = ""; _lastCount = 0; }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0 || e.Index >= Items.Count) return;
            Graphics g = e.Graphics;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            bool sel = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
            using (var bg = new SolidBrush(sel ? ObsidianTheme.Elevated : ObsidianTheme.InputSurface))
                g.FillRectangle(bg, e.Bounds);

            string line = Items[e.Index] as string ?? "";
            if (line.Length == 0) return;

            Color fg = ObsidianTheme.TextSecondary;
            if (line.IndexOf("ошиб", StringComparison.OrdinalIgnoreCase) >= 0 || line.IndexOf("FAIL", StringComparison.OrdinalIgnoreCase) >= 0) fg = ObsidianTheme.Rose;
            else if (line.IndexOf("ВНИМАНИЕ", StringComparison.OrdinalIgnoreCase) >= 0 || line.IndexOf("конфликт", StringComparison.OrdinalIgnoreCase) >= 0) fg = ObsidianTheme.Amber;
            else if (line.IndexOf("запущено", StringComparison.OrdinalIgnoreCase) >= 0 || line.IndexOf("готов", StringComparison.OrdinalIgnoreCase) >= 0) fg = ObsidianTheme.Emerald;

            using (var fmt = new StringFormat(StringFormatFlags.NoWrap)
            {
                Alignment = StringAlignment.Near,
                LineAlignment = StringAlignment.Center,
                Trimming = StringTrimming.EllipsisCharacter
            })
            {
                int pad = 8;
                int x = e.Bounds.X + pad;
                int w = Math.Max(10, e.Bounds.Width - pad * 2);
                if (line.Length > 4 && line[0] == '[')
                {
                    int close = line.IndexOf(']');
                    if (close > 1 && close <= 14 && close + 1 < line.Length)
                    {
                        string ts = line.Substring(0, close + 1) + " ";
                        string rest = line.Substring(close + 1).TrimStart();
                        float tsW = g.MeasureString(ts, Font).Width;
                        if (tsW < w - 24f)
                        {
                            using (var mb = new SolidBrush(ObsidianTheme.TextMuted))
                                g.DrawString(ts, Font, mb, new RectangleF(x, e.Bounds.Y, tsW + 2f, e.Bounds.Height), fmt);
                            using (var fb = new SolidBrush(fg))
                                g.DrawString(rest, Font, fb, new RectangleF(x + tsW, e.Bounds.Y, Math.Max(10f, w - tsW), e.Bounds.Height), fmt);
                            return;
                        }
                    }
                }
                using (var fb = new SolidBrush(fg))
                    g.DrawString(line, Font, fb, new RectangleF(x, e.Bounds.Y, w, e.Bounds.Height), fmt);
            }
        }
    }

    public sealed class ObsidianTrayRenderer : ToolStripProfessionalRenderer, IDisposable
    {
        public Font RegularFont { get; private set; }
        public Font SemiboldFont { get; private set; }

        public ObsidianTrayRenderer(float dpiScale)
        {
            float s = ObsidianDwm.ClampScale(dpiScale);
            float px = Math.Max(11f, 9f * (96f / 72f) * s);
            RegularFont = new Font("Segoe UI", px, FontStyle.Regular, GraphicsUnit.Pixel);
            SemiboldFont = new Font("Segoe UI Semibold", px, FontStyle.Bold, GraphicsUnit.Pixel);
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e) { e.Graphics.Clear(ObsidianTheme.Card); }
        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            using (var pen = new Pen(ObsidianTheme.Border, 1f))
                e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        }
        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }
        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            int y = e.Item.ContentRectangle.Top + e.Item.ContentRectangle.Height / 2;
            using (var pen = new Pen(ObsidianTheme.Border, 1f))
                e.Graphics.DrawLine(pen, 10, y, e.Item.Width - 10, y);
        }
        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            if (e.Item.Selected && e.Item.Enabled)
                ObsidianDraw.FillRounded(e.Graphics, new Rectangle(4, 1, e.Item.Width - 8, e.Item.Height - 2), 4f, ObsidianTheme.Elevated, Color.Transparent, 0f);
        }
        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            string tag = e.Item.Tag as string ?? "";
            e.TextColor = (tag == "danger" && e.Item.Selected) ? ObsidianTheme.Rose : (!e.Item.Enabled ? ObsidianTheme.TextMuted : ObsidianTheme.TextPrimary);
            base.OnRenderItemText(e);
        }
        public void Dispose()
        {
            if (RegularFont != null) { try { RegularFont.Dispose(); } catch { } RegularFont = null; }
            if (SemiboldFont != null) { try { SemiboldFont.Dispose(); } catch { } SemiboldFont = null; }
        }
    }
}
