using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace NetPulse.V6
{
    public struct Vec3f
    {
        public float X, Y, Z;

        public Vec3f(float x, float y, float z) { X = x; Y = y; Z = z; }

        public static Vec3f operator +(Vec3f a, Vec3f b) { return new Vec3f(a.X + b.X, a.Y + b.Y, a.Z + b.Z); }
        public static Vec3f operator -(Vec3f a, Vec3f b) { return new Vec3f(a.X - b.X, a.Y - b.Y, a.Z - b.Z); }
        public static Vec3f operator *(Vec3f a, float s) { return new Vec3f(a.X * s, a.Y * s, a.Z * s); }

        public static float Dot(Vec3f a, Vec3f b) { return a.X * b.X + a.Y * b.Y + a.Z * b.Z; }

        public Vec3f Normalized()
        {
            float len = (float)Math.Sqrt(X * X + Y * Y + Z * Z);
            if (len < 1e-6f) return new Vec3f(0f, 0f, 1f);
            return new Vec3f(X / len, Y / len, Z / len);
        }
    }

    public struct Quatf
    {
        public float W, X, Y, Z;

        public Quatf(float w, float x, float y, float z) { W = w; X = x; Y = y; Z = z; }

        public static readonly Quatf Identity = new Quatf(1f, 0f, 0f, 0f);

        public static Quatf FromAxisAngle(float ax, float ay, float az, float angleRad)
        {
            float half = angleRad * 0.5f;
            float s = (float)Math.Sin(half);
            float c = (float)Math.Cos(half);
            float len = (float)Math.Sqrt(ax * ax + ay * ay + az * az);
            if (len < 1e-6f) return Identity;
            return new Quatf(c, ax / len * s, ay / len * s, az / len * s).Normalized();
        }

        public static Quatf Multiply(Quatf a, Quatf b)
        {
            return new Quatf(
                a.W * b.W - a.X * b.X - a.Y * b.Y - a.Z * b.Z,
                a.W * b.X + a.X * b.W + a.Y * b.Z - a.Z * b.Y,
                a.W * b.Y - a.X * b.Z + a.Y * b.W + a.Z * b.X,
                a.W * b.Z + a.X * b.Y - a.Y * b.X + a.Z * b.W);
        }

        public Quatf Normalized()
        {
            float n = (float)Math.Sqrt(W * W + X * X + Y * Y + Z * Z);
            if (n < 1e-6f) return Identity;
            return new Quatf(W / n, X / n, Y / n, Z / n);
        }

        public Vec3f Rotate(Vec3f v)
        {
            float tx = 2f * (Y * v.Z - Z * v.Y);
            float ty = 2f * (Z * v.X - X * v.Z);
            float tz = 2f * (X * v.Y - Y * v.X);
            return new Vec3f(
                v.X + W * tx + (Y * tz - Z * ty),
                v.Y + W * ty + (Z * tx - X * tz),
                v.Z + W * tz + (X * ty - Y * tx));
        }

        public static float Dot(Quatf a, Quatf b)
        {
            return a.W * b.W + a.X * b.X + a.Y * b.Y + a.Z * b.Z;
        }

        public static Quatf Slerp(Quatf a, Quatf b, float t)
        {
            if (t <= 0f) return a.Normalized();
            if (t >= 1f) return b.Normalized();
            float d = Dot(a, b);
            Quatf bb = b;
            if (d < 0f)
            {
                d = -d;
                bb = new Quatf(-b.W, -b.X, -b.Y, -b.Z);
            }
            if (d > 0.9995f)
            {
                return new Quatf(
                    a.W + (bb.W - a.W) * t,
                    a.X + (bb.X - a.X) * t,
                    a.Y + (bb.Y - a.Y) * t,
                    a.Z + (bb.Z - a.Z) * t).Normalized();
            }
            float theta0 = (float)Math.Acos(Math.Max(-1f, Math.Min(1f, d)));
            float sin0 = (float)Math.Sin(theta0);
            float theta = theta0 * t;
            float s0 = (float)Math.Cos(theta) - d * (float)Math.Sin(theta) / sin0;
            float s1 = (float)Math.Sin(theta) / sin0;
            return new Quatf(
                s0 * a.W + s1 * bb.W,
                s0 * a.X + s1 * bb.X,
                s0 * a.Y + s1 * bb.Y,
                s0 * a.Z + s1 * bb.Z).Normalized();
        }
    }

    public enum CubeHitAction
    {
        None = 0,
        CubeFace = 1,
        TogglePower = 2,
        MinimizeTray = 3,
        ExitApp = 4,
        RunProbes = 5,
        CleanSw = 6,
        ToggleSetting = 7,
        ResetCaches = 8,
        CopyReport = 9,
        CopyLogs = 10,
        ClearLogs = 11,
        EditDomains = 12,
        EditRelay = 13,
        DockTab = 14,
        DockDrag = 15
    }

    public struct CubeHitResult
    {
        public bool Hit;
        public int FaceIndex;
        public float U; // 0..1 left -> right
        public float V; // 0..1 top -> bottom
        public CubeHitAction Action;
        public int Arg;
    }

    public sealed class CubeFaceDef
    {
        public readonly int Index;
        public readonly string Title;
        public readonly string DockLabel;
        public readonly Vec3f Normal;
        public readonly Vec3f Right;
        public readonly Vec3f Up;
        public readonly Quatf TargetRotation;

        public CubeFaceDef(int index, string title, string dockLabel, Vec3f normal, Vec3f right, Vec3f up, Quatf targetRot)
        {
            Index = index;
            Title = title;
            DockLabel = dockLabel;
            Normal = normal;
            Right = right;
            Up = up;
            TargetRotation = targetRot.Normalized();
        }
    }

    public sealed class CubeHitRegion
    {
        public RectangleF Rect; // in 0..360 face texture coordinates
        public CubeHitAction Action;
        public int Arg;

        public CubeHitRegion(float x, float y, float w, float h, CubeHitAction action, int arg = 0)
        {
            Rect = new RectangleF(x, y, w, h);
            Action = action;
            Arg = arg;
        }
    }

    public sealed class CubeRipple
    {
        public int FaceIndex;
        public float U;
        public float V;
        public float Progress; // 0..1
        public Color Color;
    }

    public static class CubeLayout
    {
        public const int LogicalCanvasW = 540;
        public const int LogicalCanvasH = 580;
        public const float LogicalCenterX = 270f;
        public const float LogicalCenterY = 258f;
        public const float CubeHalf = 152f;
        public const float CamDist = 1180f;
        public const int FaceTexSize = 360;
        public const float DockY = 516f;
        public const float DockW = 456f;
        public const float DockH = 38f;
        public const float DockGripW = 28f;

        private const float HalfPi = (float)(Math.PI * 0.5);
        private const float Pi = (float)Math.PI;

        public static readonly CubeFaceDef[] Faces =
        {
            new CubeFaceDef(0, "ЗАЩИТА",    "Защита",  new Vec3f( 0,  0,  1), new Vec3f( 1, 0,  0), new Vec3f(0, 1,  0), Quatf.Identity),
            new CubeFaceDef(1, "СЕРВИСЫ",   "Сервисы", new Vec3f( 1,  0,  0), new Vec3f( 0, 0, -1), new Vec3f(0, 1,  0), Quatf.FromAxisAngle(0, 1, 0, -HalfPi)),
            new CubeFaceDef(2, "НАСТРОЙКИ", "Настр",   new Vec3f( 0,  0, -1), new Vec3f(-1, 0,  0), new Vec3f(0, 1,  0), Quatf.FromAxisAngle(0, 1, 0,  Pi)),
            new CubeFaceDef(3, "ЛОГ",       "Лог",     new Vec3f(-1,  0,  0), new Vec3f( 0, 0,  1), new Vec3f(0, 1,  0), Quatf.FromAxisAngle(0, 1, 0,  HalfPi)),
            new CubeFaceDef(4, "ДОМЕНЫ",    "Домены",  new Vec3f( 0,  1,  0), new Vec3f( 1, 0,  0), new Vec3f(0, 0, -1), Quatf.FromAxisAngle(1, 0, 0,  HalfPi)),
            new CubeFaceDef(5, "СИСТЕМА",   "Сеть",    new Vec3f( 0, -1,  0), new Vec3f( 1, 0,  0), new Vec3f(0, 0,  1), Quatf.FromAxisAngle(1, 0, 0, -HalfPi))
        };

        public static readonly CubeHitRegion[] CommonTopBar =
        {
            new CubeHitRegion(286, 8, 28, 24, CubeHitAction.MinimizeTray),
            new CubeHitRegion(320, 8, 28, 24, CubeHitAction.ExitApp)
        };

        public static readonly CubeHitRegion[] Face0Regions =
        {
            new CubeHitRegion(106, 78, 148, 148, CubeHitAction.TogglePower)
        };

        public static readonly CubeHitRegion[] Face1Regions =
        {
            new CubeHitRegion(14, 308, 160, 36, CubeHitAction.RunProbes),
            new CubeHitRegion(186, 308, 160, 36, CubeHitAction.CleanSw)
        };

        public static readonly CubeHitRegion[] Face2Regions = BuildFace2Regions();

        public static readonly CubeHitRegion[] Face3Regions =
        {
            new CubeHitRegion(14, 308, 160, 36, CubeHitAction.CopyLogs),
            new CubeHitRegion(186, 308, 160, 36, CubeHitAction.ClearLogs)
        };

        public static readonly CubeHitRegion[] Face4Regions =
        {
            new CubeHitRegion(14, 308, 332, 36, CubeHitAction.EditDomains)
        };

        public static readonly CubeHitRegion[] Face5Regions =
        {
            new CubeHitRegion(14, 308, 160, 36, CubeHitAction.EditRelay),
            new CubeHitRegion(186, 308, 160, 36, CubeHitAction.ExitApp)
        };

        private static CubeHitRegion[] BuildFace2Regions()
        {
            var list = new CubeHitRegion[9];
            for (int i = 0; i < 7; i++)
                list[i] = new CubeHitRegion(12, 42 + i * 37, 336, 35, CubeHitAction.ToggleSetting, i);
            list[7] = new CubeHitRegion(14, 309, 160, 35, CubeHitAction.ResetCaches);
            list[8] = new CubeHitRegion(186, 309, 160, 35, CubeHitAction.CopyReport);
            return list;
        }

        public static CubeHitRegion[] GetFaceRegions(int faceIdx)
        {
            switch (faceIdx)
            {
                case 0: return Face0Regions;
                case 1: return Face1Regions;
                case 2: return Face2Regions;
                case 3: return Face3Regions;
                case 4: return Face4Regions;
                case 5: return Face5Regions;
                default: return Face0Regions;
            }
        }

        public static RectangleF GetDockRect(float scale)
        {
            float w = DockW * scale;
            float h = DockH * scale;
            float x = (LogicalCanvasW * scale - w) * 0.5f;
            float y = DockY * scale;
            return new RectangleF(x, y, w, h);
        }

        public static RectangleF GetDockTabRect(int idx, float scale)
        {
            RectangleF dock = GetDockRect(scale);
            float gripW = DockGripW * scale;
            float pad = 4f * scale;
            float avail = dock.Width - gripW - pad * 2f;
            float tabW = avail / 6f;
            return new RectangleF(dock.X + gripW + pad + idx * tabW, dock.Y + pad, tabW, dock.Height - pad * 2f);
        }
    }

    public sealed class CubePhysics
    {
        public Quatf Orientation = Quatf.Identity;
        public Quatf TargetOrientation = Quatf.Identity;
        public int ActiveFace = 0;
        public bool Dragging;
        public bool Snapping;
        public float VelYaw;
        public float VelPitch;
        public float RecoilX;
        public float RecoilY;
        public float RecoilVelX;
        public float RecoilVelY;

        public float Scale = 1f;
        public float Opacity = 1f;
        public float AnimTime;
        public bool Appearing;
        public bool Disappearing;
        private Action _onDisappearDone;

        public float AmbientPhase;
        public float CoreSpin;
        public float PulseBoost;
        public float DockPillX;
        public readonly List<CubeRipple> Ripples = new List<CubeRipple>(8);

        public float LevitationOffsetY
        {
            get { return (float)Math.Sin(AmbientPhase) * 2.2f; }
        }

        public void StartAppear()
        {
            Disappearing = false;
            _onDisappearDone = null;
            Appearing = true;
            AnimTime = 0f;
            Scale = 0.42f;
            Opacity = 0f;
            TargetOrientation = CubeLayout.Faces[ActiveFace].TargetRotation;
            Orientation = Quatf.Multiply(Quatf.FromAxisAngle(0.25f, 1f, 0f, 0.55f), TargetOrientation).Normalized();
            Snapping = false;
        }

        public void StartDisappear(Action onDone)
        {
            Appearing = false;
            Disappearing = true;
            AnimTime = 0f;
            _onDisappearDone = onDone;
        }

        public void SnapToFace(int faceIndex)
        {
            int clamped = Math.Max(0, Math.Min(5, faceIndex));
            ActiveFace = clamped;
            TargetOrientation = CubeLayout.Faces[clamped].TargetRotation;
            Snapping = true;
            VelYaw = 0f;
            VelPitch = 0f;
        }

        public void BeginDrag()
        {
            Dragging = true;
            Snapping = false;
            VelYaw = 0f;
            VelPitch = 0f;
        }

        public void ApplyDragDelta(float dx, float dy)
        {
            float yaw = dx * 0.0085f;
            float pitch = dy * 0.0085f;
            VelYaw = yaw * 16f;
            VelPitch = pitch * 16f;
            Quatf qY = Quatf.FromAxisAngle(0f, 1f, 0f, yaw);
            Quatf qX = Quatf.FromAxisAngle(1f, 0f, 0f, pitch);
            Orientation = Quatf.Multiply(Quatf.Multiply(qY, qX), Orientation).Normalized();
        }

        public void EndDrag()
        {
            Dragging = false;
            float bestDot = -2f;
            int bestFace = ActiveFace;
            // Subtle inertia projection so flicks naturally land on the next face.
            Quatf pred = Quatf.Multiply(
                Quatf.FromAxisAngle(0f, 1f, 0f, Math.Max(-0.45f, Math.Min(0.45f, VelYaw * 0.14f))),
                Quatf.Multiply(
                    Quatf.FromAxisAngle(1f, 0f, 0f, Math.Max(-0.45f, Math.Min(0.45f, VelPitch * 0.14f))),
                    Orientation)).Normalized();
            for (int i = 0; i < CubeLayout.Faces.Length; i++)
            {
                Vec3f n = pred.Rotate(CubeLayout.Faces[i].Normal);
                if (n.Z > bestDot)
                {
                    bestDot = n.Z;
                    bestFace = i;
                }
            }
            ActiveFace = bestFace;
            TargetOrientation = CubeLayout.Faces[bestFace].TargetRotation;
            Snapping = true;
        }

        public void ApplyClickRecoil(float u, float v)
        {
            float ox = (u - 0.5f) * 2f;
            float oy = (v - 0.5f) * 2f;
            RecoilVelY += ox * 0.85f;
            RecoilVelX += oy * 0.85f;
        }

        public void AddRipple(int faceIdx, float u, float v, Color accent)
        {
            if (Ripples.Count >= 6) Ripples.RemoveAt(0);
            Ripples.Add(new CubeRipple { FaceIndex = faceIdx, U = u, V = v, Progress = 0f, Color = accent });
        }

        public bool Step(float dt)
        {
            if (dt <= 0f) dt = 0.016f;
            if (dt > 0.06f) dt = 0.06f;

            AmbientPhase += dt * 1.65f;
            if (AmbientPhase > 62.8318f) AmbientPhase -= 62.8318f;
            CoreSpin += dt * (0.95f + PulseBoost * 2.4f);
            if (CoreSpin > 62.8318f) CoreSpin -= 62.8318f;
            if (PulseBoost > 0f) PulseBoost = Math.Max(0f, PulseBoost - dt * 1.8f);

            // Spring-damped click recoil
            const float stiffness = 190f;
            const float damping = 16f;
            RecoilVelX += (-stiffness * RecoilX - damping * RecoilVelX) * dt;
            RecoilVelY += (-stiffness * RecoilY - damping * RecoilVelY) * dt;
            RecoilX += RecoilVelX * dt;
            RecoilY += RecoilVelY * dt;
            if (Math.Abs(RecoilX) < 0.0005f && Math.Abs(RecoilVelX) < 0.001f) { RecoilX = 0f; RecoilVelX = 0f; }
            if (Math.Abs(RecoilY) < 0.0005f && Math.Abs(RecoilVelY) < 0.001f) { RecoilY = 0f; RecoilVelY = 0f; }

            // Dock sliding indicator
            DockPillX += (ActiveFace - DockPillX) * Math.Min(1f, dt * 13f);
            if (Math.Abs(ActiveFace - DockPillX) < 0.002f) DockPillX = ActiveFace;

            // Ripples
            for (int i = Ripples.Count - 1; i >= 0; i--)
            {
                Ripples[i].Progress += dt * 2.6f;
                if (Ripples[i].Progress >= 1f) Ripples.RemoveAt(i);
            }

            if (Appearing)
            {
                AnimTime += dt;
                float t = Math.Min(1f, AnimTime / 0.34f);
                // Elastic ease-out overshoot: 0.42 -> 1.045 -> 1.0
                float ease = 1f - (float)Math.Pow(1f - t, 3.0);
                float over = (float)Math.Sin(t * Math.PI) * 0.065f;
                Scale = 0.42f + 0.58f * ease + over;
                Opacity = Math.Min(1f, t * 1.4f);
                Orientation = Quatf.Slerp(Orientation, TargetOrientation, Math.Min(1f, dt * 12f));
                if (t >= 1f)
                {
                    Appearing = false;
                    Scale = 1f;
                    Opacity = 1f;
                    Orientation = TargetOrientation;
                }
            }
            else if (Disappearing)
            {
                AnimTime += dt;
                float t = Math.Min(1f, AnimTime / 0.20f);
                float ease = t * t;
                Scale = 1f - 0.65f * ease;
                Opacity = 1f - ease;
                Quatf spin = Quatf.FromAxisAngle(0.25f, 1f, 0f, dt * 4.5f);
                Orientation = Quatf.Multiply(spin, Orientation).Normalized();
                if (t >= 1f)
                {
                    Disappearing = false;
                    Opacity = 0f;
                    Action cb = _onDisappearDone;
                    _onDisappearDone = null;
                    if (cb != null) cb();
                    return false;
                }
            }
            else if (Snapping && !Dragging)
            {
                float dot = Math.Abs(Quatf.Dot(Orientation, TargetOrientation));
                if (dot > 0.99992f)
                {
                    Orientation = TargetOrientation;
                    Snapping = false;
                }
                else
                {
                    Orientation = Quatf.Slerp(Orientation, TargetOrientation, Math.Min(1f, dt * 11.5f));
                }
            }

            return true;
        }

        public bool IsSettledIdle()
        {
            if (Dragging || Appearing || Disappearing || Snapping) return false;
            if (Ripples.Count > 0 || PulseBoost > 0.005f) return false;
            if (Math.Abs(RecoilX) >= 0.0005f || Math.Abs(RecoilY) >= 0.0005f) return false;
            if (Math.Abs(RecoilVelX) >= 0.001f || Math.Abs(RecoilVelY) >= 0.001f) return false;
            if (Math.Abs(ActiveFace - DockPillX) >= 0.002f) return false;
            if (Math.Abs(Quatf.Dot(Orientation, TargetOrientation)) <= 0.99992f) return false;
            return true;
        }

        public Quatf EffectiveOrientation
        {
            get
            {
                if (Math.Abs(RecoilX) < 0.0005f && Math.Abs(RecoilY) < 0.0005f) return Orientation;
                Quatf rx = Quatf.FromAxisAngle(1f, 0f, 0f, RecoilX * 0.085f);
                Quatf ry = Quatf.FromAxisAngle(0f, 1f, 0f, RecoilY * 0.085f);
                return Quatf.Multiply(Quatf.Multiply(ry, rx), Orientation).Normalized();
            }
        }
    }

    public sealed class CubeViewState
    {
        public int VisualState; // 0=off, 1=active emerald, 2=vpn sky, 3=conflict amber
        public bool PowerBusy;
        public bool ProbesInFlight;
        public bool BusyAction;
        public EngineSnapshot Snapshot;
        public ServiceRowModel[] ServiceRows;
        public bool[] ToggleValues = new bool[7];
        public int LogScrollOffset;
        public string ToastText = "";
        public int HoverFace = -1;
        public CubeHitAction HoverAction = CubeHitAction.None;
        public int HoverArg = -1;
        public int HoverDockTab = -1;
        public int HoverServiceRow = -1;
    }

    public sealed class CubeCanvasRenderer : IDisposable
    {
        private readonly Bitmap[] _faceBmps = new Bitmap[6];
        private readonly int[][] _facePixels = new int[6][];
        private readonly bool[] _faceDirty = new bool[6];
        private int[] _canvasPixels;
        private readonly Font _titleFont;
        private readonly Font _heroFont;
        private readonly Font _bodyFont;
        private readonly Font _bodySemiFont;
        private readonly Font _smallFont;
        private readonly Font _badgeFont;
        private readonly Font _monoFont;
        private readonly Font _monoSmallFont;
        private Font _dockTabFont;
        private float _dockTabFontScale = -1f;
        private readonly StringFormat _leftMid;
        private readonly StringFormat _rightMid;
        private readonly StringFormat _centerMid;
        private readonly ColorMatrix _tintMatrix = new ColorMatrix();
        private readonly ImageAttributes _imgAttr = new ImageAttributes();
        private bool _disposed;

        private static readonly Vec3f KeyLight = new Vec3f(-0.42f, 0.58f, 0.85f).Normalized();

        private static readonly string[] ToggleTitles =
        {
            "Автозапуск с Windows",
            "Сворачивать в трей",
            "Тихий старт в трее",
            "GeoDNS Colexit (IANA)",
            "QUIC HTTP/3",
            "Ускоритель NetBoost",
            "Telegram без прокси"
        };

        private static readonly string[] ToggleSubs =
        {
            "Планировщик заданий",
            "Не останавливать защиту",
            "Сразу скрывать куб",
            "Корневые NS · без чужих DNS",
            "OmniWave · DualWave + Mirage v3",
            "TCPNoDelay · AutoTune",
            "Auto-WSS DC2/DC4 NAT"
        };

        public CubeCanvasRenderer()
        {
            for (int i = 0; i < 6; i++)
            {
                _faceBmps[i] = new Bitmap(CubeLayout.FaceTexSize, CubeLayout.FaceTexSize, PixelFormat.Format32bppPArgb);
                _facePixels[i] = new int[CubeLayout.FaceTexSize * CubeLayout.FaceTexSize];
                _faceDirty[i] = true;
            }
            _titleFont = MakePxFont("Segoe UI Semibold", 11.5f, FontStyle.Bold);
            _heroFont = MakePxFont("Segoe UI Semibold", 19f, FontStyle.Bold);
            _bodyFont = MakePxFont("Segoe UI", 12.5f, FontStyle.Regular);
            _bodySemiFont = MakePxFont("Segoe UI Semibold", 12.5f, FontStyle.Bold);
            _smallFont = MakePxFont("Segoe UI", 11f, FontStyle.Regular);
            _badgeFont = MakePxFont("Segoe UI", 9.8f, FontStyle.Regular);
            _monoFont = MakePxFont("Consolas", 11.2f, FontStyle.Regular);
            _monoSmallFont = MakePxFont("Consolas", 10.0f, FontStyle.Regular);

            _leftMid = new StringFormat(StringFormatFlags.NoWrap) { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter };
            _rightMid = new StringFormat(StringFormatFlags.NoWrap) { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter };
            _centerMid = new StringFormat(StringFormatFlags.NoWrap) { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter };
        }

        private static Font MakePxFont(string fam, float px, FontStyle st)
        {
            try { return new Font(fam, px, st, GraphicsUnit.Pixel); }
            catch { return new Font(FontFamily.GenericSansSerif, px, st, GraphicsUnit.Pixel); }
        }

        public void InvalidateAllFaces()
        {
            for (int i = 0; i < 6; i++) _faceDirty[i] = true;
        }

        public void InvalidateFace(int faceIdx)
        {
            if (faceIdx >= 0 && faceIdx < 6) _faceDirty[faceIdx] = true;
        }

        public static Color GetStateAccent(int visualState)
        {
            switch (visualState)
            {
                case 1: return Color.FromArgb(34, 197, 94);   // Emerald
                case 2: return Color.FromArgb(56, 189, 248);  // Sky VPN
                case 3: return Color.FromArgb(245, 158, 11);  // Amber
                default: return Color.FromArgb(113, 113, 122);// Slate
            }
        }

        public void RenderFrame(Bitmap targetBmp, float dpiScale, CubePhysics phys, CubeViewState st)
        {
            if (_disposed || targetBmp == null || phys == null || st == null) return;
            float s = Math.Max(0.75f, dpiScale);

            float opacity = Math.Max(0f, Math.Min(1f, phys.Opacity));
            if (opacity <= 0.005f)
            {
                using (Graphics g = Graphics.FromImage(targetBmp)) g.Clear(Color.FromArgb(0, 0, 0, 0));
                return;
            }

            Color accent = GetStateAccent(st.VisualState);
            float cx = CubeLayout.LogicalCenterX * s;
            float cy = (CubeLayout.LogicalCenterY + phys.LevitationOffsetY) * s;
            float half = CubeLayout.CubeHalf * s * phys.Scale;
            float cam = CubeLayout.CamDist * s;
            Quatf q = phys.EffectiveOrientation;

            var visible = new List<KeyValuePair<int, float>>(4);
            bool anyTilted = false;
            bool face0Visible = false;
            for (int i = 0; i < 6; i++)
            {
                Vec3f nw = q.Rotate(CubeLayout.Faces[i].Normal);
                if (nw.Z > 0.015f)
                {
                    visible.Add(new KeyValuePair<int, float>(i, nw.Z));
                    if (i == 0) face0Visible = true;
                    if (nw.Z <= 0.996f) anyTilted = true;
                }
            }
            visible.Sort((a, b) => a.Value.CompareTo(b.Value));

            // Redraw dirty face textures (Face 0 only animates when visible and active or pulsing).
            if (face0Visible && (st.VisualState > 0 || phys.PulseBoost > 0.005f))
                _faceDirty[0] = true;
            for (int r = 0; r < phys.Ripples.Count; r++)
            {
                int fi = phys.Ripples[r].FaceIndex;
                if (fi >= 0 && fi < 6) _faceDirty[fi] = true;
            }
            for (int i = 0; i < 6; i++)
            {
                if (_faceDirty[i])
                {
                    DrawFaceTexture(i, phys, st);
                    CacheFacePixels(i);
                    _faceDirty[i] = false;
                }
            }

            using (Graphics g = Graphics.FromImage(targetBmp))
            {
                g.Clear(Color.FromArgb(0, 0, 0, 0));
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;

                // 1. Soft floating ambient shadow beneath the 3D cube
                DrawFloatingShadow(g, cx, (CubeLayout.LogicalCenterY + 216f) * s, half, opacity, accent, st.VisualState, phys.LevitationOffsetY);

                // 2. Subtle outer atmospheric halo behind the cube when active
                if (st.VisualState > 0)
                {
                    float haloR = half * 1.48f;
                    using (var hp = new GraphicsPath())
                    {
                        hp.AddEllipse(cx - haloR, cy - haloR, haloR * 2f, haloR * 2f);
                        using (var pgb = new PathGradientBrush(hp))
                        {
                            int a = (int)((26 + phys.PulseBoost * 24f) * opacity);
                            pgb.CenterColor = Color.FromArgb(a, accent.R, accent.G, accent.B);
                            pgb.SurroundColors = new Color[] { Color.FromArgb(0, accent.R, accent.G, accent.B) };
                            g.FillPath(pgb, hp);
                        }
                    }
                }
            }

            if (anyTilted)
            {
                // Seamless exact per-pixel perspective projection (zero affine tile seams!)
                RasterizeFacesPerspective(targetBmp, visible, q, cx, cy, half, cam, opacity, phys.ActiveFace);
            }

            using (Graphics g = Graphics.FromImage(targetBmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;

                for (int k = 0; k < visible.Count; k++)
                {
                    int fi = visible[k].Key;
                    DrawProjectedFaceOverlayAndFlat(g, fi, q, cx, cy, half, cam, opacity, accent, st.VisualState, phys.ActiveFace == fi, !anyTilted);
                }

                // 4. Floating glass mini-dock underneath the cube (zero window box!)
                DrawFloatingDock(g, s, phys, st, accent, opacity);
            }
        }

        private void CacheFacePixels(int faceIdx)
        {
            Bitmap bmp = _faceBmps[faceIdx];
            int sz = CubeLayout.FaceTexSize;
            var rect = new Rectangle(0, 0, sz, sz);
            BitmapData bd = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppPArgb);
            try
            {
                Marshal.Copy(bd.Scan0, _facePixels[faceIdx], 0, sz * sz);
            }
            finally
            {
                bmp.UnlockBits(bd);
            }
        }

        private void RasterizeFacesPerspective(
            Bitmap targetBmp, List<KeyValuePair<int, float>> visible, Quatf q,
            float cx, float cy, float half, float cam, float opacity, int activeFace)
        {
            int cw = targetBmp.Width;
            int ch = targetBmp.Height;
            int need = cw * ch;
            if (_canvasPixels == null || _canvasPixels.Length != need)
                _canvasPixels = new int[need];

            var rect = new Rectangle(0, 0, cw, ch);
            BitmapData bd = targetBmp.LockBits(rect, ImageLockMode.ReadWrite, PixelFormat.Format32bppPArgb);
            try
            {
                Marshal.Copy(bd.Scan0, _canvasPixels, 0, need);
                int texSz = CubeLayout.FaceTexSize;
                int texMax = texSz - 1;
                float invCam = 1f / cam;
                float invHalf = 1f / half;

                for (int k = 0; k < visible.Count; k++)
                {
                    int fi = visible[k].Key;
                    CubeFaceDef fd = CubeLayout.Faces[fi];
                    Vec3f nW = q.Rotate(fd.Normal).Normalized();
                    Vec3f rW = q.Rotate(fd.Right);
                    Vec3f uW = q.Rotate(fd.Up);
                    Vec3f cW = nW * half;

                    float diff = Math.Max(0f, Vec3f.Dot(nW, KeyLight));
                    float brightness = (activeFace == fi && nW.Z > 0.96f) ? 1.0f : (0.62f + 0.38f * diff);
                    float K = cam * nW.Z - half;
                    if (K <= 1f) continue;

                    // Compute tight 2D bounding box from projected corners
                    PointF p0 = Project(cW - rW * half + uW * half, cx, cy, cam);
                    PointF p1 = Project(cW + rW * half + uW * half, cx, cy, cam);
                    PointF p2 = Project(cW + rW * half - uW * half, cx, cy, cam);
                    PointF p3 = Project(cW - rW * half - uW * half, cx, cy, cam);
                    int minX = Math.Max(0, (int)Math.Floor(Math.Min(Math.Min(p0.X, p1.X), Math.Min(p2.X, p3.X))) - 1);
                    int maxX = Math.Min(cw - 1, (int)Math.Ceiling(Math.Max(Math.Max(p0.X, p1.X), Math.Max(p2.X, p3.X))) + 1);
                    int minY = Math.Max(0, (int)Math.Floor(Math.Min(Math.Min(p0.Y, p1.Y), Math.Min(p2.Y, p3.Y))) - 1);
                    int maxY = Math.Min(ch - 1, (int)Math.Ceiling(Math.Max(Math.Max(p0.Y, p1.Y), Math.Max(p2.Y, p3.Y))) + 1);

                    int[] src = _facePixels[fi];
                    float camRz = cam * rW.Z;
                    float camUz = cam * uW.Z;
                    float bMul = brightness * opacity;
                    float aMul = opacity;

                    for (int y = minY; y <= maxY; y++)
                    {
                        float ry = (cy - (y + 0.5f)) * invCam;
                        float rowDenom = nW.Z - ry * nW.Y;
                        float rowRxDot = ry * rW.Y - rW.Z;
                        float rowUxDot = ry * uW.Y - uW.Z;
                        int rowOff = y * cw;

                        for (int x = minX; x <= maxX; x++)
                        {
                            float rx = ((x + 0.5f) - cx) * invCam;
                            float denom = rowDenom - rx * nW.X;
                            if (denom <= 0.001f) continue;

                            float t = K / denom;
                            float lx = t * (rx * rW.X + rowRxDot) + camRz;
                            float ly = t * (rx * uW.X + rowUxDot) + camUz;
                            float nx = lx * invHalf;
                            float ny = ly * invHalf;
                            if (nx < -1f || nx > 1f || ny < -1f || ny > 1f) continue;

                            float fx = (nx + 1f) * 0.5f * texMax;
                            float fy = (1f - ny) * 0.5f * texMax;
                            int ix = (int)fx;
                            int iy = (int)fy;
                            if (ix < 0) ix = 0; else if (ix >= texMax) ix = texMax - 1;
                            if (iy < 0) iy = 0; else if (iy >= texMax) iy = texMax - 1;
                            float tx = fx - ix;
                            float ty = fy - iy;

                            int p00 = src[iy * texSz + ix];
                            int p10 = src[iy * texSz + ix + 1];
                            int p01 = src[(iy + 1) * texSz + ix];
                            int p11 = src[(iy + 1) * texSz + ix + 1];

                            float w00 = (1f - tx) * (1f - ty);
                            float w10 = tx * (1f - ty);
                            float w01 = (1f - tx) * ty;
                            float w11 = tx * ty;

                            float sa = (((p00 >> 24) & 0xFF) * w00 + ((p10 >> 24) & 0xFF) * w10 + ((p01 >> 24) & 0xFF) * w01 + ((p11 >> 24) & 0xFF) * w11) * aMul;
                            float sr = (((p00 >> 16) & 0xFF) * w00 + ((p10 >> 16) & 0xFF) * w10 + ((p01 >> 16) & 0xFF) * w01 + ((p11 >> 16) & 0xFF) * w11) * bMul;
                            float sg = (((p00 >> 8) & 0xFF) * w00 + ((p10 >> 8) & 0xFF) * w10 + ((p01 >> 8) & 0xFF) * w01 + ((p11 >> 8) & 0xFF) * w11) * bMul;
                            float sb = ((p00 & 0xFF) * w00 + (p10 & 0xFF) * w10 + (p01 & 0xFF) * w01 + (p11 & 0xFF) * w11) * bMul;

                            if (sa >= 254.5f)
                            {
                                int oa = 255;
                                int or_ = Math.Min(255, (int)sr);
                                int og = Math.Min(255, (int)sg);
                                int ob = Math.Min(255, (int)sb);
                                _canvasPixels[rowOff + x] = (oa << 24) | (or_ << 16) | (og << 8) | ob;
                            }
                            else if (sa > 0.5f)
                            {
                                int dp = _canvasPixels[rowOff + x];
                                float invA = 1f - sa * (1f / 255f);
                                int oa = Math.Min(255, (int)(sa + ((dp >> 24) & 0xFF) * invA));
                                int or_ = Math.Min(255, (int)(sr + ((dp >> 16) & 0xFF) * invA));
                                int og = Math.Min(255, (int)(sg + ((dp >> 8) & 0xFF) * invA));
                                int ob = Math.Min(255, (int)(sb + (dp & 0xFF) * invA));
                                _canvasPixels[rowOff + x] = (oa << 24) | (or_ << 16) | (og << 8) | ob;
                            }
                        }
                    }
                }
                Marshal.Copy(_canvasPixels, 0, bd.Scan0, need);
            }
            finally
            {
                targetBmp.UnlockBits(bd);
            }
        }

        private static void DrawFloatingShadow(Graphics g, float cx, float sy, float half, float opacity, Color accent, int visualState, float levY)
        {
            float breathe = 1f - levY * 0.018f;
            float rx = half * 1.08f * breathe;
            float ry = half * 0.16f * breathe;
            if (rx < 10f || ry < 4f) return;

            using (var sp = new GraphicsPath())
            {
                sp.AddEllipse(cx - rx, sy - ry, rx * 2f, ry * 2f);
                using (var pgb = new PathGradientBrush(sp))
                {
                    pgb.CenterColor = Color.FromArgb((int)(120 * opacity), 0, 0, 0);
                    pgb.SurroundColors = new Color[] { Color.FromArgb(0, 0, 0, 0) };
                    g.FillPath(pgb, sp);
                }
            }
            if (visualState > 0)
            {
                float arx = rx * 0.62f;
                float ary = ry * 0.55f;
                using (var ap = new GraphicsPath())
                {
                    ap.AddEllipse(cx - arx, sy - ary, arx * 2f, ary * 2f);
                    using (var pgb = new PathGradientBrush(ap))
                    {
                        pgb.CenterColor = Color.FromArgb((int)(34 * opacity), accent.R, accent.G, accent.B);
                        pgb.SurroundColors = new Color[] { Color.FromArgb(0, accent.R, accent.G, accent.B) };
                        g.FillPath(pgb, ap);
                    }
                }
            }
        }

        private static PointF Project(Vec3f p, float cx, float cy, float camDist)
        {
            float denom = Math.Max(120f, camDist - p.Z);
            float scale = camDist / denom;
            return new PointF(cx + p.X * scale, cy - p.Y * scale);
        }

        private void DrawProjectedFaceOverlayAndFlat(
            Graphics g, int faceIdx, Quatf q, float cx, float cy, float half, float cam,
            float opacity, Color accent, int visualState, bool isActive, bool drawFlatTex)
        {
            CubeFaceDef fd = CubeLayout.Faces[faceIdx];
            Vec3f nW = q.Rotate(fd.Normal).Normalized();
            Vec3f rW = q.Rotate(fd.Right);
            Vec3f uW = q.Rotate(fd.Up);
            Vec3f cW = nW * half;

            float diff = Math.Max(0f, Vec3f.Dot(nW, KeyLight));
            float brightness = (isActive && nW.Z > 0.96f) ? 1.0f : (0.62f + 0.38f * diff);

            PointF tl = Project(cW - rW * half + uW * half, cx, cy, cam);
            PointF tr = Project(cW + rW * half + uW * half, cx, cy, cam);
            PointF br = Project(cW + rW * half - uW * half, cx, cy, cam);
            PointF bl = Project(cW - rW * half - uW * half, cx, cy, cam);

            if (drawFlatTex && nW.Z > 0.996f)
            {
                _tintMatrix.Matrix00 = brightness;
                _tintMatrix.Matrix11 = brightness;
                _tintMatrix.Matrix22 = brightness;
                _tintMatrix.Matrix33 = opacity;
                _tintMatrix.Matrix44 = 1f;
                _imgAttr.SetColorMatrix(_tintMatrix, ColorMatrixFlag.Default, ColorAdjustType.Bitmap);

                int texSz = CubeLayout.FaceTexSize;
                PointF[] dst = { tl, tr, bl };
                g.DrawImage(_faceBmps[faceIdx], dst, new RectangleF(0, 0, texSz, texSz), GraphicsUnit.Pixel, _imgAttr);
            }

            // Crisp Fresnel / titanium 3D beveled edge glow
            PointF[] quad = { tl, tr, br, bl };
            float fresnel = (float)Math.Pow(1f - Math.Max(0f, nW.Z), 1.4);
            int rimAlpha = (int)Math.Min(255, ((visualState > 0 ? 115 : 65) + fresnel * 95) * opacity);
            using (var outerGlow = new Pen(Color.FromArgb(Math.Max(0, rimAlpha / 3), accent.R, accent.G, accent.B), 4.0f))
            {
                outerGlow.LineJoin = LineJoin.Round;
                g.DrawPolygon(outerGlow, quad);
            }
            using (var edgePen = new Pen(Color.FromArgb(rimAlpha, visualState > 0 ? accent.R : 180, visualState > 0 ? accent.G : 186, visualState > 0 ? accent.B : 196), 1.5f))
            {
                edgePen.LineJoin = LineJoin.Round;
                g.DrawPolygon(edgePen, quad);
            }
            // Top-left directional specular sheen along the upper bezel edge
            int specAlpha = (int)((68 + 60 * diff) * opacity);
            using (var specPen = new Pen(Color.FromArgb(specAlpha, 255, 255, 255), 1.0f))
            {
                g.DrawLine(specPen, tl, tr);
            }
        }

        private void DrawFloatingDock(Graphics g, float s, CubePhysics phys, CubeViewState st, Color accent, float opacity)
        {
            RectangleF dock = CubeLayout.GetDockRect(s);
            int bgA = (int)(226 * opacity);
            int brdA = (int)(120 * opacity);

            // Soft shadow under dock pill
            RectangleF shRect = new RectangleF(dock.X + 4 * s, dock.Y + 6 * s, dock.Width - 8 * s, dock.Height);
            using (GraphicsPath sp = ObsidianDraw.CreateRoundedPath(shRect, dock.Height * 0.5f))
            using (var sb = new SolidBrush(Color.FromArgb((int)(85 * opacity), 0, 0, 0)))
                g.FillPath(sb, sp);

            using (GraphicsPath dp = ObsidianDraw.CreateRoundedPath(dock, dock.Height * 0.5f))
            {
                using (var bg = new LinearGradientBrush(dock, Color.FromArgb(bgA, 24, 26, 32), Color.FromArgb(bgA, 14, 15, 19), LinearGradientMode.Vertical))
                    g.FillPath(bg, dp);
                using (var bp = new Pen(Color.FromArgb(brdA, 78, 82, 96), 1.1f))
                    g.DrawPath(bp, dp);
            }

            // Drag grip dots on left end of dock
            float gx = dock.X + 12f * s;
            float gy = dock.Y + dock.Height * 0.5f;
            using (var dotBr = new SolidBrush(Color.FromArgb((int)(140 * opacity), 160, 166, 180)))
            {
                for (int r = -1; r <= 1; r++)
                {
                    g.FillEllipse(dotBr, gx - 1.2f * s, gy + r * 5f * s - 1.2f * s, 2.4f * s, 2.4f * s);
                    g.FillEllipse(dotBr, gx + 4.8f * s - 1.2f * s, gy + r * 5f * s - 1.2f * s, 2.4f * s, 2.4f * s);
                }
            }

            // Sliding active pill indicator
            RectangleF tab0 = CubeLayout.GetDockTabRect(0, s);
            float pillX = tab0.X + phys.DockPillX * tab0.Width;
            RectangleF pillR = new RectangleF(pillX + 1f * s, tab0.Y + 1f * s, tab0.Width - 2f * s, tab0.Height - 2f * s);
            using (GraphicsPath pp = ObsidianDraw.CreateRoundedPath(pillR, pillR.Height * 0.5f))
            {
                using (var pbr = new SolidBrush(Color.FromArgb((int)(52 * opacity), accent.R, accent.G, accent.B)))
                    g.FillPath(pbr, pp);
                using (var ppen = new Pen(Color.FromArgb((int)(150 * opacity), accent.R, accent.G, accent.B), 1.0f))
                    g.DrawPath(ppen, pp);
            }

            if (_dockTabFont == null || Math.Abs(_dockTabFontScale - s) > 0.01f)
            {
                _dockTabFont?.Dispose();
                _dockTabFont = MakePxFont("Segoe UI Semibold", 10.6f * s, FontStyle.Bold);
                _dockTabFontScale = s;
            }
            for (int i = 0; i < 6; i++)
            {
                RectangleF tr = CubeLayout.GetDockTabRect(i, s);
                bool act = (phys.ActiveFace == i);
                bool hov = (st.HoverDockTab == i);
                Color ink = act
                    ? Color.FromArgb((int)(255 * opacity), 248, 250, 252)
                    : (hov ? Color.FromArgb((int)(235 * opacity), 210, 214, 224) : Color.FromArgb((int)(175 * opacity), 148, 154, 168));
                using (var br = new SolidBrush(ink))
                    g.DrawString(CubeLayout.Faces[i].DockLabel, _dockTabFont, br, tr, _centerMid);
            }
        }

        // ----------------- Per-Face 360x360 Texture Rendering -----------------

        private void DrawFaceTexture(int faceIdx, CubePhysics phys, CubeViewState st)
        {
            Bitmap bmp = _faceBmps[faceIdx];
            int sz = CubeLayout.FaceTexSize;
            Color accent = GetStateAccent(st.VisualState);

            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;

                // Deep obsidian-titanium metallic base gradient
                using (var bg = new LinearGradientBrush(new Rectangle(0, 0, sz, sz),
                    Color.FromArgb(248, 24, 26, 33), Color.FromArgb(250, 12, 13, 17), LinearGradientMode.ForwardDiagonal))
                {
                    g.FillRectangle(bg, 0, 0, sz, sz);
                }

                // Subtle architectural diagonal glass sheen
                using (var sheen = new LinearGradientBrush(new Rectangle(0, 0, sz, 180),
                    Color.FromArgb(22, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), LinearGradientMode.Vertical))
                {
                    g.FillRectangle(sheen, 0, 0, sz, 180);
                }

                // Top header bar (common to all 6 faces)
                DrawFaceTopBar(g, faceIdx, accent, st);

                // Inner face content
                switch (faceIdx)
                {
                    case 0: DrawFace0Power(g, phys, st, accent); break;
                    case 1: DrawFace1Services(g, st, accent); break;
                    case 2: DrawFace2Settings(g, st, accent); break;
                    case 3: DrawFace3Logs(g, st, accent); break;
                    case 4: DrawFace4Domains(g, st, accent); break;
                    case 5: DrawFace5System(g, st, accent); break;
                }

                // Click ripples on this face
                for (int i = 0; i < phys.Ripples.Count; i++)
                {
                    CubeRipple rp = phys.Ripples[i];
                    if (rp.FaceIndex != faceIdx) continue;
                    float rx = rp.U * sz;
                    float ry = rp.V * sz;
                    float rad = 10f + rp.Progress * 82f;
                    int a = (int)((1f - rp.Progress) * 155);
                    if (a <= 0) continue;
                    using (var rpen = new Pen(Color.FromArgb(a, rp.Color.R, rp.Color.G, rp.Color.B), 2.2f))
                        g.DrawEllipse(rpen, rx - rad, ry - rad, rad * 2f, rad * 2f);
                }

                // Subtle crisp inner frame line
                using (var innerPen = new Pen(Color.FromArgb(46, 255, 255, 255), 1f))
                    g.DrawRectangle(innerPen, 2, 2, sz - 5, sz - 5);
            }
        }

        private void DrawFaceTopBar(Graphics g, int faceIdx, Color accent, CubeViewState st)
        {
            int sz = CubeLayout.FaceTexSize;
            using (var line = new Pen(Color.FromArgb(40, 255, 255, 255), 1f))
                g.DrawLine(line, 14, 38, sz - 14, 38);

            // Small glowing indicator dot + logo wave + face title
            using (var ab = new SolidBrush(accent))
                g.FillEllipse(ab, 16, 17, 6, 6);
            using (var br = new SolidBrush(Color.FromArgb(240, 240, 246)))
                g.DrawString(CubeLayout.Faces[faceIdx].Title, _titleFont, br, new RectangleF(28, 7, 230, 26), _leftMid);

            // Minimize to tray button (—)
            bool hovMin = (st.HoverFace == faceIdx && st.HoverAction == CubeHitAction.MinimizeTray);
            DrawMicroBezelBtn(g, CubeLayout.CommonTopBar[0].Rect, hovMin, false, "—");

            // Exit button (×)
            bool hovExit = (st.HoverFace == faceIdx && st.HoverAction == CubeHitAction.ExitApp);
            DrawMicroBezelBtn(g, CubeLayout.CommonTopBar[1].Rect, hovExit, true, "×");
        }

        private void DrawMicroBezelBtn(Graphics g, RectangleF r, bool hover, bool danger, string label)
        {
            Color fill = hover ? (danger ? Color.FromArgb(190, 220, 56, 68) : Color.FromArgb(72, 255, 255, 255)) : Color.FromArgb(28, 255, 255, 255);
            Color brd = hover ? (danger ? Color.FromArgb(255, 239, 68, 68) : Color.FromArgb(120, 255, 255, 255)) : Color.FromArgb(42, 255, 255, 255);
            using (var path = ObsidianDraw.CreateRoundedPath(r, 6f))
            {
                using (var fb = new SolidBrush(fill)) g.FillPath(fb, path);
                using (var pp = new Pen(brd, 1f)) g.DrawPath(pp, path);
            }
            using (var br = new SolidBrush(hover ? Color.White : Color.FromArgb(200, 204, 214)))
                g.DrawString(label, _bodySemiFont, br, r, _centerMid);
        }

        private void DrawFace0Power(Graphics g, CubePhysics phys, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            float cx = 180f, cy = 152f;
            bool hovPower = (st.HoverFace == 0 && st.HoverAction == CubeHitAction.TogglePower);
            float outerR = hovPower ? 77f : 74f;

            // Soft radial glow behind power orb
            using (var gp = new GraphicsPath())
            {
                float gr = outerR + 34f + phys.PulseBoost * 16f;
                gp.AddEllipse(cx - gr, cy - gr, gr * 2f, gr * 2f);
                using (var pgb = new PathGradientBrush(gp))
                {
                    int ga = st.VisualState > 0 ? (int)(66 + phys.PulseBoost * 45) : 22;
                    pgb.CenterColor = Color.FromArgb(ga, accent.R, accent.G, accent.B);
                    pgb.SurroundColors = new Color[] { Color.FromArgb(0, accent.R, accent.G, accent.B) };
                    g.FillPath(pgb, gp);
                }
            }

            // Rotating gyroscope orbital rings around the core
            using (var ringPen = new Pen(Color.FromArgb(st.VisualState > 0 ? 110 : 48, accent.R, accent.G, accent.B), 1.4f))
            {
                float deg = (phys.CoreSpin * 57.2958f) % 360f;
                g.DrawArc(ringPen, cx - outerR - 8f, cy - outerR - 8f, (outerR + 8f) * 2f, (outerR + 8f) * 2f, deg, 110f);
                g.DrawArc(ringPen, cx - outerR - 8f, cy - outerR - 8f, (outerR + 8f) * 2f, (outerR + 8f) * 2f, deg + 180f, 110f);
            }
            using (var ring2 = new Pen(Color.FromArgb(st.VisualState > 0 ? 60 : 28, 255, 255, 255), 1f))
            {
                float deg2 = (-phys.CoreSpin * 40f) % 360f;
                g.DrawArc(ring2, cx - outerR - 14f, cy - outerR - 14f, (outerR + 14f) * 2f, (outerR + 14f) * 2f, deg2, 72f);
                g.DrawArc(ring2, cx - outerR - 14f, cy - outerR - 14f, (outerR + 14f) * 2f, (outerR + 14f) * 2f, deg2 + 180f, 72f);
            }

            // Main sculpted metallic power disc
            RectangleF disc = new RectangleF(cx - outerR, cy - outerR, outerR * 2f, outerR * 2f);
            using (var lgb = new LinearGradientBrush(disc,
                hovPower ? Color.FromArgb(255, 42, 46, 56) : Color.FromArgb(255, 32, 35, 44),
                Color.FromArgb(255, 14, 15, 20), LinearGradientMode.ForwardDiagonal))
            {
                g.FillEllipse(lgb, disc);
            }
            using (var border = new Pen(Color.FromArgb(st.VisualState > 0 ? 225 : 115, accent.R, accent.G, accent.B), 2.6f))
                g.DrawEllipse(border, disc);

            // Inner glass specular arc
            using (var spec = new Pen(Color.FromArgb(48, 255, 255, 255), 1.4f))
                g.DrawArc(spec, cx - outerR + 7f, cy - outerR + 7f, (outerR - 7f) * 2f, (outerR - 7f) * 2f, -155f, 130f);

            // Power glyph in center
            Color glyphColor = st.PowerBusy ? Color.FromArgb(180, 184, 194) : (st.VisualState > 0 ? accent : Color.FromArgb(190, 194, 206));
            ObsidianIcons.DrawServiceGlyph(g, ServiceGlyphKind.Power, new RectangleF(cx - 24f, cy - 28f, 48f, 48f), glyphColor);
            using (var pbr = new SolidBrush(Color.FromArgb(210, 215, 224)))
                g.DrawString(st.PowerBusy ? "..." : (st.VisualState > 0 ? "ВЫКЛ" : "ВКЛ"), _badgeFont, pbr, new RectangleF(cx - 40f, cy + 22f, 80f, 18f), _centerMid);

            // Status headline & subtitle
            string title = st.VisualState == 1 ? "Подключено"
                : (st.VisualState == 2 ? "Симбиоз с VPN"
                : (st.VisualState == 3 ? "Пауза · конфликт" : "Отключено"));
            EngineSnapshot s = st.Snapshot;
            string sub = (s == null || !s.Running)
                ? "Нажмите на ядро · вращайте куб"
                : (s.AvgKernelProcessUs < 1.0
                    ? string.Format("Colexit v19.4 · {0:F2} мкс · потоки {1}", s.AvgKernelProcessUs, s.TrackedFlows)
                    : string.Format("Colexit v19.4 · {0:F1} мкс · потоки {1}", s.AvgKernelProcessUs, s.TrackedFlows));

            using (var tbr = new SolidBrush(st.VisualState > 0 ? Color.FromArgb(248, 250, 252) : Color.FromArgb(182, 186, 196)))
                g.DrawString(title, _heroFont, tbr, new RectangleF(16, 236, sz - 32, 28), _centerMid);
            using (var sbr = new SolidBrush(Color.FromArgb(150, 156, 170)))
                g.DrawString(sub, _smallFont, sbr, new RectangleF(14, 265, sz - 28, 20), _centerMid);

            // Animated heartbeat telemetry wave
            float wx0 = 56f, wx1 = sz - 56f, wy = 299f;
            using (var wpen = new Pen(Color.FromArgb(st.VisualState > 0 ? 190 : 70, accent.R, accent.G, accent.B), 1.6f))
            {
                wpen.LineJoin = LineJoin.Round;
                const int pts = 40;
                PointF[] wave = new PointF[pts];
                for (int i = 0; i < pts; i++)
                {
                    float u = i / (float)(pts - 1);
                    float env = (float)Math.Sin(u * Math.PI);
                    float amp = st.VisualState > 0 ? (4.5f + phys.PulseBoost * 7f) * env : 0.6f;
                    float yOff = (float)Math.Sin(u * 14f - phys.CoreSpin * 2.2f) * amp;
                    wave[i] = new PointF(wx0 + u * (wx1 - wx0), wy + yOff);
                }
                g.DrawLines(wpen, wave);
            }

            // Bottom quick ping summary bar
            string qBar = BuildQuickPingStrip(st.ServiceRows, st.ToastText);
            using (var pbr = new SolidBrush(Color.FromArgb(170, 176, 190)))
                g.DrawString(qBar, _monoSmallFont, pbr, new RectangleF(12, 319, sz - 24, 24), _centerMid);
        }

        private static string BuildQuickPingStrip(ServiceRowModel[] rows, string toast)
        {
            if (rows == null || rows.Length < 4) return toast ?? "";
            string yt = rows[0].LatencyMs > 0 ? (rows[0].LatencyMs + "мс") : "—";
            string ds = rows[2].LatencyMs > 0 ? (rows[2].LatencyMs + "мс") : "—";
            string tg = rows[3].LatencyMs > 0 ? (rows[3].LatencyMs + "мс") : "—";
            return string.Format("YT {0}  ·  DS {1}  ·  TG {2}", yt, ds, tg);
        }

        private void DrawFace1Services(Graphics g, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            ServiceRowModel[] rows = st.ServiceRows;
            if (rows != null)
            {
                int rowH = 31;
                int y0 = 46;
                for (int i = 0; i < rows.Length && i < 8; i++)
                {
                    ServiceRowModel r = rows[i];
                    int ry = y0 + i * rowH;
                    if (st.HoverFace == 1 && st.HoverServiceRow == i)
                    {
                        using (var hp = ObsidianDraw.CreateRoundedPath(new RectangleF(12, ry + 1, sz - 24, rowH - 2), 6f))
                        using (var hb = new SolidBrush(Color.FromArgb(30, 255, 255, 255)))
                            g.FillPath(hb, hp);
                    }
                    if (i > 0)
                    {
                        using (var div = new Pen(Color.FromArgb(24, 255, 255, 255), 1f))
                            g.DrawLine(div, 18, ry, sz - 18, ry);
                    }

                    Color sigClr = ObsidianTheme.GetLatencyColor(r.LatencyMs, r.Health);
                    ObsidianIcons.DrawServiceGlyph(g, r.Kind, new RectangleF(18, ry + 7, 17, 17), Color.FromArgb(210, 214, 224));
                    using (var tbr = new SolidBrush(Color.FromArgb(242, 244, 248)))
                        g.DrawString(r.Title, _bodyFont, tbr, new RectangleF(44, ry, 180, rowH), _leftMid);

                    using (var dbr = new SolidBrush(sigClr))
                        g.FillEllipse(dbr, sz - 84, ry + 12, 7, 7);

                    Color pInk = r.Health == ServiceHealth.Down ? ObsidianTheme.Rose : Color.FromArgb(205, 210, 222);
                    using (var pbr = new SolidBrush(pInk))
                        g.DrawString(r.StatusText, _monoSmallFont, pbr, new RectangleF(sz - 72, ry, 54, rowH), _rightMid);
                }
            }

            bool hProbe = (st.HoverFace == 1 && st.HoverAction == CubeHitAction.RunProbes);
            bool hSw = (st.HoverFace == 1 && st.HoverAction == CubeHitAction.CleanSw);
            DrawFaceButton(g, CubeLayout.Face1Regions[0].Rect, st.ProbesInFlight ? "Проверка..." : "Проверить", hProbe, accent, !st.ProbesInFlight);
            DrawFaceButton(g, CubeLayout.Face1Regions[1].Rect, "Очистить SW", hSw, Color.FromArgb(148, 163, 184), !st.BusyAction);
        }

        private void DrawFace2Settings(Graphics g, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            for (int i = 0; i < 7; i++)
            {
                RectangleF rr = CubeLayout.Face2Regions[i].Rect;
                bool hov = (st.HoverFace == 2 && st.HoverAction == CubeHitAction.ToggleSetting && st.HoverArg == i);
                if (hov)
                {
                    using (var hp = ObsidianDraw.CreateRoundedPath(rr, 6f))
                    using (var hb = new SolidBrush(Color.FromArgb(28, 255, 255, 255)))
                        g.FillPath(hb, hp);
                }
                if (i > 0)
                {
                    using (var div = new Pen(Color.FromArgb(24, 255, 255, 255), 1f))
                        g.DrawLine(div, 18, rr.Y - 1, sz - 18, rr.Y - 1);
                }
                using (var tb = new SolidBrush(Color.FromArgb(242, 244, 248)))
                    g.DrawString(ToggleTitles[i], _bodySemiFont, tb, new RectangleF(18, rr.Y + 2, 252, 17), _leftMid);
                using (var sb = new SolidBrush(Color.FromArgb(136, 142, 156)))
                    g.DrawString(ToggleSubs[i], _badgeFont, sb, new RectangleF(18, rr.Y + 18, 252, 15), _leftMid);

                bool on = st.ToggleValues != null && i < st.ToggleValues.Length && st.ToggleValues[i];
                RectangleF pill = new RectangleF(sz - 58, rr.Y + 9, 38, 19);
                using (var pp = ObsidianDraw.CreateRoundedPath(pill, 9.5f))
                {
                    using (var pb = new SolidBrush(on ? accent : Color.FromArgb(52, 56, 66)))
                        g.FillPath(pb, pp);
                    using (var ppen = new Pen(on ? accent : Color.FromArgb(90, 96, 110), 1f))
                        g.DrawPath(ppen, pp);
                }
                float kx = on ? (pill.Right - 16f) : (pill.X + 3f);
                using (var kb = new SolidBrush(on ? Color.White : Color.FromArgb(185, 190, 200)))
                    g.FillEllipse(kb, kx, pill.Y + 3f, 13f, 13f);
            }

            bool hReset = (st.HoverFace == 2 && st.HoverAction == CubeHitAction.ResetCaches);
            bool hRep = (st.HoverFace == 2 && st.HoverAction == CubeHitAction.CopyReport);
            DrawFaceButton(g, CubeLayout.Face2Regions[7].Rect, "Сбросить кэш", hReset, Color.FromArgb(148, 163, 184), !st.BusyAction);
            DrawFaceButton(g, CubeLayout.Face2Regions[8].Rect, "Отчёт", hRep, accent, true);
        }

        private void DrawFace3Logs(Graphics g, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            RectangleF box = new RectangleF(14, 46, sz - 28, 252);
            using (var bp = ObsidianDraw.CreateRoundedPath(box, 8f))
            {
                using (var bb = new SolidBrush(Color.FromArgb(200, 10, 11, 15))) g.FillPath(bb, bp);
                using (var bpen = new Pen(Color.FromArgb(44, 255, 255, 255), 1f)) g.DrawPath(bpen, bp);
            }

            List<string> logs = (st.Snapshot != null && st.Snapshot.RecentLogs != null) ? st.Snapshot.RecentLogs : null;
            if (logs == null || logs.Count == 0)
            {
                using (var br = new SolidBrush(Color.FromArgb(130, 136, 150)))
                    g.DrawString("Журнал пуст", _monoSmallFont, br, box, _centerMid);
            }
            else
            {
                int maxVisible = 14;
                int total = logs.Count;
                int offset = Math.Max(0, Math.Min(Math.Max(0, total - maxVisible), st.LogScrollOffset));
                int start = Math.Max(0, total - maxVisible - offset);
                int end = Math.Min(total, start + maxVisible);
                int rowH = 17;
                for (int i = start; i < end; i++)
                {
                    string ln = logs[i] ?? "";
                    Color ink = Color.FromArgb(190, 196, 208);
                    if (ln.IndexOf("ошиб", StringComparison.OrdinalIgnoreCase) >= 0 || ln.IndexOf("FAIL", StringComparison.OrdinalIgnoreCase) >= 0)
                        ink = ObsidianTheme.Rose;
                    else if (ln.IndexOf("ВНИМАНИЕ", StringComparison.OrdinalIgnoreCase) >= 0 || ln.IndexOf("конфликт", StringComparison.OrdinalIgnoreCase) >= 0)
                        ink = ObsidianTheme.Amber;
                    else if (ln.IndexOf("запущено", StringComparison.OrdinalIgnoreCase) >= 0 || ln.IndexOf("активен", StringComparison.OrdinalIgnoreCase) >= 0)
                        ink = ObsidianTheme.Emerald;
                    using (var lb = new SolidBrush(ink))
                        g.DrawString(ln, _monoSmallFont, lb, new RectangleF(box.X + 8, box.Y + 6 + (i - start) * rowH, box.Width - 16, rowH), _leftMid);
                }
            }

            bool hCopy = (st.HoverFace == 3 && st.HoverAction == CubeHitAction.CopyLogs);
            bool hClear = (st.HoverFace == 3 && st.HoverAction == CubeHitAction.ClearLogs);
            DrawFaceButton(g, CubeLayout.Face3Regions[0].Rect, "Копировать", hCopy, accent, true);
            DrawFaceButton(g, CubeLayout.Face3Regions[1].Rect, "Очистить", hClear, ObsidianTheme.Rose, true);
        }

        private void DrawFace4Domains(Graphics g, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            EngineSnapshot s = st.Snapshot;
            int bypassCount = s != null && s.LearnedBlockedDomains != null ? s.LearnedBlockedDomains.Count : 0;

            RectangleF c1 = new RectangleF(14, 48, 160, 68);
            RectangleF c2 = new RectangleF(186, 48, 160, 68);
            DrawStatCard(g, c1, "АВТО-ОБХОД", bypassCount.ToString(), accent);
            DrawStatCard(g, c2, "РЕЖИМ", "Универсальный", Color.FromArgb(148, 163, 184));

            RectangleF listBox = new RectangleF(14, 126, sz - 28, 170);
            using (var lp = ObsidianDraw.CreateRoundedPath(listBox, 8f))
            {
                using (var lb = new SolidBrush(Color.FromArgb(200, 10, 11, 15))) g.FillPath(lb, lp);
                using (var lpen = new Pen(Color.FromArgb(44, 255, 255, 255), 1f)) g.DrawPath(lpen, lp);
            }
            using (var hdr = new SolidBrush(Color.FromArgb(148, 154, 168)))
                g.DrawString("АВТО-ДОМЕНЫ / ЭСКАЛАЦИЯ", _badgeFont, hdr, new RectangleF(24, 134, sz - 48, 18), _leftMid);

            var learned = s != null ? s.LearnedBlockedDomains : null;
            if (learned == null || learned.Count == 0)
            {
                using (var br = new SolidBrush(Color.FromArgb(132, 138, 152)))
                    g.DrawString("Все сайты работают через Colexit v18.1\nбез эскалации.", _smallFont, br, new RectangleF(24, 164, sz - 48, 116), _centerMid);
            }
            else
            {
                for (int i = 0; i < learned.Count && i < 7; i++)
                {
                    using (var br = new SolidBrush(Color.FromArgb(215, 220, 232)))
                        g.DrawString(learned[i], _monoSmallFont, br, new RectangleF(24, 156 + i * 19, sz - 48, 18), _leftMid);
                }
            }

            bool hEdit = (st.HoverFace == 4 && st.HoverAction == CubeHitAction.EditDomains);
            DrawFaceButton(g, CubeLayout.Face4Regions[0].Rect, "Редактировать списки доменов", hEdit, accent, true);
        }

        private void DrawFace5System(Graphics g, CubeViewState st, Color accent)
        {
            int sz = CubeLayout.FaceTexSize;
            EngineSnapshot s = st.Snapshot;
            CoexistenceReport c = s != null ? s.Coexistence : null;

            // Network adapter & symbiosis card
            RectangleF top = new RectangleF(14, 46, sz - 28, 76);
            using (var tp = ObsidianDraw.CreateRoundedPath(top, 8f))
            {
                using (var tb = new SolidBrush(Color.FromArgb(200, 14, 16, 22))) g.FillPath(tb, tp);
                using (var tpen = new Pen(Color.FromArgb(44, 255, 255, 255), 1f)) g.DrawPath(tpen, tp);
            }
            string iface = (s != null && !string.IsNullOrEmpty(s.ActiveDefaultInterface)) ? s.ActiveDefaultInterface : "—";
            string vpn = (s != null && s.VpnSymbiosisActive) ? ("VPN: " + s.VpnSymbiosisName) : "Прямой маршрут";
            string ac = (c != null && c.KernelAntiCheatActive) ? ("Античит: " + c.ActiveAntiCheatName) : "Античит: нет";
            string ext = (c != null && c.BrowserVpnExtensions != null && c.BrowserVpnExtensions.Count > 0)
                ? (" · VPN-расш: " + c.BrowserVpnExtensions.Count) : "";

            using (var br = new SolidBrush(Color.FromArgb(242, 244, 248)))
                g.DrawString(iface, _bodySemiFont, br, new RectangleF(24, 54, sz - 48, 20), _leftMid);
            using (var br = new SolidBrush(accent))
                g.DrawString(vpn, _smallFont, br, new RectangleF(24, 76, sz - 48, 18), _leftMid);
            using (var br = new SolidBrush(Color.FromArgb(148, 154, 168)))
                g.DrawString(ac + ext, _badgeFont, br, new RectangleF(24, 96, sz - 48, 16), _leftMid);

            // 2x3 compact metrics grid
            string sh = s != null ? s.TotalWins.ToString() : "0";
            string kus = s != null
                ? (s.AvgKernelProcessUs < 1.0
                    ? string.Format("{0:F2} мкс", s.AvgKernelProcessUs)
                    : string.Format("{0:F1} мкс", s.AvgKernelProcessUs))
                : "0 мкс";
            string dns = s != null ? (s.NsdiRescuedV4 + s.NsdiRescuedV6).ToString() : "0";
            string ggc = s != null ? (s.GgcRaceWins + "/" + s.GgcRaceFlows) : "0/0";
            string tg = s != null ? ("пул " + s.TgPoolReady) : "0";
            string ram = s != null ? (s.WorkingSetMb + " МБ") : "0 МБ";

            DrawStatCard(g, new RectangleF(14, 132, 160, 50), "SH ПОБЕД", sh, accent);
            DrawStatCard(g, new RectangleF(186, 132, 160, 50), "ЗАДЕРЖКА ЯДРА", kus, Color.FromArgb(226, 232, 240));
            DrawStatCard(g, new RectangleF(14, 189, 160, 50), "GEODNS IANA", dns, Color.FromArgb(226, 232, 240));
            DrawStatCard(g, new RectangleF(186, 189, 160, 50), "GGC ГОНКИ", ggc, accent);
            DrawStatCard(g, new RectangleF(14, 246, 160, 50), "TELEGRAM WSS", tg, accent);
            DrawStatCard(g, new RectangleF(186, 246, 160, 50), "ПАМЯТЬ", ram, Color.FromArgb(226, 232, 240));

            bool hRelay = (st.HoverFace == 5 && st.HoverAction == CubeHitAction.EditRelay);
            bool hExit = (st.HoverFace == 5 && st.HoverAction == CubeHitAction.ExitApp);
            DrawFaceButton(g, CubeLayout.Face5Regions[0].Rect, "Relay URI", hRelay, accent, true);
            DrawFaceButton(g, CubeLayout.Face5Regions[1].Rect, "Выход", hExit, ObsidianTheme.Rose, true);
        }

        private void DrawStatCard(Graphics g, RectangleF r, string label, string val, Color valColor)
        {
            using (var p = ObsidianDraw.CreateRoundedPath(r, 7f))
            {
                using (var b = new SolidBrush(Color.FromArgb(200, 14, 16, 22))) g.FillPath(b, p);
                using (var pen = new Pen(Color.FromArgb(40, 255, 255, 255), 1f)) g.DrawPath(pen, p);
            }
            using (var lb = new SolidBrush(Color.FromArgb(132, 138, 152)))
                g.DrawString(label, _badgeFont, lb, new RectangleF(r.X + 10, r.Y + 6, r.Width - 20, 14), _leftMid);
            using (var vb = new SolidBrush(valColor))
                g.DrawString(val, _bodySemiFont, vb, new RectangleF(r.X + 10, r.Y + 21, r.Width - 20, r.Height - 25), _leftMid);
        }

        private void DrawFaceButton(Graphics g, RectangleF r, string label, bool hover, Color accent, bool enabled)
        {
            Color fill = !enabled ? Color.FromArgb(40, 32, 34, 42) : (hover ? Color.FromArgb(95, accent.R, accent.G, accent.B) : Color.FromArgb(42, 46, 56));
            Color brd = !enabled ? Color.FromArgb(40, 255, 255, 255) : (hover ? Color.FromArgb(220, accent.R, accent.G, accent.B) : Color.FromArgb(80, accent.R, accent.G, accent.B));
            using (var p = ObsidianDraw.CreateRoundedPath(r, 7f))
            {
                using (var fb = new SolidBrush(fill)) g.FillPath(fb, p);
                using (var bp = new Pen(brd, 1.1f)) g.DrawPath(bp, p);
            }
            using (var tb = new SolidBrush(enabled ? Color.FromArgb(245, 247, 250) : Color.FromArgb(120, 126, 138)))
                g.DrawString(label, _bodySemiFont, tb, r, _centerMid);
        }

        // ----------------- Exact Inverse 3D Perspective Ray-Plane Hit-Test -----------------

        public static CubeHitResult HitTestCube(float mouseX, float mouseY, float dpiScale, CubePhysics phys)
        {
            CubeHitResult none = default(CubeHitResult);
            if (phys == null) return none;
            float s = Math.Max(0.75f, dpiScale);

            // 1. Check floating dock first
            RectangleF dock = CubeLayout.GetDockRect(s);
            if (dock.Contains(mouseX, mouseY))
            {
                if (mouseX < dock.X + CubeLayout.DockGripW * s)
                    return new CubeHitResult { Hit = true, FaceIndex = -1, Action = CubeHitAction.DockDrag };
                for (int i = 0; i < 6; i++)
                {
                    if (CubeLayout.GetDockTabRect(i, s).Contains(mouseX, mouseY))
                        return new CubeHitResult { Hit = true, FaceIndex = i, Action = CubeHitAction.DockTab, Arg = i };
                }
                return new CubeHitResult { Hit = true, FaceIndex = -1, Action = CubeHitAction.DockDrag };
            }

            // 2. Ray-plane intersection against all visible front-facing cube faces
            float cx = CubeLayout.LogicalCenterX * s;
            float cy = (CubeLayout.LogicalCenterY + phys.LevitationOffsetY) * s;
            float half = CubeLayout.CubeHalf * s * phys.Scale;
            float cam = CubeLayout.CamDist * s;
            Quatf q = phys.EffectiveOrientation;

            Vec3f rayOrig = new Vec3f(0f, 0f, cam);
            Vec3f rayDir = new Vec3f((mouseX - cx) / cam, -(mouseY - cy) / cam, -1f);

            float bestT = float.MaxValue;
            int bestFace = -1;
            float bestU = 0f, bestV = 0f;

            for (int i = 0; i < 6; i++)
            {
                CubeFaceDef fd = CubeLayout.Faces[i];
                Vec3f nW = q.Rotate(fd.Normal).Normalized();
                if (nW.Z <= 0.015f) continue;

                float denom = Vec3f.Dot(rayDir, nW);
                if (Math.Abs(denom) < 1e-5f) continue;

                Vec3f cW = nW * half;
                float t = Vec3f.Dot(cW - rayOrig, nW) / denom;
                if (t <= 0f || t >= bestT) continue;

                Vec3f hit = rayOrig + rayDir * t;
                Vec3f rel = hit - cW;
                Vec3f rW = q.Rotate(fd.Right);
                Vec3f uW = q.Rotate(fd.Up);

                float lx = Vec3f.Dot(rel, rW);
                float ly = Vec3f.Dot(rel, uW);
                if (Math.Abs(lx) <= half && Math.Abs(ly) <= half)
                {
                    bestT = t;
                    bestFace = i;
                    bestU = (lx / half + 1f) * 0.5f;
                    bestV = (1f - ly / half) * 0.5f;
                }
            }

            if (bestFace < 0) return none;

            float texX = bestU * CubeLayout.FaceTexSize;
            float texY = bestV * CubeLayout.FaceTexSize;

            // Check common top bar controls on every face (minimize / close)
            for (int i = 0; i < CubeLayout.CommonTopBar.Length; i++)
            {
                if (CubeLayout.CommonTopBar[i].Rect.Contains(texX, texY))
                    return new CubeHitResult { Hit = true, FaceIndex = bestFace, U = bestU, V = bestV, Action = CubeLayout.CommonTopBar[i].Action };
            }

            // Interactive buttons only respond on the currently active front face; clicking a side face rotates it forward!
            if (bestFace == phys.ActiveFace)
            {
                CubeHitRegion[] regions = CubeLayout.GetFaceRegions(bestFace);
                for (int i = 0; i < regions.Length; i++)
                {
                    if (regions[i].Rect.Contains(texX, texY))
                    {
                        return new CubeHitResult
                        {
                            Hit = true,
                            FaceIndex = bestFace,
                            U = bestU,
                            V = bestV,
                            Action = regions[i].Action,
                            Arg = regions[i].Arg
                        };
                    }
                }
            }

            return new CubeHitResult { Hit = true, FaceIndex = bestFace, U = bestU, V = bestV, Action = CubeHitAction.CubeFace };
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            for (int i = 0; i < 6; i++)
            {
                if (_faceBmps[i] != null) { try { _faceBmps[i].Dispose(); } catch { } _faceBmps[i] = null; }
            }
            _titleFont?.Dispose();
            _heroFont?.Dispose();
            _bodyFont?.Dispose();
            _bodySemiFont?.Dispose();
            _smallFont?.Dispose();
            _badgeFont?.Dispose();
            _monoFont?.Dispose();
            _monoSmallFont?.Dispose();
            _dockTabFont?.Dispose();
            _dockTabFont = null;
            _leftMid?.Dispose();
            _rightMid?.Dispose();
            _centerMid?.Dispose();
            _imgAttr?.Dispose();
        }
    }

    public static class LayeredWindowPresenter
    {
        private const int UlwAlpha = 0x02;
        private const byte AcSrcOver = 0x00;
        private const byte AcSrcAlpha = 0x01;

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT { public int X, Y; }

        [StructLayout(LayoutKind.Sequential)]
        private struct SIZE { public int CX, CY; }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct BLENDFUNCTION
        {
            public byte BlendOp;
            public byte BlendFlags;
            public byte SourceConstantAlpha;
            public byte AlphaFormat;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UpdateLayeredWindow(
            IntPtr hwnd, IntPtr hdcDst, ref POINT pptDst, ref SIZE psize,
            IntPtr hdcSrc, ref POINT pptSrc, int crKey, ref BLENDFUNCTION pblend, int dwFlags);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr hDC);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr hDC);

        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr hDC, IntPtr hObj);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr hObj);

        public static bool PushBitmap(Form form, Bitmap pargbBmp, byte masterAlpha = 255)
        {
            if (form == null || form.IsDisposed || !form.IsHandleCreated || pargbBmp == null) return false;
            IntPtr screenDc = IntPtr.Zero;
            IntPtr memDc = IntPtr.Zero;
            IntPtr hBmp = IntPtr.Zero;
            IntPtr oldBmp = IntPtr.Zero;
            try
            {
                screenDc = GetDC(IntPtr.Zero);
                memDc = CreateCompatibleDC(screenDc);
                hBmp = pargbBmp.GetHbitmap(Color.FromArgb(0));
                oldBmp = SelectObject(memDc, hBmp);

                var dstPos = new POINT { X = form.Left, Y = form.Top };
                var srcPos = new POINT { X = 0, Y = 0 };
                var sz = new SIZE { CX = pargbBmp.Width, CY = pargbBmp.Height };
                var blend = new BLENDFUNCTION
                {
                    BlendOp = AcSrcOver,
                    BlendFlags = 0,
                    SourceConstantAlpha = masterAlpha,
                    AlphaFormat = AcSrcAlpha
                };
                return UpdateLayeredWindow(form.Handle, screenDc, ref dstPos, ref sz, memDc, ref srcPos, 0, ref blend, UlwAlpha);
            }
            catch { return false; }
            finally
            {
                if (oldBmp != IntPtr.Zero && memDc != IntPtr.Zero) SelectObject(memDc, oldBmp);
                if (hBmp != IntPtr.Zero) DeleteObject(hBmp);
                if (memDc != IntPtr.Zero) DeleteDC(memDc);
                if (screenDc != IntPtr.Zero) ReleaseDC(IntPtr.Zero, screenDc);
            }
        }
    }

    /// <summary>
    /// Sleek frameless dark modal dialog opened on demand for text input (Domains or Relay URI)
    /// so the main 3D QuantumCube window remains 100% pure WS_EX_LAYERED with zero child HWNDs.
    /// </summary>
    public sealed class CubeTextEditorDialog : Form
    {
        private readonly TextBox _box1;
        private readonly TextBox _box2;
        private readonly List<Font> _ownedFonts = new List<Font>(6);
        public string Value1 { get; private set; }
        public string Value2 { get; private set; }

        private Font TrackFont(string family, float size, FontStyle style = FontStyle.Regular)
        {
            var f = new Font(family, size, style);
            _ownedFonts.Add(f);
            return f;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                for (int i = 0; i < _ownedFonts.Count; i++)
                    try { _ownedFonts[i].Dispose(); } catch { }
                _ownedFonts.Clear();
            }
            base.Dispose(disposing);
        }

        public CubeTextEditorDialog(string title, string label1, string val1, string label2, string val2, bool multiline)
        {
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = ObsidianTheme.Card;
            ForeColor = ObsidianTheme.TextPrimary;
            ShowInTaskbar = false;
            TopMost = true;
            Size = multiline ? new Size(440, 340) : new Size(420, 152);
            Paint += (s, e) =>
            {
                using (var pen = new Pen(ObsidianTheme.BorderHover, 1f))
                    e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
            };

            var hdr = new Label
            {
                Text = title, Left = 16, Top = 12, Width = Width - 32, Height = 24,
                ForeColor = ObsidianTheme.TextPrimary,
                Font = TrackFont("Segoe UI Semibold", 10.5f, FontStyle.Bold),
                BackColor = ObsidianTheme.Card
            };
            Controls.Add(hdr);

            var l1 = new Label
            {
                Text = label1, Left = 16, Top = 42, Width = Width - 32, Height = 18,
                ForeColor = ObsidianTheme.TextSecondary,
                Font = TrackFont("Segoe UI", 8.5f),
                BackColor = ObsidianTheme.Card
            };
            Controls.Add(l1);

            if (multiline)
            {
                int colW = (Width - 44) / 2;
                l1.Width = colW;
                _box1 = new TextBox
                {
                    Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical,
                    Left = 16, Top = 62, Width = colW, Height = 216,
                    BackColor = ObsidianTheme.InputSurface, ForeColor = ObsidianTheme.TextPrimary,
                    BorderStyle = BorderStyle.FixedSingle, Font = TrackFont("Consolas", 9f),
                    Text = val1 ?? ""
                };
                Controls.Add(_box1);

                var l2 = new Label
                {
                    Text = label2, Left = 28 + colW, Top = 42, Width = colW, Height = 18,
                    ForeColor = ObsidianTheme.TextSecondary,
                    Font = TrackFont("Segoe UI", 8.5f),
                    BackColor = ObsidianTheme.Card
                };
                Controls.Add(l2);

                _box2 = new TextBox
                {
                    Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical,
                    Left = 28 + colW, Top = 62, Width = colW, Height = 216,
                    BackColor = ObsidianTheme.InputSurface, ForeColor = ObsidianTheme.TextPrimary,
                    BorderStyle = BorderStyle.FixedSingle, Font = TrackFont("Consolas", 9f),
                    Text = val2 ?? ""
                };
                Controls.Add(_box2);
            }
            else
            {
                _box1 = new TextBox
                {
                    Left = 16, Top = 64, Width = Width - 32, Height = 26,
                    BackColor = ObsidianTheme.InputSurface, ForeColor = ObsidianTheme.TextPrimary,
                    BorderStyle = BorderStyle.FixedSingle, Font = TrackFont("Consolas", 9.5f),
                    Text = val1 ?? ""
                };
                Controls.Add(_box1);
            }

            var btnSave = new Button
            {
                Text = "Сохранить", Width = 110, Height = 30,
                Left = Width - 16 - 110 - 8 - 90, Top = Height - 44,
                FlatStyle = FlatStyle.Flat, BackColor = ObsidianTheme.Emerald,
                ForeColor = ObsidianTheme.DarkInk, Cursor = Cursors.Hand,
                Font = TrackFont("Segoe UI Semibold", 9f, FontStyle.Bold)
            };
            btnSave.FlatAppearance.BorderSize = 0;
            btnSave.Click += (s, e) =>
            {
                Value1 = _box1.Text;
                Value2 = _box2 != null ? _box2.Text : "";
                DialogResult = DialogResult.OK;
                Close();
            };
            Controls.Add(btnSave);

            var btnCancel = new Button
            {
                Text = "Отмена", Width = 90, Height = 30,
                Left = Width - 16 - 90, Top = Height - 44,
                FlatStyle = FlatStyle.Flat, BackColor = ObsidianTheme.Elevated,
                ForeColor = ObsidianTheme.TextPrimary, Cursor = Cursors.Hand,
                Font = TrackFont("Segoe UI", 9f)
            };
            btnCancel.FlatAppearance.BorderColor = ObsidianTheme.BorderHover;
            btnCancel.Click += (s, e) => { DialogResult = DialogResult.Cancel; Close(); };
            Controls.Add(btnCancel);

            AcceptButton = multiline ? null : btnSave;
            CancelButton = btnCancel;
        }
    }
}
