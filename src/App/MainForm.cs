using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NetPulse.V6
{
    public sealed class MainFormCallbacks
    {
        public Func<EngineSnapshot> GetSnapshot;
        public Action<bool> SetActive;
        public Action<BypassMode> SetMode;
        public Action<string> SetRelay;
        public Action<List<string>, List<string>> SaveDomainRules;
        public Action SaveConfig;
        public Action<bool> SetNetBoost;
        public Func<bool, string> SetAutoStart;
        public Action RunProbes;
        public Action ResetCaches;
        public Func<int> CloseOtherInstances;
        public Action SaveAndExit;
    }

    /// <summary>
    /// NetPulse v11.0 — Frameless Floating 3D QuantumCube Desktop Object.
    /// Pure per-pixel alpha layered window (WS_EX_LAYERED + UpdateLayeredWindow): ZERO rectangular window,
    /// ZERO titlebar chrome, free 3D quaternion trackball rotation, 6 interactive faces, floating dock,
    /// appear/disappear animations, click recoil &amp; ripples, and 0% CPU when hidden in system tray.
    /// </summary>
    public sealed class MainForm : Form
    {
        private const string DisplayNameStr = "NetPulse Colexit";
        private const int WsExLayered = 0x00080000;

        private readonly NetPulseConfig _config;
        private readonly MainFormCallbacks _cb;
        private readonly ServiceRowModel[] _serviceRows;
        private readonly CubePhysics _phys = new CubePhysics();
        private readonly CubeCanvasRenderer _renderer = new CubeCanvasRenderer();
        private readonly CubeViewState _state = new CubeViewState();
        private readonly Icon[] _statusIcons = new Icon[4];

        private float _dpiScale = 1.0f;
        private Bitmap _frameBmp;
        private EngineSnapshot _snap;
        private bool _exitingCleanly;
        private bool _minimizedToTray;
        private bool _powerBusy;
        private bool _actionBusy;
        private long _lastWinsForPulse;
        private long _lastAnimSw;
        private string _lastServiceSig = "";
        private string _lastLogSig = "";
        private string _lastSnapSig = "";
        private string _sigTray = "";
        private int _lastTrayIconState = -1;

        // Pointer drag state
        private bool _leftDown;
        private bool _dragStarted;
        private bool _movingWindow;
        private Point _downScreenPt;
        private Point _lastScreenPt;
        private Point _downWindowPt;
        private CubeHitResult _downHit;

        // Timers
        private readonly Timer _animTimer;
        private readonly Timer _refreshTimer;

        // System tray
        private NotifyIcon _trayIcon;
        private ContextMenuStrip _trayMenu;
        private ObsidianTrayRenderer _trayRenderer;
        private ToolStripMenuItem _trayHeaderItem;
        private ToolStripMenuItem _trayToggleItem;
        private ToolStripMenuItem _trayCloseOthersItem;

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WsExLayered;
                return cp;
            }
        }

        public MainForm(NetPulseConfig config, MainFormCallbacks callbacks)
        {
            _config = config ?? new NetPulseConfig();
            _cb = callbacks ?? new MainFormCallbacks();

            _serviceRows = new ServiceRowModel[]
            {
                new ServiceRowModel(ServiceGlyphKind.YouTube, "YouTube"),
                new ServiceRowModel(ServiceGlyphKind.Shorts, "Shorts"),
                new ServiceRowModel(ServiceGlyphKind.Discord, "Discord"),
                new ServiceRowModel(ServiceGlyphKind.Telegram, "Telegram"),
                new ServiceRowModel(ServiceGlyphKind.SoundCloud, "SoundCloud"),
                new ServiceRowModel(ServiceGlyphKind.X, "X"),
                new ServiceRowModel(ServiceGlyphKind.Instagram, "Instagram"),
                new ServiceRowModel(ServiceGlyphKind.Game, "Roblox")
            };
            _state.ServiceRows = _serviceRows;
            SyncToggleArray();

            _dpiScale = ObsidianDwm.FitScaleToWorkingArea(
                ObsidianDwm.GetSystemDpiScale(),
                CubeLayout.LogicalCanvasW,
                CubeLayout.LogicalCanvasH);

            for (int i = 0; i < 4; i++) _statusIcons[i] = ObsidianIcons.CreateStatusIcon(i);

            AutoScaleMode = AutoScaleMode.None;
            Text = DisplayNameStr;
            FormBorderStyle = FormBorderStyle.None;
            MaximizeBox = false;
            MinimizeBox = true;
            ShowInTaskbar = true;
            StartPosition = FormStartPosition.CenterScreen;
            Icon = _statusIcons[1] ?? SystemIcons.Shield;
            KeyPreview = true;

            int cw = Math.Max(200, (int)Math.Round(CubeLayout.LogicalCanvasW * _dpiScale));
            int ch = Math.Max(200, (int)Math.Round(CubeLayout.LogicalCanvasH * _dpiScale));
            Size = new Size(cw, ch);
            _frameBmp = new Bitmap(cw, ch, PixelFormat.Format32bppPArgb);

            BuildTray();

            _animTimer = new Timer { Interval = 16 };
            _animTimer.Tick += OnAnimTick;

            _refreshTimer = new Timer { Interval = 1000 };
            _refreshTimer.Tick += (s, e) => RefreshFromSnapshot(false);

            FormClosing += OnFormClosingHandler;

            RefreshFromSnapshot(true);
            _refreshTimer.Start();
        }

        private void BuildTray()
        {
            _trayRenderer = new ObsidianTrayRenderer(_dpiScale);
            _trayMenu = new ContextMenuStrip { Renderer = _trayRenderer, ShowImageMargin = false, Font = _trayRenderer.RegularFont };

            _trayHeaderItem = new ToolStripMenuItem("NetPulse HyperFlow") { Enabled = false, Font = _trayRenderer.SemiboldFont };
            _trayMenu.Items.Add(_trayHeaderItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(new ToolStripMenuItem("Открыть куб", null, (s, e) => ShowAndFocus()));
            _trayToggleItem = new ToolStripMenuItem("Выключить", null, (s, e) => ToggleActiveAsync());
            _trayMenu.Items.Add(_trayToggleItem);
            _trayMenu.Items.Add(new ToolStripMenuItem("Проверить связь", null, (s, e) => TriggerProbes()));
            _trayCloseOthersItem = new ToolStripMenuItem("Закрыть другие NetPulse", null, (s, e) => CloseOtherInstancesAsync()) { Visible = false };
            _trayMenu.Items.Add(_trayCloseOthersItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(new ToolStripMenuItem("Выход", null, (s, e) => RequestCleanExit()) { Tag = "danger" });

            _trayIcon = new NotifyIcon { Icon = _statusIcons[1] ?? SystemIcons.Shield, Text = DisplayNameStr, ContextMenuStrip = _trayMenu, Visible = true };
            _trayIcon.DoubleClick += (s, e) => ShowAndFocus();
        }

        private void SyncToggleArray()
        {
            _state.ToggleValues[0] = _config.AutoStart;
            _state.ToggleValues[1] = _config.MinimizeToTray;
            _state.ToggleValues[2] = _config.StartMinimized;
            _state.ToggleValues[3] = _config.EnableNsdiGuard;
            _state.ToggleValues[4] = _config.EnableQuicDesync;
            _state.ToggleValues[5] = _config.EnableNetBoost;
            _state.ToggleValues[6] = _config.EnableTelegramAutoNat;
        }

        // ----------------------- Public API (called by Program.cs) -----------------------

        public void SelectTab(int index)
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            if (InvokeRequired) { try { BeginInvoke((Action)(() => SelectTab(index))); } catch { } return; }
            int clamped = Math.Max(0, Math.Min(5, index));
            _phys.SnapToFace(clamped);
            _renderer.InvalidateFace(clamped);
            StartAnimLoopIfVisible();
        }

        public void ShowAndFocus()
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            if (InvokeRequired) { try { BeginInvoke((Action)ShowAndFocus); } catch { } return; }
            _minimizedToTray = false;
            try
            {
                if (!IsHandleCreated) CreateHandle();
                RefreshFromSnapshot(true);
                _phys.StartAppear();
                RenderAndPush();
                if (!Visible) Show();
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                BringToFront();
                Activate();
                if (_refreshTimer != null) { _refreshTimer.Interval = 1000; if (!_refreshTimer.Enabled) _refreshTimer.Start(); }
                StartAnimLoopIfVisible();
            }
            catch { }
        }

        public void HideToTray()
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            if (InvokeRequired) { try { BeginInvoke((Action)HideToTray); } catch { } return; }
            if (!Visible)
            {
                _minimizedToTray = true;
                _animTimer.Stop();
                if (_refreshTimer != null) _refreshTimer.Interval = 10000;
                return;
            }
            _minimizedToTray = true;
            _phys.StartDisappear(() =>
            {
                if (!_exitingCleanly && !IsDisposed)
                {
                    _animTimer.Stop();
                    try { Hide(); } catch { }
                    if (_refreshTimer != null) _refreshTimer.Interval = 10000;
                }
            });
            StartAnimLoopIfVisible();
        }

        public void RequestCleanExit()
        {
            if (InvokeRequired) { try { BeginInvoke((Action)RequestCleanExit); } catch { } return; }
            if (_exitingCleanly) return;
            _exitingCleanly = true;
            _refreshTimer.Stop();
            if (_trayIcon != null) _trayIcon.Visible = false;
            if (Visible && IsHandleCreated)
            {
                _phys.StartDisappear(() =>
                {
                    _animTimer.Stop();
                    FinishExit();
                });
                _lastAnimSw = Stopwatch.GetTimestamp();
                _animTimer.Start();
            }
            else
            {
                _animTimer.Stop();
                FinishExit();
            }
        }

        private void FinishExit()
        {
            if (_cb.SaveAndExit != null) _cb.SaveAndExit();
            else Close();
        }

        private void StartAnimLoopIfVisible()
        {
            if (_exitingCleanly || IsDisposed || !Visible || WindowState == FormWindowState.Minimized) return;
            _animTimer.Interval = 16;
            _lastAnimSw = Stopwatch.GetTimestamp();
            if (!_animTimer.Enabled) _animTimer.Start();
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            if (IsDisposed || Disposing || !IsHandleCreated || !Visible || WindowState == FormWindowState.Minimized)
            {
                _animTimer.Stop();
                return;
            }
            long nowSw = Stopwatch.GetTimestamp();
            float dt = _lastAnimSw > 0 ? (float)((nowSw - _lastAnimSw) / (double)Stopwatch.Frequency) : 0.016f;
            _lastAnimSw = nowSw;
            if (!_phys.Step(dt))
            {
                _animTimer.Stop();
                return;
            }
            RenderAndPush();
            if (_phys.IsSettledIdle())
            {
                _animTimer.Stop();
            }
            else if (_animTimer.Interval != 16)
            {
                _animTimer.Interval = 16;
            }
        }

        private void RenderAndPush()
        {
            if (_frameBmp == null || IsDisposed || !IsHandleCreated) return;
            _renderer.RenderFrame(_frameBmp, _dpiScale, _phys, _state);
            LayeredWindowPresenter.PushBitmap(this, _frameBmp, 255);
        }

        // ----------------------- Mouse & Keyboard Interaction -----------------------

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (_exitingCleanly || _phys.Disappearing) return;
            Point screenPt = PointToScreen(e.Location);
            _downScreenPt = screenPt;
            _lastScreenPt = screenPt;
            _downWindowPt = Location;

            if (e.Button == MouseButtons.Right)
            {
                _movingWindow = true;
                Capture = true;
                Cursor = Cursors.SizeAll;
                return;
            }

            if (e.Button != MouseButtons.Left) return;

            CubeHitResult hit = CubeCanvasRenderer.HitTestCube(e.X, e.Y, _dpiScale, _phys);
            _downHit = hit;
            _leftDown = true;
            _dragStarted = false;

            if (hit.Action == CubeHitAction.DockDrag)
            {
                _movingWindow = true;
                Capture = true;
                Cursor = Cursors.SizeAll;
                return;
            }

            if (hit.Hit && hit.FaceIndex >= 0 && hit.Action != CubeHitAction.DockTab)
            {
                Capture = true;
                _phys.BeginDrag();
                StartAnimLoopIfVisible();
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_exitingCleanly) return;
            Point screenPt = PointToScreen(e.Location);

            if (_movingWindow)
            {
                int dx = screenPt.X - _downScreenPt.X;
                int dy = screenPt.Y - _downScreenPt.Y;
                Location = new Point(_downWindowPt.X + dx, _downWindowPt.Y + dy);
                return;
            }

            if (_leftDown && _downHit.Hit && _downHit.Action != CubeHitAction.DockTab)
            {
                int totalDist = Math.Abs(screenPt.X - _downScreenPt.X) + Math.Abs(screenPt.Y - _downScreenPt.Y);
                if (totalDist > 6)
                {
                    _dragStarted = true;
                    Cursor = Cursors.Hand;
                    float dx = screenPt.X - _lastScreenPt.X;
                    float dy = screenPt.Y - _lastScreenPt.Y;
                    _phys.ApplyDragDelta(dx, dy);
                    StartAnimLoopIfVisible();
                }
                _lastScreenPt = screenPt;
                return;
            }

            UpdateHover(e.X, e.Y);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_exitingCleanly) return;

            if (_movingWindow)
            {
                _movingWindow = false;
                Capture = false;
                Cursor = Cursors.Default;
                return;
            }

            if (!_leftDown) return;
            _leftDown = false;
            Capture = false;
            Cursor = Cursors.Default;

            if (_dragStarted)
            {
                _dragStarted = false;
                _phys.EndDrag();
                return;
            }

            if (_downHit.Hit)
            {
                if (_downHit.Action != CubeHitAction.DockTab)
                    _phys.EndDrag();
                HandleCubeClick(_downHit);
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (!_leftDown && !_movingWindow)
            {
                if (_state.HoverFace >= 0) _renderer.InvalidateFace(_state.HoverFace);
                _state.HoverFace = -1;
                _state.HoverAction = CubeHitAction.None;
                _state.HoverDockTab = -1;
                _state.HoverServiceRow = -1;
                if (Visible && IsHandleCreated && !_animTimer.Enabled) RenderAndPush();
            }
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (_exitingCleanly) return;
            if (_phys.ActiveFace == 3)
            {
                // Scroll console log on Face 3
                int delta = e.Delta > 0 ? 3 : -3;
                int total = (_snap != null && _snap.RecentLogs != null) ? _snap.RecentLogs.Count : 0;
                _state.LogScrollOffset = Math.Max(0, Math.Min(Math.Max(0, total - 14), _state.LogScrollOffset + delta));
                _renderer.InvalidateFace(3);
                RenderAndPush();
                return;
            }
            int dir = e.Delta > 0 ? -1 : 1;
            int next = (_phys.ActiveFace + dir + 6) % 6;
            _phys.SnapToFace(next);
            _renderer.InvalidateFace(next);
            StartAnimLoopIfVisible();
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Escape) { HideToTray(); e.Handled = true; return; }
            if (e.KeyCode == Keys.F5) { TriggerProbes(); e.Handled = true; return; }
            if (e.KeyCode == Keys.Left) { SelectTab((_phys.ActiveFace + 5) % 6); e.Handled = true; return; }
            if (e.KeyCode == Keys.Right) { SelectTab((_phys.ActiveFace + 1) % 6); e.Handled = true; return; }
            if (e.KeyCode == Keys.Up) { SelectTab(4); e.Handled = true; return; }
            if (e.KeyCode == Keys.Down) { SelectTab(5); e.Handled = true; return; }
            if (e.KeyCode >= Keys.D1 && e.KeyCode <= Keys.D6)
            {
                SelectTab(e.KeyCode - Keys.D1);
                e.Handled = true;
                return;
            }
            base.OnKeyDown(e);
        }

        private void UpdateHover(int x, int y)
        {
            CubeHitResult hit = CubeCanvasRenderer.HitTestCube(x, y, _dpiScale, _phys);
            int prevFace = _state.HoverFace;
            int nextDock = hit.Action == CubeHitAction.DockTab ? hit.Arg : -1;
            int nextSvcRow = -1;
            if (hit.Hit && hit.FaceIndex == 1 && hit.FaceIndex == _phys.ActiveFace)
            {
                float ty = hit.V * CubeLayout.FaceTexSize;
                if (ty >= 46f && ty < 294f)
                    nextSvcRow = Math.Max(0, Math.Min(7, (int)((ty - 46f) / 31f)));
            }

            bool changed = (_state.HoverFace != hit.FaceIndex ||
                            _state.HoverAction != hit.Action ||
                            _state.HoverArg != hit.Arg ||
                            _state.HoverDockTab != nextDock ||
                            _state.HoverServiceRow != nextSvcRow);

            _state.HoverFace = hit.Hit ? hit.FaceIndex : -1;
            _state.HoverAction = hit.Hit ? hit.Action : CubeHitAction.None;
            _state.HoverArg = hit.Arg;
            _state.HoverDockTab = nextDock;
            _state.HoverServiceRow = nextSvcRow;

            Cursor = (hit.Hit && hit.Action != CubeHitAction.CubeFace)
                ? (hit.Action == CubeHitAction.DockDrag ? Cursors.SizeAll : Cursors.Hand)
                : (hit.Hit ? Cursors.SizeAll : Cursors.Default);

            if (changed)
            {
                if (prevFace >= 0) _renderer.InvalidateFace(prevFace);
                if (_state.HoverFace >= 0) _renderer.InvalidateFace(_state.HoverFace);
                if (Visible && IsHandleCreated && !_animTimer.Enabled) RenderAndPush();
            }
        }

        private void HandleCubeClick(CubeHitResult hit)
        {
            Color accent = CubeCanvasRenderer.GetStateAccent(_state.VisualState);

            if (hit.Action == CubeHitAction.DockTab)
            {
                SelectTab(hit.Arg);
                return;
            }

            if (hit.FaceIndex >= 0)
            {
                _phys.ApplyClickRecoil(hit.U, hit.V);
                _phys.AddRipple(hit.FaceIndex, hit.U, hit.V, hit.Action == CubeHitAction.ExitApp ? ObsidianTheme.Rose : accent);
                StartAnimLoopIfVisible();
            }

            // Clicking a side face rotates it smoothly to the front!
            if (hit.FaceIndex >= 0 && hit.FaceIndex != _phys.ActiveFace &&
                hit.Action != CubeHitAction.MinimizeTray && hit.Action != CubeHitAction.ExitApp)
            {
                SelectTab(hit.FaceIndex);
                return;
            }

            switch (hit.Action)
            {
                case CubeHitAction.TogglePower: ToggleActiveAsync(); break;
                case CubeHitAction.MinimizeTray: HideToTray(); break;
                case CubeHitAction.ExitApp: RequestCleanExit(); break;
                case CubeHitAction.RunProbes: TriggerProbes(); break;
                case CubeHitAction.CleanSw: CleanBrowserSwAsync(); break;
                case CubeHitAction.ToggleSetting: HandleSettingToggle(hit.Arg); break;
                case CubeHitAction.ResetCaches: ResetCachesAsync(); break;
                case CubeHitAction.CopyReport: CopyDiagnostics(); break;
                case CubeHitAction.CopyLogs: CopyLogsOnly(); break;
                case CubeHitAction.ClearLogs:
                    RingLog.Clear();
                    _state.LogScrollOffset = 0;
                    _state.ToastText = "Журнал очищен";
                    _renderer.InvalidateFace(3);
                    break;
                case CubeHitAction.EditDomains: OpenDomainsDialog(); break;
                case CubeHitAction.EditRelay: OpenRelayDialog(); break;
            }
        }

        // ----------------------- Actions -----------------------

        private void ToggleActiveAsync()
        {
            if (_powerBusy) return;
            bool next = !(_snap != null && _snap.Running);
            _powerBusy = true;
            _state.PowerBusy = true;
            _renderer.InvalidateFace(0);
            Task.Run(() =>
            {
                try { if (_cb.SetActive != null) _cb.SetActive(next); }
                catch (Exception ex) { RingLog.Info("Ошибка переключения: " + ex.Message); }
                finally
                {
                    if (!_exitingCleanly && !IsDisposed && IsHandleCreated)
                    {
                        try
                        {
                            BeginInvoke((Action)(() =>
                            {
                                _powerBusy = false;
                                _state.PowerBusy = false;
                                _state.ToastText = next ? "Защита включена" : "Защита выключена";
                                _renderer.InvalidateAllFaces();
                                RefreshFromSnapshot(true);
                            }));
                        }
                        catch { }
                    }
                }
            });
        }

        private void TriggerProbes()
        {
            try { if (_cb.RunProbes != null) _cb.RunProbes(); } catch { }
            _state.ToastText = "Проверка связи...";
            _renderer.InvalidateFace(1);
            RefreshFromSnapshot(true);
        }

        private void HandleSettingToggle(int idx)
        {
            if (idx < 0 || idx > 6) return;
            switch (idx)
            {
                case 0:
                {
                    bool target = !_config.AutoStart;
                    Task.Run(() =>
                    {
                        string err = null;
                        try { if (_cb.SetAutoStart != null) err = _cb.SetAutoStart(target); }
                        catch (Exception ex) { err = ex.Message; }
                        if (!_exitingCleanly && !IsDisposed && IsHandleCreated)
                        {
                            try
                            {
                                BeginInvoke((Action)(() =>
                                {
                                    if (string.IsNullOrEmpty(err)) _config.AutoStart = target;
                                    SyncToggleArray();
                                    _renderer.InvalidateFace(2);
                                }));
                            }
                            catch { }
                        }
                    });
                    return;
                }
                case 1: _config.MinimizeToTray = !_config.MinimizeToTray; SaveConfig(); break;
                case 2: _config.StartMinimized = !_config.StartMinimized; SaveConfig(); break;
                case 3: _config.EnableNsdiGuard = !_config.EnableNsdiGuard; SaveConfig(); break;
                case 4: _config.EnableQuicDesync = !_config.EnableQuicDesync; SaveConfig(); break;
                case 5:
                    _config.EnableNetBoost = !_config.EnableNetBoost;
                    try { if (_cb.SetNetBoost != null) _cb.SetNetBoost(_config.EnableNetBoost); } catch { }
                    break;
                case 6: _config.EnableTelegramAutoNat = !_config.EnableTelegramAutoNat; SaveConfig(); break;
            }
            SyncToggleArray();
            _renderer.InvalidateFace(2);
        }

        private void SaveConfig()
        {
            try { if (_cb.SaveConfig != null) _cb.SaveConfig(); } catch { }
        }

        private void CleanBrowserSwAsync()
        {
            if (_actionBusy) return;
            _actionBusy = true;
            _state.BusyAction = true;
            _renderer.InvalidateFace(1);
            Task.Run(() =>
            {
                try
                {
                    int removed, locked;
                    string detail = NetTuner.CleanStaleBrowserYouTubeCache(out removed, out locked);
                    RingLog.Info("Очистка SW-кэша: " + (!string.IsNullOrEmpty(detail) ? detail : ("удалено " + removed)));
                }
                catch { }
                finally
                {
                    if (!_exitingCleanly && !IsDisposed && IsHandleCreated)
                    {
                        try
                        {
                            BeginInvoke((Action)(() =>
                            {
                                _actionBusy = false;
                                _state.BusyAction = false;
                                _state.ToastText = "SW-кэш очищен";
                                _renderer.InvalidateFace(1);
                                _renderer.InvalidateFace(3);
                            }));
                        }
                        catch { }
                    }
                }
            });
        }

        private void ResetCachesAsync()
        {
            if (_actionBusy) return;
            _actionBusy = true;
            _state.BusyAction = true;
            _renderer.InvalidateFace(2);
            Task.Run(() =>
            {
                try { if (_cb.ResetCaches != null) _cb.ResetCaches(); } catch { }
                finally
                {
                    if (!_exitingCleanly && !IsDisposed && IsHandleCreated)
                    {
                        try
                        {
                            BeginInvoke((Action)(() =>
                            {
                                _actionBusy = false;
                                _state.BusyAction = false;
                                _state.ToastText = "Кэш сброшен";
                                _renderer.InvalidateAllFaces();
                                RefreshFromSnapshot(true);
                            }));
                        }
                        catch { }
                    }
                }
            });
        }

        private void CloseOtherInstancesAsync()
        {
            if (_cb.CloseOtherInstances == null) return;
            Task.Run(() =>
            {
                try { _cb.CloseOtherInstances(); } catch { }
                if (!_exitingCleanly && !IsDisposed && IsHandleCreated)
                {
                    try { BeginInvoke((Action)(() => RefreshFromSnapshot(true))); } catch { }
                }
            });
        }

        private void OpenDomainsDialog()
        {
            string b = string.Join(Environment.NewLine, _config.CustomBypassDomains ?? new List<string>());
            string ex = string.Join(Environment.NewLine, _config.CustomExcludeDomains ?? new List<string>());
            using (var dlg = new CubeTextEditorDialog(
                "Списки доменов Colexit", "Всегда обходить (по строке):", b, "Напрямую (без обхода):", ex, true))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    var bypass = ParseLines(dlg.Value1);
                    var exclude = ParseLines(dlg.Value2);
                    _config.CustomBypassDomains = bypass;
                    _config.CustomExcludeDomains = exclude;
                    IpUtil.SetCustomDomainRules(bypass, exclude);
                    try { if (_cb.SaveDomainRules != null) _cb.SaveDomainRules(bypass, exclude); } catch { }
                    _renderer.InvalidateFace(4);
                }
            }
        }

        private void OpenRelayDialog()
        {
            using (var dlg = new CubeTextEditorDialog(
                "Relay URI (опционально)", "socks5://user:pass@host:port или http://...", _config.RelayUri ?? "", "", "", false))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    string uri = (dlg.Value1 ?? "").Trim();
                    _config.RelayUri = uri;
                    try { if (_cb.SetRelay != null) _cb.SetRelay(uri); } catch { }
                    _renderer.InvalidateFace(5);
                }
            }
        }

        private void CopyLogsOnly()
        {
            var logs = _snap != null && _snap.RecentLogs != null ? _snap.RecentLogs : RingLog.Snapshot();
            try { Clipboard.SetText(string.Join(Environment.NewLine, logs)); _state.ToastText = "Журнал скопирован"; }
            catch { }
        }

        private void CopyDiagnostics()
        {
            EngineSnapshot s = _snap ?? (_cb.GetSnapshot != null ? _cb.GetSnapshot() : null);
            if (s == null) return;
            var sb = new StringBuilder(1024);
            sb.AppendLine("=== NetPulse v19.4 Colexit HyperGate (" + s.Version + ") ===");
            sb.AppendLine(string.Format("running={0} netBoost={1} vpn={2} iface={3} kernelUs={4:F1} sh={5} wins={6} qFallback={7} stalledReset={8} tgNat={9} tgPool={10} tgFo={11} dns={12}/{13} ram={14}/{15}MB",
                s.Running, s.NetBoostActive, s.VpnSymbiosisActive ? s.VpnSymbiosisName : "no", s.ActiveDefaultInterface,
                s.AvgKernelProcessUs, s.ServerHellosSeen, s.TotalWins, s.QuicTcpFallbacks, s.StalledGgcResets,
                s.TgNatFlows, s.TgPoolReady, s.TgFailovers, s.NsdiRescuedV4, s.NsdiRescuedV6, s.WorkingSetMb, s.PrivateMb));
            if (s.ServiceProbes != null)
            {
                foreach (var kv in s.ServiceProbes)
                    sb.AppendLine(string.Format("probe {0}: ok={1} ping={2}ms cold={3}ms {4}", kv.Key, kv.Value.Ok, kv.Value.LatencyMs, kv.Value.ColdTotalMs, kv.Value.Detail));
            }
            if (s.RecentLogs != null) foreach (var l in s.RecentLogs) sb.AppendLine(l);
            try { Clipboard.SetText(sb.ToString()); _state.ToastText = "Отчёт скопирован"; }
            catch { }
        }

        // ----------------------- Snapshot Sync -----------------------

        private static int VisualStateOf(EngineSnapshot s)
        {
            if (s == null || !s.Running) return 0;
            if (s.L4SuspendedByConflict) return 3;
            if (s.VpnSymbiosisActive) return 2;
            return 1;
        }

        private void RefreshFromSnapshot(bool force)
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            EngineSnapshot snap = null;
            try { snap = _cb.GetSnapshot != null ? _cb.GetSnapshot() : null; } catch { }
            if (snap == null) return;
            _snap = snap;
            _state.Snapshot = snap;

            bool dirty = force;
            int vst = VisualStateOf(snap);
            if (vst != _state.VisualState)
            {
                _state.VisualState = vst;
                _renderer.InvalidateAllFaces();
                dirty = true;
            }
            _state.ProbesInFlight = snap.ProbesInFlight;

            if (snap.TotalWins > _lastWinsForPulse)
            {
                _lastWinsForPulse = snap.TotalWins;
            }

            ApplyProbes(snap);
            UpdateTray(snap, vst);
            if (_minimizedToTray || !Visible) return;

            string srvSig = BuildServicesSig();
            if (force || srvSig != _lastServiceSig) { _lastServiceSig = srvSig; _renderer.InvalidateFace(1); _renderer.InvalidateFace(0); dirty = true; }

            string logSig = snap.RecentLogs != null ? (snap.RecentLogs.Count + "|" + (snap.RecentLogs.Count > 0 ? snap.RecentLogs[snap.RecentLogs.Count - 1] : "")) : "0";
            if (force || logSig != _lastLogSig) { _lastLogSig = logSig; _renderer.InvalidateFace(3); dirty = true; }

            string snapSig = string.Concat(snap.Running, "|", snap.TotalWins, "|", snap.TrackedFlows, "|", snap.AvgKernelProcessUs.ToString("F2"), "|",
                snap.TgPoolReady, "|", snap.GgcRaceWins, "|", snap.WorkingSetMb, "|", snap.LearnedBlockedDomains != null ? snap.LearnedBlockedDomains.Count : 0);
            if (force || snapSig != _lastSnapSig)
            {
                _lastSnapSig = snapSig;
                _renderer.InvalidateFace(0);
                _renderer.InvalidateFace(4);
                _renderer.InvalidateFace(5);
                dirty = true;
            }
            if (dirty && !_animTimer.Enabled && Visible && IsHandleCreated && WindowState != FormWindowState.Minimized)
                RenderAndPush();
        }

        private void ApplyProbes(EngineSnapshot snap)
        {
            var p = snap.ServiceProbes ?? new Dictionary<string, ProbeResult>(StringComparer.OrdinalIgnoreCase);
            ProbeResult pr;
            UpdateRow(0, p.TryGetValue("YouTube", out pr) ? pr : null, snap);
            UpdateRow(1, p.TryGetValue("Shorts", out pr) ? pr : null, snap);
            ProbeResult dw, dv;
            p.TryGetValue("Discord", out dw);
            p.TryGetValue("Discord Voice", out dv);
            if (dw == null && dv == null) { _serviceRows[2].Health = snap.ProbesInFlight ? ServiceHealth.Checking : ServiceHealth.Unknown; _serviceRows[2].StatusText = snap.ProbesInFlight ? "..." : "—"; }
            else
            {
                bool ok = (dw != null && dw.Ok) || (dv != null && dv.Ok);
                int rtt = (dv != null && dv.Ok) ? dv.LatencyMs : ((dw != null && dw.Ok) ? dw.LatencyMs : 0);
                _serviceRows[2].Health = ok ? ServiceHealth.Healthy : ServiceHealth.Down;
                _serviceRows[2].LatencyMs = rtt;
                _serviceRows[2].StatusText = ok ? (rtt + " мс") : "сбой";
            }
            UpdateRow(3, p.TryGetValue("Telegram", out pr) ? pr : null, snap);
            UpdateRow(4, p.TryGetValue("SoundCloud", out pr) ? pr : null, snap);
            UpdateRow(5, p.TryGetValue("X", out pr) ? pr : null, snap);
            UpdateRow(6, p.TryGetValue("Instagram", out pr) ? pr : null, snap);

            ProbeResult rw, ri;
            p.TryGetValue("Roblox", out rw);
            p.TryGetValue("Roblox ICMP", out ri);
            if (rw != null) UpdateRow(7, rw, snap);
            else
            {
                int gp = snap.GamePingMs > 0 ? snap.GamePingMs : (ri != null && ri.Ok ? ri.LatencyMs : 0);
                _serviceRows[7].LatencyMs = gp;
                _serviceRows[7].Health = gp > 0 ? ServiceHealth.Healthy : (ri != null ? ServiceHealth.Down : ServiceHealth.Unknown);
                _serviceRows[7].StatusText = gp > 0 ? (gp + " мс") : (ri != null ? "сбой" : "—");
            }
        }

        private void UpdateRow(int idx, ProbeResult pr, EngineSnapshot snap)
        {
            var r = _serviceRows[idx];
            if (pr == null)
            {
                r.Health = snap.ProbesInFlight ? ServiceHealth.Checking : ServiceHealth.Unknown;
                r.StatusText = snap.ProbesInFlight ? "..." : "—";
                return;
            }
            r.LatencyMs = pr.Ok ? pr.LatencyMs : 0;
            r.Health = pr.Ok ? ServiceHealth.Healthy : ServiceHealth.Down;
            r.StatusText = pr.Ok ? (pr.LatencyMs + " мс") : "сбой";
        }

        private string BuildServicesSig()
        {
            var sb = new StringBuilder(128);
            for (int i = 0; i < _serviceRows.Length; i++)
                sb.Append((int)_serviceRows[i].Health).Append(':').Append(_serviceRows[i].StatusText).Append('|');
            return sb.ToString();
        }

        private void UpdateTray(EngineSnapshot snap, int st)
        {
            if (_trayIcon == null) return;
            bool hasConflict = st == 3;
            string key = st + "|" + (snap.Running ? 1 : 0);
            if (key == _sigTray) return;
            _sigTray = key;

            if (st != _lastTrayIconState)
            {
                _lastTrayIconState = st;
                _trayIcon.Icon = _statusIcons[st] ?? _statusIcons[0];
            }
            string status = st == 1 ? "Подключено" : (st == 2 ? "Симбиоз VPN" : (st == 3 ? "Пауза" : "Отключено"));
            _trayIcon.Text = "NetPulse HyperFlow · " + status;
            _trayHeaderItem.Text = "NetPulse · " + status;
            _trayToggleItem.Text = snap.Running ? "Выключить" : "Включить";
            _trayCloseOthersItem.Visible = hasConflict;
            _trayCloseOthersItem.Enabled = hasConflict;
        }

        private static List<string> ParseLines(string text)
        {
            var res = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(text)) return res;
            foreach (string raw in text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string d = raw.Trim().TrimStart('*').TrimStart('.').TrimEnd('.').ToLowerInvariant();
                if (d.Length >= 3 && d.Contains(".") && seen.Add(d)) res.Add(d);
            }
            return res;
        }

        private void OnFormClosingHandler(object sender, FormClosingEventArgs e)
        {
            if (!_exitingCleanly && _config.MinimizeToTray && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }
            _exitingCleanly = true;
            _animTimer.Stop();
            _refreshTimer.Stop();
            if (_trayIcon != null) _trayIcon.Visible = false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _exitingCleanly = true;
                try { _animTimer?.Stop(); _animTimer?.Dispose(); } catch { }
                try { _refreshTimer?.Stop(); _refreshTimer?.Dispose(); } catch { }
                try { _frameBmp?.Dispose(); _frameBmp = null; } catch { }
                try { _renderer?.Dispose(); } catch { }
                try { if (_trayIcon != null) { _trayIcon.Visible = false; _trayIcon.Dispose(); } } catch { }
                try { _trayMenu?.Dispose(); } catch { }
                try { _trayRenderer?.Dispose(); } catch { }
                for (int i = 0; i < _statusIcons.Length; i++)
                {
                    if (_statusIcons[i] != null) { try { _statusIcons[i].Dispose(); } catch { } _statusIcons[i] = null; }
                }
            }
            base.Dispose(disposing);
        }
    }
}
