using ServeAndProtect.Core;

[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("ServeAndProtect.App.UiTests")]

namespace ServeAndProtect;

/// <summary>
/// A notice in the corner of the screen, above the taskbar, with real buttons. It replaces the plain tray balloon, which
/// can only show text. It never takes the keyboard focus. There is at most one: a repeat of the same finding updates it in
/// place with a count, and a different notice waits until it closes. It closes by itself after 10 seconds unless the mouse
/// is over it, and Dismiss closes it at once. Nothing is lost, because Quarantine lists every finding.
/// </summary>
internal sealed class ToastForm : Form
{
    private sealed record Pending(string Title, string Body, Action OpenQuarantine, Action CheckForUpdates, Action<string, string>? Inspect, Action? CreateRestorePoint);

    private static ToastForm? _open;
    private static readonly Queue<Pending> Waiting = new();

    private readonly Label _heading;
    private readonly Label _text;
    private readonly List<Button> _buttons = new();
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 500 };
    private readonly Action _openQuarantine;
    private readonly Action _checkForUpdates;
    private readonly Action<string, string>? _inspect;
    private readonly Action? _createRestorePoint;
    private readonly Label _hint;
    private string _body;
    private string? _latestBody;
    private string _key;
    private string _title;
    private int _count = 1;
    private int _shownMs;
    private bool _danger;

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ExStyle |= 0x08000000 | 0x00000080; // WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
            return cp;
        }
    }

    private ToastForm(string title, string body, Action openQuarantine, Action checkForUpdates, Action<string, string>? inspect, Action? createRestorePoint = null)
    {
        Theme.Style(this);
        // The size is computed from the measured content for this window's DPI (ToastLayout), not by AutoSize,
        // which clipped everything under the heading.
        AutoScaleMode = AutoScaleMode.None;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        _openQuarantine = openQuarantine;
        _checkForUpdates = checkForUpdates;
        _inspect = inspect;
        _createRestorePoint = createRestorePoint;
        _body = body;

        var notice = ToastNotice.Parse(title, body);
        _key = notice.Key;
        _title = notice.Title;
        _danger = ToastPolicy.IsDanger(title);

        _heading = new Label { AutoSize = true, Font = new Font("Segoe UI", 10.5F, FontStyle.Bold), UseMnemonic = false };
        _text = new Label { AutoSize = true, AutoEllipsis = true, ForeColor = Theme.Text, UseMnemonic = false, Text = notice.Line };
        _hint = new Label { AutoSize = true, Text = "Click to inspect", ForeColor = Theme.Accent, UseMnemonic = false, Font = new Font("Segoe UI", 8.5F, FontStyle.Underline) };
        Controls.Add(_heading);
        Controls.Add(_text);
        Controls.Add(_hint);
        if (inspect is not null)
        {
            // Clicking anywhere on the notice except Dismiss opens the Examination window for this alert.
            foreach (var control in new Control[] { this, _heading, _text, _hint })
            {
                control.Cursor = Cursors.Hand;
                control.MouseClick += (_, e) =>
                {
                    if (e.Button == MouseButtons.Left)
                        Inspect();
                };
            }
        }
        BuildButtons(title);
        ApplyColors();

        _timer.Tick += (_, _) => Tick();
        FormClosed += (_, _) =>
        {
            _timer.Dispose();
            if (ReferenceEquals(_open, this))
                _open = null;
            ShowNext();
        };
    }

    private void Inspect()
    {
        if (_inspect is null)
            return;
        var title = _title;
        var body = _body;
        Close();
        try { _inspect(title, body); } catch (Exception ex) { Log.Error(ex); }
    }

    /// <summary>Shows a notice, or updates the one on screen. Call on the UI thread. <paramref name="inspect"/> is called with the notice's title and text when the notice itself is clicked.</summary>
    public static void Show(string title, string body, Action openQuarantine, Action checkForUpdates, Action<string, string>? inspect = null, Action? createRestorePoint = null)
    {
        var notice = ToastNotice.Parse(title, body);
        if (_open is { IsDisposed: false } open)
        {
            if (open._key == notice.Key)
            {
                open._latestBody = body;
                open.Repeat(notice);
                return;
            }

            // A different notice that is already waiting is not queued twice.
            if (!Waiting.Any(item => ToastNotice.Parse(item.Title, item.Body).Key == notice.Key))
                Waiting.Enqueue(new Pending(title, body, openQuarantine, checkForUpdates, inspect, createRestorePoint));
            return;
        }

        var toast = new ToastForm(title, body, openQuarantine, checkForUpdates, inspect, createRestorePoint);
        _open = toast;
        toast.Show();
        toast.Arrange();
        toast._timer.Start();
    }

    private static void ShowNext()
    {
        if (_open is not null || Waiting.Count == 0)
            return;
        var next = Waiting.Dequeue();
        try
        {
            Show(next.Title, next.Body, next.OpenQuarantine, next.CheckForUpdates, next.Inspect, next.CreateRestorePoint);
        }
        catch (Exception ex)
        {
            Log.Error("Notice failed. " + ex.Message);
        }
    }

    private void Repeat(ToastNotice.Parsed notice)
    {
        _count++;
        _title = notice.Title; // "found" becomes "blocked or removed" when Defender acted.
        _danger |= ToastPolicy.IsDanger(notice.Title);
        if (_latestBody is not null)
            _body = _latestBody;
        if (notice.Line.Length > 0)
            _text.Text = notice.Line;
        BuildButtons(notice.Title);
        ApplyColors();
        _shownMs = 0;
        Arrange();
    }

    private void BuildButtons(string title)
    {
        _buttons.Clear();
        var first = true;
        foreach (var action in ToastPolicy.ButtonsFor(title))
        {
            var label = ToastPolicy.ButtonText(action);
            var button = first ? Theme.Primary(label) : Theme.Secondary(label);
            first = false;
            button.AutoSize = true;
            button.Margin = new Padding(0);
            Action click = action switch
            {
                ToastAction.OpenQuarantine => _openQuarantine,
                ToastAction.CheckForUpdates => _checkForUpdates,
                ToastAction.CreateRestorePoint => _createRestorePoint ?? (() => { }),
                _ => () => { },
            };
            button.Click += (_, _) =>
            {
                Close();
                try { click(); } catch (Exception ex) { Log.Error(ex); }
            };
            _buttons.Add(button);
            Controls.Add(button);
        }
    }

    private void ApplyColors()
    {
        BackColor = _danger ? Theme.Danger : Theme.Accent;
        _heading.ForeColor = _danger ? Theme.Danger : Theme.Text;
        _heading.BackColor = Theme.Background;
        _text.BackColor = Theme.Background;
        _heading.Text = ProductText.Name + ": " + ToastNotice.Heading(_title, _count);
    }

    /// <summary>Measures the content at this window's DPI, sizes the window from it and places every part inside.</summary>
    internal void Arrange() => ArrangeAt(DeviceDpi);

    /// <summary>For tests: lays the notice out as it would be at <paramref name="dpi"/> (96 = 100%, 240 = 250%).</summary>
    internal void ArrangeForTest(int dpi)
    {
        if (!IsHandleCreated)
            _ = Handle;
        if (dpi != DeviceDpi)
        {
            // Fonts are in points, so scaling them by the DPI ratio gives the size they have on a screen with that DPI.
            var factor = dpi / (float)DeviceDpi;
            ScaleFonts(this, factor);
        }

        ArrangeAt(dpi);
    }

    private static void ScaleFonts(Control parent, float factor)
    {
        foreach (Control child in parent.Controls)
        {
            child.Font = new Font(child.Font.FontFamily, child.Font.Size * factor, child.Font.Style);
            ScaleFonts(child, factor);
        }
    }

    private void ArrangeAt(int dpi)
    {
        int S(int px) => ToastLayout.Scale(px, dpi);
        var border = S(3);

        _heading.MaximumSize = Size.Empty;
        var titleSize = _heading.GetPreferredSize(Size.Empty);
        var maxText = S(520);
        if (titleSize.Width > maxText)
        {
            _heading.MaximumSize = new Size(maxText, 0);
            titleSize = _heading.GetPreferredSize(new Size(maxText, 0));
        }

        var bodySize = string.IsNullOrEmpty(_text.Text) ? Size.Empty : _text.GetPreferredSize(Size.Empty);
        if (bodySize.Width > maxText)
            bodySize = new Size(maxText, Math.Max(bodySize.Height, _text.GetPreferredSize(new Size(maxText, 0)).Height));

        var sizes = new List<(int W, int H)>();
        foreach (var button in _buttons)
        {
            var preferred = button.GetPreferredSize(Size.Empty);
            sizes.Add((Math.Max(preferred.Width, button.Width), Math.Max(preferred.Height, button.Height)));
        }

        // The "Click to inspect" hint sits under the text and is part of the measured body, so it is never clipped.
        var hintSize = _inspect is null ? Size.Empty : _hint.GetPreferredSize(Size.Empty);
        var hintGap = hintSize.Height > 0 && bodySize.Height > 0 ? S(3) : 0;
        var measuredBody = hintSize.Height > 0
            ? (Math.Max(bodySize.Width, hintSize.Width), bodySize.Height + hintGap + hintSize.Height)
            : (bodySize.Width, bodySize.Height);

        var layout = ToastLayout.Compute(dpi, (titleSize.Width, titleSize.Height), measuredBody, sizes);
        ClientSize = new Size(layout.Width, layout.Height);

        // The inside of the coloured border is the background.
        foreach (Control control in Controls)
            control.BackColor = Theme.Background;

        _heading.SetBounds(layout.Title.X, layout.Title.Y, layout.Title.W, layout.Title.H);
        _text.SetBounds(layout.Body.X, layout.Body.Y, layout.Body.W, bodySize.Height);
        _text.Visible = bodySize.Height > 0;
        if (hintSize.Height > 0)
        {
            _hint.Visible = true;
            _hint.SetBounds(layout.Body.X, layout.Body.Y + bodySize.Height + hintGap, Math.Min(hintSize.Width, layout.Body.W), hintSize.Height);
            _hint.BackColor = Theme.Background;
        }
        else
        {
            _hint.Visible = false;
        }
        for (var i = 0; i < _buttons.Count && i < layout.Buttons.Count; i++)
        {
            var box = layout.Buttons[i];
            _buttons[i].SetBounds(box.X, box.Y, box.W, box.H);
        }

        Place();
        Invalidate();
    }

    private void Place()
    {
        if (!Visible)
            return;
        var area = Screen.FromPoint(Cursor.Position).WorkingArea;
        Location = new Point(area.Right - Width - ToastLayout.Scale(12, DeviceDpi), area.Bottom - Height - ToastLayout.Scale(12, DeviceDpi));
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        Arrange();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var brush = new SolidBrush(Theme.Background);
        var border = ToastLayout.Scale(3, DeviceDpi);
        e.Graphics.FillRectangle(brush, border, border, ClientSize.Width - 2 * border, ClientSize.Height - 2 * border);
    }

    private bool MouseIsOver()
    {
        if (!Visible)
            return false;
        return Bounds.Contains(Cursor.Position);
    }

    private void Tick()
    {
        if (MouseIsOver())
        {
            _shownMs = 0; // Stays while the mouse is over it, so a button can be clicked.
            return;
        }

        _shownMs += _timer.Interval;
        if (_shownMs >= ToastNotice.LifetimeMs)
            Close();
    }

    /// <summary>For tests: the buttons and whether each one is fully inside the window.</summary>
    internal (Rectangle Client, List<(string Text, Rectangle Bounds, bool Visible)> Buttons, Rectangle Heading, Rectangle Body) Snapshot() =>
        (ClientRectangle,
            _buttons.Select(b => (b.Text, b.Bounds, b.Visible)).ToList(),
            _heading.Bounds,
            _text.Bounds);
}

