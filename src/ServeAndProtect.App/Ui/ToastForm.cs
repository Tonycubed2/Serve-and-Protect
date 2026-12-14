using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// A notice in the corner of the screen, above the taskbar, with real buttons. It replaces the plain tray balloon, which
/// can only show text. It never takes the keyboard focus, stays until dismissed or 60 seconds pass, and stacks upward.
/// </summary>
internal sealed class ToastForm : Form
{
    private static readonly List<ToastForm> Open = new();
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 60000 };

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

    private ToastForm(string title, string body, IReadOnlyList<(string Text, Action Click)> buttons, bool danger)
    {
        Theme.Style(this);
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        Padding = new Padding(3);
        BackColor = danger ? Theme.Danger : Theme.Accent;
        MinimumSize = new Size(380, 0);
        MaximumSize = new Size(380, 0);
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;

        var inner = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Dock = DockStyle.Fill,
            BackColor = Theme.Background,
            Padding = new Padding(12, 10, 12, 8),
        };
        var heading = new Label
        {
            Text = title,
            AutoSize = true,
            MaximumSize = new Size(350, 0),
            Font = new Font("Segoe UI", 10.5F, FontStyle.Bold),
            ForeColor = danger ? Theme.Danger : Theme.Text,
            Margin = new Padding(0, 0, 0, 4),
        };
        var text = new Label
        {
            Text = body,
            AutoSize = true,
            MaximumSize = new Size(350, 0),
            ForeColor = Theme.Text,
            Margin = new Padding(0, 0, 0, 6),
        };
        var row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.LeftToRight, WrapContents = true, Margin = new Padding(0) };
        var first = true;
        foreach (var (label, click) in buttons)
        {
            var button = first ? Theme.Primary(label) : Theme.Secondary(label);
            first = false;
            button.Margin = new Padding(0, 4, 8, 4);
            var captured = click;
            button.Click += (_, _) =>
            {
                Close();
                try { captured(); } catch (Exception ex) { Log.Error(ex); }
            };
            row.Controls.Add(button);
        }

        inner.Controls.Add(heading);
        inner.Controls.Add(text);
        inner.Controls.Add(row);
        Controls.Add(inner);
        _timer.Tick += (_, _) => Close();
        FormClosed += (_, _) =>
        {
            _timer.Dispose();
            Open.Remove(this);
            Restack();
        };
    }

    /// <summary>Shows a notice. Call on the UI thread. <paramref name="actions"/> become buttons, in order, and Dismiss is always last.</summary>
    public static void Show(string title, string body, Action openQuarantine, Action checkForUpdates)
    {
        var danger = ToastPolicy.IsDanger(title);
        var buttons = new List<(string, Action)>();
        foreach (var action in ToastPolicy.ButtonsFor(title))
        {
            buttons.Add((ToastPolicy.ButtonText(action), action switch
            {
                ToastAction.OpenQuarantine => openQuarantine,
                ToastAction.CheckForUpdates => checkForUpdates,
                _ => () => { },
            }));
        }

        var text = body.Replace("\r\n", " ", StringComparison.Ordinal);
        if (text.Length > 300)
            text = text[..297] + "…";
        var toast = new ToastForm(ProductText.Name + ": " + title, text, buttons, danger);
        Open.Add(toast);
        toast.Show();
        Restack();
        toast._timer.Start();
    }

    private static void Restack()
    {
        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 720);
        var bottom = area.Bottom - 12;
        foreach (var toast in Open.ToArray().Reverse())
        {
            if (toast.IsDisposed)
                continue;
            toast.Location = new Point(area.Right - toast.Width - 12, bottom - toast.Height);
            bottom -= toast.Height + 8;
        }
    }
}
