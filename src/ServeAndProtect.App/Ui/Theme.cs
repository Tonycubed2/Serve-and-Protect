namespace ServeAndProtect;

internal static class Theme
{
    public static readonly Color Background = Color.FromArgb(15, 28, 46);
    public static readonly Color Card = Color.FromArgb(23, 50, 77);
    public static readonly Color Text = Color.FromArgb(244, 247, 251);
    public static readonly Color Muted = Color.FromArgb(186, 204, 220);
    public static readonly Color Accent = Color.FromArgb(61, 220, 151);
    /// <summary>Lime of the swoosh in Assets/logo.png, sampled at the bright interior (#65E339).</summary>
    public static readonly Color LogoGreen = Color.FromArgb(0x65, 0xE3, 0x39);
    public static readonly Color Warn = Color.FromArgb(245, 193, 108);
    public static readonly Color Danger = Color.FromArgb(255, 107, 107);

    public static void Style(Form form)
    {
        // Sizes in code are written for 96 dpi. Scaling by dpi keeps buttons and text from overlapping on a scaled display.
        form.AutoScaleDimensions = new SizeF(96F, 96F);
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.BackColor = Background;
        form.ForeColor = Text;
        form.Font = new Font("Segoe UI", 10F);
        form.StartPosition = FormStartPosition.CenterScreen;
        if (Branding.WindowIcon is Icon icon)
            form.Icon = icon;
    }

    public static Button Primary(string text)
    {
        var button = new Button
        {
            Text = text,
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            BackColor = Accent,
            ForeColor = Color.FromArgb(8, 28, 24),
            Padding = new Padding(10, 6, 10, 6),
        };
        button.FlatAppearance.BorderSize = 0;
        return button;
    }

    public static Button Secondary(string text)
    {
        var button = new Button
        {
            Text = text,
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            BackColor = Card,
            ForeColor = Text,
            Padding = new Padding(10, 6, 10, 6),
        };
        button.FlatAppearance.BorderColor = Muted;
        return button;
    }

    /// <summary>A row of buttons along the bottom of a window. It grows with the text and wraps instead of overlapping.</summary>
    public static FlowLayoutPanel ButtonRow(params Control[] buttons)
    {
        var row = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Background,
            Padding = new Padding(12, 8, 12, 12),
        };
        foreach (var button in buttons)
        {
            button.Margin = new Padding(4, 4, 8, 4);
            button.MinimumSize = new Size(110, 36);
            row.Controls.Add(button);
        }

        return row;
    }

    public static Label Heading(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Font = new Font("Segoe UI", 18F, FontStyle.Bold),
        ForeColor = Text,
    };


    public static TextBox ReadOnlyDetails(string text, Point location, Size size) => new()
    {
        Multiline = true,
        ReadOnly = true,
        TabStop = false,
        HideSelection = true,
        ShortcutsEnabled = false,
        Cursor = Cursors.Default,
        ScrollBars = ScrollBars.Vertical,
        Text = text,
        BackColor = Background,
        ForeColor = Text,
        BorderStyle = BorderStyle.None,
        Location = location,
        Size = size,
    };

    public static Label Body(string text) => new()
    {
        Text = text,
        AutoSize = false,
        ForeColor = Muted,
        MaximumSize = new Size(680, 0),
    };

    /// <summary>Height needed to paint <paramref name="text"/> wrapped to <paramref name="width"/> without clipping.</summary>
    public static int WrappedTextHeight(string? text, Font font, int width)
    {
        var line = Math.Max(font.Height, 1);
        if (string.IsNullOrEmpty(text) || width <= 0)
            return line + 2;
        var flags = TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix;
        var size = TextRenderer.MeasureText(text, font, new Size(Math.Max(1, width), int.MaxValue), flags);
        return Math.Max(line, size.Height) + 2;
    }

    /// <summary>Sizes a wrapping label so every line of its text fits inside the label bounds.</summary>
    public static void FitWrapped(Label label, int width)
    {
        var w = Math.Max(1, width);
        label.AutoSize = false;
        label.AutoEllipsis = false;
        label.MaximumSize = new Size(w, 0);
        label.Size = new Size(w, WrappedTextHeight(label.Text, label.Font, w));
    }
}
