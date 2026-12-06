using ServeAndProtect.Core;
namespace ServeAndProtect;

internal static class Branding
{
    public static string IconPath => Path.Combine(AppContext.BaseDirectory, "Assets", "ServeAndProtect.ico");

    public static string LogoPath => Path.Combine(AppContext.BaseDirectory, "Assets", "logo.png");

    private static Icon? _windowIcon;

    public static Icon? WindowIcon
    {
        get
        {
            if (_windowIcon is not null)
                return _windowIcon;
            if (!File.Exists(IconPath))
                return null;
            _windowIcon = new Icon(IconPath);
            return _windowIcon;
        }
    }

    public static string TrayIconPath(TrayIconKind kind) => kind switch
    {
        TrayIconKind.Paused => Path.Combine(AppContext.BaseDirectory, "Assets", "ServeAndProtect-paused.ico"),
        TrayIconKind.Stopped => Path.Combine(AppContext.BaseDirectory, "Assets", "ServeAndProtect-stopped.ico"),
        _ => IconPath,
    };

    public static Icon? CreateTrayIcon(TrayIconKind kind = TrayIconKind.Normal)
    {
        var path = TrayIconPath(kind);
        if (!File.Exists(path))
            path = IconPath;
        if (!File.Exists(path))
            return null;

        var size = SystemInformation.SmallIconSize;
        var edge = Math.Max(16, Math.Max(size.Width, size.Height));
        return new Icon(path, edge, edge);
    }

    public static PictureBox LogoView(int width)
    {
        var box = new PictureBox
        {
            BackColor = Color.White,
            SizeMode = PictureBoxSizeMode.Zoom,
            Size = new Size(width, width),
        };
        if (File.Exists(LogoPath))
        {
            using var image = Image.FromFile(LogoPath);
            box.Image = new Bitmap(image);
            box.Height = Math.Max(1, (int)Math.Round(width * (image.Height / (double)image.Width)));
        }

        return box;
    }
}
