using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class AboutForm : Form
{
    public AboutForm()
    {
        Theme.Style(this);
        Text = "About " + ProductText.Name + " " + Core.ProductVersion.Display;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(560, 520);
        var logo = Branding.LogoView(240);
        logo.Location = new Point((ClientSize.Width - logo.Width) / 2, 16);
        var body = Theme.Body("Version " + Core.ProductVersion.Display + "\r\n" + ProductText.Copyright + "\r\n\r\n" + ProductText.AddsToDefender + "\r\n\r\n" + ProductText.NotPerfect + "\r\n\r\n" + ProductText.DefenderMayRefuse);
        body.Location = new Point(24, logo.Bottom + 12);
        body.Size = new Size(512, 180);
        var close = Theme.Primary("Close");
        close.Location = new Point(24, 470);
        close.Click += (_, _) => Close();
        Controls.Add(logo);
        Controls.Add(body);
        Controls.Add(close);
    }
}
