using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class GuardMenu
{
    public static readonly GuardKind[] ListedGuards =
    [
        GuardKind.StartupEntries,
        GuardKind.Services,
        GuardKind.LocalAccounts,
        GuardKind.DefenderExclusions,
        GuardKind.RootCertificates,
        GuardKind.Recovery,
        GuardKind.BrowserExtensions,
        GuardKind.DebuggerHijack,
        GuardKind.PasteAndRun,
    ];

    public static ToolStripMenuItem Build(Form owner, GuardEngine guard)
    {
        var menu = new ToolStripMenuItem("Security guards");
        foreach (var kind in ListedGuards)
        {
            var captured = kind;
            menu.DropDownItems.Add(GuardText.Title(kind), null, (_, _) => new GuardListForm(captured, guard.Guards).ShowDialog(owner));
        }

        return menu;
    }

    public static ContextMenuStrip BuildStrip(Form owner, GuardEngine guard)
    {
        var strip = new ContextMenuStrip();
        foreach (var kind in ListedGuards)
        {
            var captured = kind;
            strip.Items.Add(GuardText.Title(kind), null, (_, _) => new GuardListForm(captured, guard.Guards).ShowDialog(owner));
        }

        return strip;
    }
}
