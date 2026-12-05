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

    public static ToolStripMenuItem Build(Form owner, IGuardControl guard)
    {
        var menu = new ToolStripMenuItem("Security guards");
        foreach (var kind in ListedGuards)
        {
            var captured = kind;
            menu.DropDownItems.Add(GuardText.Title(kind), null, (_, _) => new GuardListForm(captured, guard.Guards, guard).ShowDialog(owner));
        }

        menu.DropDownItems.Add(new ToolStripSeparator());
        foreach (var item in AiItems(owner, guard))
            menu.DropDownItems.Add(item);

        return menu;
    }

    public static ContextMenuStrip BuildStrip(Form owner, IGuardControl guard)
    {
        var strip = new ContextMenuStrip();
        foreach (var kind in ListedGuards)
        {
            var captured = kind;
            strip.Items.Add(GuardText.Title(kind), null, (_, _) => new GuardListForm(captured, guard.Guards, guard).ShowDialog(owner));
        }

        strip.Items.Add(new ToolStripSeparator());
        foreach (var item in AiItems(owner, guard))
            strip.Items.Add(item);

        return strip;
    }

    /// <summary>"Let AI vet suspicious finds" (checked when on) and "AI decisions…".</summary>
    public static IEnumerable<ToolStripItem> AiItems(IWin32Window? owner, IGuardControl? guard)
    {
        var toggle = new ToolStripMenuItem("Let AI vet suspicious finds (allow always or block)") { CheckOnClick = false };
        toggle.Checked = SetupIniStore.Load().AiAutoVet;
        toggle.Click += (_, _) => toggle.Checked = AiDecisionsForm.ToggleAutoVet(owner);
        var decisions = new ToolStripMenuItem("AI decisions…");
        decisions.Click += (_, _) =>
        {
            using var form = new AiDecisionsForm(guard);
            form.ShowDialog(owner);
        };
        yield return toggle;
        yield return decisions;
    }
}
