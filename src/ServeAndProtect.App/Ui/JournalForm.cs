using System.Text.Json;
using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class JournalForm : Form
{
    private readonly ListBox _journals = new();
    private readonly TextBox _detail = new();

    public JournalForm()
    {
        Theme.Style(this);
        Text = "Install journals";
        ClientSize = new Size(860, 560);
        _journals.Location = new Point(16, 16);
        _journals.Size = new Size(250, 470);
        _journals.BackColor = Theme.Card;
        _journals.ForeColor = Theme.Text;
        _detail.Multiline = true;
        _detail.ReadOnly = true;
        _detail.ScrollBars = ScrollBars.Both;
        _detail.Location = new Point(280, 16);
        _detail.Size = new Size(564, 470);
        _detail.BackColor = Theme.Card;
        _detail.ForeColor = Theme.Text;
        _detail.Font = new Font("Consolas", 9F);
        var undo = Theme.Primary("Undo selected install");
        var ask = Theme.Secondary("Ask an AI about this install");
        undo.Location = new Point(16, 500);
        ask.Location = new Point(220, 500);
        undo.Click += (_, _) => UndoSelected();
        ask.Click += (_, _) =>
        {
            var document = ReadSelected();
            if (document is null)
            {
                MessageBox.Show("Select an install journal first.", ProductText.Name);
                return;
            }

            AiAskBar.ShowDialog(this, "Install journal", JournalSummary(document));
        };
        _journals.SelectedIndexChanged += (_, _) => ShowSelected();
        Controls.Add(_journals);
        Controls.Add(_detail);
        Controls.Add(undo);
        Controls.Add(ask);
        Load += (_, _) => Reload();
    }

    private void Reload()
    {
        _journals.Items.Clear();
        if (!Directory.Exists(AppPaths.Journals))
            return;
        foreach (var file in Directory.GetFiles(AppPaths.Journals, "*.json").OrderByDescending(path => path))
            _journals.Items.Add(Path.GetFileName(file));
    }

    private void ShowSelected()
    {
        var document = ReadSelected();
        if (document is null)
            return;
        var plan = InstallUndoPlanner.Plan(document);
        _detail.Text = JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true })
            + "\r\n\r\nUndo plan:\r\n"
            + string.Join("\r\n", plan.Select(action => action.Kind + " " + action.PathOrKey + " " + action.Detail))
            + "\r\n"
            + string.Join("\r\n", document.Notes);
    }

    private void UndoSelected()
    {
        var document = ReadSelected();
        if (document is null)
            return;
        var plan = InstallUndoPlanner.Plan(document);
        var confirm = MessageBox.Show(
            "Undo will delete files this install added, restore backed-up .exe and .dll files, and remove startup entries, services, and tasks that were added.\r\n\r\n" + plan.Count + " actions. Continue?",
            ProductText.Name,
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes)
            return;

        var notes = new List<string>();
        foreach (var action in plan)
        {
            try
            {
                switch (action.Kind)
                {
                    case UndoKind.DeleteAddedFile:
                        if (File.Exists(action.PathOrKey))
                            File.Delete(action.PathOrKey);
                        break;
                    case UndoKind.RestoreBinary:
                        if (action.BackupPath is not null && File.Exists(action.BackupPath))
                            File.Copy(action.BackupPath, action.PathOrKey, true);
                        else
                            notes.Add("No backup for " + action.PathOrKey);
                        break;
                    case UndoKind.RemoveRunValue:
                        RegistryGuard.DeleteRunValue(action.PathOrKey);
                        break;
                    case UndoKind.RemoveService:
                        if (action.ValueName is not null && InstallUndoPlanner.IsSafeServiceName(action.ValueName))
                        {
                            WindowsCommand.Run("sc.exe", new[] { "stop", action.ValueName });
                            WindowsCommand.Run("sc.exe", new[] { "delete", action.ValueName });
                        }
                        break;
                    case UndoKind.RemoveScheduledTask:
                        WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/F", "/TN", action.PathOrKey });
                        break;
                    case UndoKind.RemoveUninstallKey:
                        using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", writable: true))
                            key?.DeleteSubKeyTree(action.ValueName ?? action.PathOrKey, throwOnMissingSubKey: false);
                        break;
                }

                notes.Add("Done " + action.Kind + " " + action.PathOrKey);
            }
            catch (Exception ex)
            {
                notes.Add("Failed " + action.PathOrKey + " " + ex.Message);
            }
        }

        _detail.Text = string.Join("\r\n", notes);
        Log.Info("Undo finished for " + document.Id);
    }

    private static string JournalSummary(InstallJournalDocument document)
    {
        var files = string.Join("\r\n", document.Files.Take(20).Select(file => file.Kind + " " + file.Path));
        return "Program: " + document.ProcessPath
            + "\r\nPublisher: " + (document.Publisher ?? "not recorded")
            + "\r\nFiles recorded (paths only, not contents):\r\n" + files
            + "\r\nServices added: " + string.Join(", ", document.ServicesAdded.Select(item => item.ValueName))
            + "\r\nTasks added: " + string.Join(", ", document.TasksAdded);
    }

    private InstallJournalDocument? ReadSelected()
    {
        if (_journals.SelectedItem is not string name)
            return null;
        var path = Path.Combine(AppPaths.Journals, name);
        return JsonSerializer.Deserialize<InstallJournalDocument>(File.ReadAllText(path));
    }
}
