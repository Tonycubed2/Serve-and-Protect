using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// "Undo an install": every install session with what it changed, and buttons that put originals back
/// from the snapshot taken when the program started.
/// </summary>
internal sealed class JournalForm : Form
{
    private readonly ListView _sessions = new();
    private readonly ListView _changes = new();
    private readonly Label _status = new();
    private readonly string? _selectId;
    private InstallJournalDocument? _current;
    private IReadOnlyList<string> _missing = Array.Empty<string>();
    private int _loadVersion;

    public JournalForm(string? selectId = null)
    {
        _selectId = selectId;
        Theme.Style(this);
        Text = "Undo an install";
        ClientSize = new Size(1040, 700);

        var intro = Theme.Body("Each row is a program that installed or changed files. A snapshot of the drive is taken when it starts, so the original files can be put back. Pick an install, tick the changes, and choose what to do.");
        intro.Location = new Point(16, 10);
        intro.Size = new Size(1008, 44);

        ConfigureList(_sessions, new Point(16, 58), new Size(1008, 200), checkBoxes: false);
        _sessions.Columns.Add("Time", 130);
        _sessions.Columns.Add("Program", 300);
        _sessions.Columns.Add("Publisher", 180);
        _sessions.Columns.Add("Changed", 70);
        _sessions.Columns.Add("Added", 70);
        _sessions.Columns.Add("Deleted", 70);
        _sessions.Columns.Add("Registry, services, tasks", 170);
        _sessions.SelectedIndexChanged += (_, _) => ShowSelected();

        _status.Location = new Point(16, 264);
        _status.Size = new Size(1008, 44);
        _status.ForeColor = Theme.Warn;

        ConfigureList(_changes, new Point(16, 312), new Size(1008, 290), checkBoxes: true);
        _changes.Columns.Add("What", 190);
        _changes.Columns.Add("File or item", 640);
        _changes.Columns.Add("Original", 160);

        var buttons = new FlowLayoutPanel
        {
            Location = new Point(16, 610),
            Size = new Size(1008, 84),
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Theme.Background,
        };
        var restoreSelected = Theme.Primary("Restore selected originals");
        var restoreAll = Theme.Secondary("Restore all");
        var deleteAdded = Theme.Secondary("Delete files it added");
        var openSnapshot = Theme.Secondary("Open snapshot folder");
        var undoRestore = Theme.Secondary("Undo my restore");
        var ask = Theme.Secondary("Ask AI about this install");
        var refresh = Theme.Secondary("Refresh");
        restoreSelected.Click += (_, _) => Execute(_changes.CheckedItems.Cast<ListViewItem>().Select(item => item.Tag).ToList(), "the ticked changes");
        restoreAll.Click += (_, _) => Execute(_changes.Items.Cast<ListViewItem>().Select(item => item.Tag).ToList(), "every change this install made");
        deleteAdded.Click += (_, _) => Execute(_changes.Items.Cast<ListViewItem>().Select(item => item.Tag).Where(tag => tag is RestoreStep { Kind: RestoreStepKind.DeleteAdded }).ToList(), "the files this install added");
        openSnapshot.Click += (_, _) => OpenSnapshot();
        undoRestore.Click += (_, _) => UndoRestore();
        ask.Click += (_, _) =>
        {
            if (_current is null)
            {
                MessageBox.Show("Select an install first.", ProductText.Name);
                return;
            }

            AiAskBar.ShowDialog(this, "Install journal", JournalSummary(_current));
        };
        refresh.Click += (_, _) => Reload();
        buttons.Controls.AddRange(new Control[] { restoreSelected, restoreAll, deleteAdded, openSnapshot, undoRestore, ask, refresh });

        Controls.Add(intro);
        Controls.Add(_sessions);
        Controls.Add(_status);
        Controls.Add(_changes);
        Controls.Add(buttons);
        Load += (_, _) => Reload();
    }

    private static void ConfigureList(ListView list, Point location, Size size, bool checkBoxes)
    {
        list.Location = location;
        list.Size = size;
        list.View = View.Details;
        list.FullRowSelect = true;
        list.MultiSelect = false;
        list.HideSelection = false;
        list.CheckBoxes = checkBoxes;
        list.BackColor = Theme.Card;
        list.ForeColor = Theme.Text;
    }

    private void Reload()
    {
        _sessions.Items.Clear();
        _changes.Items.Clear();
        _current = null;
        _status.Text = "";
        if (!Directory.Exists(AppPaths.Journals))
        {
            _status.Text = "No installs recorded yet.";
            return;
        }

        foreach (var file in Directory.GetFiles(AppPaths.Journals, "*.json").OrderByDescending(path => path))
        {
            if (Path.GetFileName(file).StartsWith("guards-", StringComparison.OrdinalIgnoreCase))
                continue;
            InstallJournalDocument? document;
            try
            {
                document = JsonSerializer.Deserialize<InstallJournalDocument>(File.ReadAllText(file));
            }
            catch
            {
                continue;
            }

            if (document is null || string.IsNullOrEmpty(document.Id))
                continue;
            var counts = InstallRestorePlanner.Counts(document);
            var other = document.RunEntriesAdded.Count + document.ServicesAdded.Count + document.TasksAdded.Count + document.UninstallEntriesAdded.Count;
            var item = new ListViewItem(document.StartedAt.ToString("yyyy-MM-dd HH:mm") + (document.EndedAt is null ? " (running)" : ""))
            {
                Tag = document,
            };
            item.SubItems.Add(Path.GetFileName(document.ProcessPath) is { Length: > 0 } name ? name : document.ProcessPath);
            item.SubItems.Add(document.Publisher ?? "not signed");
            item.SubItems.Add(counts.Changed.ToString());
            item.SubItems.Add(counts.Added.ToString());
            item.SubItems.Add(counts.Deleted.ToString());
            item.SubItems.Add(other.ToString());
            item.ToolTipText = document.ProcessPath;
            _sessions.Items.Add(item);
            if (_selectId is not null && document.Id == _selectId)
                item.Selected = true;
        }

        if (_sessions.Items.Count == 0)
            _status.Text = "No installs recorded yet. A snapshot and a journal are made automatically when an installer or unknown program starts.";
    }

    private void ShowSelected()
    {
        if (_sessions.SelectedItems.Count == 0 || _sessions.SelectedItems[0].Tag is not InstallJournalDocument document)
            return;
        _current = document;
        _changes.Items.Clear();
        _status.ForeColor = Theme.Muted;
        _status.Text = "Reading the snapshot…";
        var version = ++_loadVersion;
        _ = Task.Run(() =>
        {
            var missing = InstallRestorer.MissingSnapshots(document);
            var steps = InstallRestorer.Plan(document, missing);
            var registry = InstallUndoPlanner.Plan(document).Where(action => action.Kind is not (UndoKind.DeleteAddedFile or UndoKind.RestoreBinary)).ToList();
            if (IsDisposed)
                return;
            BeginInvoke(() =>
            {
                if (version != _loadVersion)
                    return;
                _missing = missing;
                Fill(document, steps, registry);
            });
        });
    }

    private void Fill(InstallJournalDocument document, IReadOnlyList<RestoreStep> steps, IReadOnlyList<UndoAction> registry)
    {
        _changes.BeginUpdate();
        _changes.Items.Clear();
        foreach (var step in steps)
        {
            var what = step.Outcome switch
            {
                FileOutcome.Replaced => "Replaced: restore original",
                FileOutcome.Deleted => "Deleted: bring back",
                _ => "Added: delete",
            };
            var original = step.Kind == RestoreStepKind.DeleteAdded ? "" : step.OriginalInSnapshot is null ? "no snapshot" : "in snapshot";
            var item = new ListViewItem(what) { Tag = step, Checked = step.Kind == RestoreStepKind.RestoreOriginal && step.OriginalInSnapshot is not null };
            item.SubItems.Add(step.Target);
            item.SubItems.Add(original);
            _changes.Items.Add(item);
        }

        foreach (var action in registry)
        {
            var item = new ListViewItem(action.Kind switch
            {
                UndoKind.RemoveRunValue => "Startup entry: remove",
                UndoKind.RemoveService => "Service: remove",
                UndoKind.RemoveScheduledTask => "Scheduled task: remove",
                _ => "Uninstall entry: remove",
            })
            { Tag = action };
            item.SubItems.Add(action.ValueName is null ? action.PathOrKey : action.PathOrKey + " (" + action.ValueName + ")");
            item.SubItems.Add("");
            _changes.Items.Add(item);
        }

        _changes.EndUpdate();
        var lines = new List<string>();
        if (document.Snapshots.Count == 0)
            lines.Add("No snapshot was taken for this install, so originals cannot be restored. Files it added can still be deleted.");
        foreach (var volume in _missing)
            lines.Add(SnapshotMessages.Missing(volume));
        if (lines.Count == 0)
            lines.Add("Snapshot: " + string.Join(", ", document.Snapshots.Select(item => item.Volume + " " + item.CreatedAt.ToString("yyyy-MM-dd HH:mm:ss"))) + ". " + (document.Trigger ?? ""));
        _status.ForeColor = _missing.Count > 0 || document.Snapshots.Count == 0 ? Theme.Warn : Theme.Muted;
        _status.Text = string.Join(" ", lines);
    }

    private async void Execute(List<object?> items, string description)
    {
        if (_current is not { } document)
        {
            MessageBox.Show("Select an install first.", ProductText.Name);
            return;
        }

        var steps = items.OfType<RestoreStep>().ToList();
        var registry = items.OfType<UndoAction>().ToList();
        if (steps.Count + registry.Count == 0)
        {
            MessageBox.Show("Nothing to do. Tick the changes you want undone first.", ProductText.Name);
            return;
        }

        var confirm = MessageBox.Show(
            "Undo " + description + "?\r\n\r\n" + steps.Count(step => step.Kind == RestoreStepKind.RestoreOriginal) + " originals restored, "
            + steps.Count(step => step.Kind == RestoreStepKind.DeleteAdded) + " added files deleted, " + registry.Count + " registry, service or task items removed.\r\n\r\n"
            + "Every file that is overwritten or deleted is saved first, so Undo my restore can put it back.",
            ProductText.Name,
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes)
            return;

        UseWaitCursor = true;
        Enabled = false;
        _status.ForeColor = Theme.Muted;
        _status.Text = "Working…";
        List<string> notes;
        try
        {
            notes = await Task.Run(() =>
            {
                var list = InstallRestorer.Run(document, steps, question =>
                    (bool)Invoke(() => MessageBox.Show(this, question, ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes));
                foreach (var action in registry)
                    list.Add(RunRegistryAction(action));
                return list;
            });
        }
        finally
        {
            Enabled = true;
            UseWaitCursor = false;
        }

        Log.Info("Undo for install " + document.Id + " finished: " + notes.Count + " steps.");
        GuardJournal.Write(GuardKind.Backups, "Undo for install " + document.Id + " (" + document.ProcessPath + "): " + notes.Count + " steps.");
        MessageBox.Show(this, string.Join("\r\n", notes.Take(30)) + (notes.Count > 30 ? "\r\n…" : ""), ProductText.Name);
        ShowSelected();
    }

    private static string RunRegistryAction(UndoAction action)
    {
        try
        {
            switch (action.Kind)
            {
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

            return "Removed " + action.Kind + " " + action.PathOrKey;
        }
        catch (Exception ex)
        {
            return "Failed " + action.PathOrKey + ": " + ex.Message;
        }
    }

    private void OpenSnapshot()
    {
        if (_current is not { } document)
        {
            MessageBox.Show("Select an install first.", ProductText.Name);
            return;
        }

        var snapshot = document.Snapshots.FirstOrDefault(item => !_missing.Contains(item.Volume, StringComparer.OrdinalIgnoreCase));
        if (snapshot is null)
        {
            MessageBox.Show(document.Snapshots.Count == 0
                ? "No snapshot was taken for this install."
                : SnapshotMessages.Missing(string.Join(", ", _missing)), ProductText.Name);
            return;
        }

        try
        {
            var link = InstallRestorer.OpenableSnapshotFolder(document, snapshot);
            if (link is null)
            {
                MessageBox.Show("The snapshot location is not a folder Windows can open.", ProductText.Name);
                return;
            }

            Process.Start(new ProcessStartInfo("explorer.exe", "\"" + link + "\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show("The snapshot folder could not be opened. " + ex.Message, ProductText.Name);
        }
    }

    private void UndoRestore()
    {
        if (_current is not { } document)
        {
            MessageBox.Show("Select an install first.", ProductText.Name);
            return;
        }

        if (!InstallRestorer.HasRestoreToUndo(document))
        {
            MessageBox.Show("Nothing has been restored for this install yet.", ProductText.Name);
            return;
        }

        if (MessageBox.Show("Put back the files as they were before your last restore for this install?", ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;
        var notes = InstallRestorer.UndoRestore(document);
        MessageBox.Show(this, string.Join("\r\n", notes.Take(30)), ProductText.Name);
        ShowSelected();
    }

    private static string JournalSummary(InstallJournalDocument document)
    {
        var counts = InstallRestorePlanner.Counts(document);
        var files = string.Join("\r\n", document.Files.Take(25).Select(file => file.Kind + " " + file.Path));
        return "Program: " + document.ProcessPath
            + "\r\nPublisher: " + (document.Publisher ?? "not signed")
            + "\r\nWhy it was watched: " + (document.Trigger ?? "not recorded")
            + "\r\nFiles changed " + counts.Changed + ", added " + counts.Added + ", deleted " + counts.Deleted
            + "\r\nFirst files recorded (paths only, not contents):\r\n" + files
            + "\r\nServices added: " + string.Join(", ", document.ServicesAdded.Select(item => item.ValueName))
            + "\r\nTasks added: " + string.Join(", ", document.TasksAdded)
            + "\r\nStartup entries added: " + string.Join(", ", document.RunEntriesAdded.Select(item => item.ValueName));
    }
}
