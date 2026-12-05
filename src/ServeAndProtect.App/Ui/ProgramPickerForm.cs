using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class ProgramPickerForm : Form
{
    private readonly ListView _list = new();
    private readonly TextBox _search = new();
    private readonly Label _status = new();
    private readonly Button _add;
    private List<InstalledProgram> _programs = new();
    private readonly HashSet<string> _checked = new(StringComparer.OrdinalIgnoreCase);
    private bool _filling;

    public event EventHandler? SelectionChanged;

    internal ProgramPickerForm(IEnumerable<string> alreadyChecked, bool embedded = false)
    {
        if (embedded)
        {
            TopLevel = false;
            FormBorderStyle = FormBorderStyle.None;
        }

        Theme.Style(this);
        Text = "Programs that pause Defender";
        ClientSize = new Size(860, 560);
        foreach (var path in alreadyChecked)
            _checked.Add(WinPath.Normalize(path));

        var intro = Theme.Body("Check a program to pause Microsoft Defender real-time protection only while that program's executable is running. Nothing is checked for you. A mod tool or installer stays protected unless you check that program too.");
        intro.Dock = DockStyle.Top;
        intro.Height = 52;
        _search.PlaceholderText = "Search";
        _search.Dock = DockStyle.Top;
        _search.TextChanged += (_, _) => Fill();
        _list.CheckBoxes = true;
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.Dock = DockStyle.Fill;
        _list.BackColor = Theme.Card;
        _list.ForeColor = Theme.Text;
        _list.Columns.Add("Program", 240);
        _list.Columns.Add("Publisher", 180);
        _list.Columns.Add("Executable", 380);
        _list.ItemCheck += OnItemCheck;

        var footer = new Panel { Dock = DockStyle.Bottom, Height = 44, BackColor = Theme.Background };
        _add = Theme.Secondary("Add a program...");
        _add.Location = new Point(0, 6);
        _add.Click += (_, _) => AddProgram();
        _status.Location = new Point(170, 10);
        _status.Size = new Size(680, 28);
        _status.ForeColor = Theme.Muted;
        footer.Controls.Add(_add);
        footer.Controls.Add(_status);

        if (!embedded)
        {
            var save = Theme.Primary("Save");
            save.Dock = DockStyle.Bottom;
            save.Click += (_, _) =>
            {
                DialogResult = DialogResult.OK;
                Close();
            };
            Controls.Add(save);
        }

        Controls.Add(_list);
        Controls.Add(footer);
        Controls.Add(_search);
        Controls.Add(intro);
        Shown += async (_, _) => await LoadProgramsAsync();
    }

    public IReadOnlyList<string> SelectedPaths
    {
        get
        {
            var known = _programs.ToDictionaryFirst(
                program => WinPath.Normalize(program.ExecutablePath),
                program => program.ExecutablePath,
                StringComparer.OrdinalIgnoreCase);
            return _checked.Select(key => known.TryGetValue(key, out var path) ? path : key).ToList();
        }
    }

    public static IReadOnlyList<string>? Pick(IWin32Window owner, IEnumerable<string> alreadyChecked)
    {
        using var form = new ProgramPickerForm(alreadyChecked);
        return form.ShowDialog(owner) == DialogResult.OK ? form.SelectedPaths : null;
    }

    public void IncludeChecked(IEnumerable<string> paths)
    {
        foreach (var path in paths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || ProgramExeResolver.IsIgnoredExecutable(path))
                continue;
            var key = WinPath.Normalize(path);
            _checked.Add(key);
            if (!_programs.Any(program => WinPath.SamePath(program.ExecutablePath, path)))
                _programs.Add(new InstalledProgram(Path.GetFileNameWithoutExtension(path), null, path));
        }

        Fill();
    }

    private async Task LoadProgramsAsync()
    {
        _status.Text = "Reading installed programs from Windows...";
        try
        {
            _programs = await Task.Run(InstalledProgramQuery.Load);
            var already = _checked.ToList();
            foreach (var path in already)
            {
                if (!_programs.Any(program => WinPath.SamePath(program.ExecutablePath, path)) && File.Exists(path))
                    _programs.Add(new InstalledProgram(Path.GetFileNameWithoutExtension(path), "Added by you", path));
            }

            _programs = _programs.OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToList();
            Fill();
            _status.Text = _programs.Count + " programs with an executable path. Use Add a program to include one Windows did not list.";
        }
        catch (Exception ex)
        {
            _status.Text = "Could not read installed programs. Use Add a program to pick an .exe. " + ex.Message;
        }
    }

    private void AddProgram()
    {
        using var dialog = new OpenFileDialog
        {
            Filter = "Programs (*.exe)|*.exe|All files (*.*)|*.*",
            Title = "Add a program",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        var path = dialog.FileName;
        if (ProgramExeResolver.IsIgnoredExecutable(path))
        {
            _status.Text = "That file is an uninstaller, setup helper, or crash handler, so it was not added.";
            return;
        }

        IncludeChecked(new[] { path });
        _checked.Add(WinPath.Normalize(path));
        Fill();
        SelectionChanged?.Invoke(this, EventArgs.Empty);
        _status.Text = "Added " + path + ". " + _programs.Count + " programs with an executable path. Use Add a program to include one Windows did not list.";
    }

    private void Fill()
    {
        var filter = _search.Text.Trim();
        _filling = true;
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var program in _programs)
        {
            if (filter.Length > 0
                && !program.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
                && !program.ExecutablePath.Contains(filter, StringComparison.OrdinalIgnoreCase)
                && !(program.Publisher ?? "").Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var item = new ListViewItem(program.Name) { Tag = program, Checked = _checked.Contains(WinPath.Normalize(program.ExecutablePath)) };
            item.SubItems.Add(program.Publisher ?? "");
            item.SubItems.Add(program.ExecutablePath);
            _list.Items.Add(item);
        }

        _list.EndUpdate();
        _filling = false;
    }

    private void OnItemCheck(object? sender, ItemCheckEventArgs e)
    {
        if (_filling || _list.Items[e.Index].Tag is not InstalledProgram program)
            return;
        var key = WinPath.Normalize(program.ExecutablePath);
        if (e.NewValue == CheckState.Checked)
            _checked.Add(key);
        else
            _checked.Remove(key);
        SelectionChanged?.Invoke(this, EventArgs.Empty);
    }
}
