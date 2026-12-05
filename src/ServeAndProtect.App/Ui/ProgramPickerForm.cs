using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class ProgramPickerForm : Form
{
    private readonly ListView _list = new();
    private readonly TextBox _search = new();
    private readonly Label _status = new();
    private List<InstalledProgram> _programs = new();
    private readonly HashSet<string> _checked = new(StringComparer.OrdinalIgnoreCase);
    private bool _filling;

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
        _status.Dock = DockStyle.Bottom;
        _status.Height = 24;
        _status.ForeColor = Theme.Muted;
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
        Controls.Add(_status);
        Controls.Add(_search);
        Controls.Add(intro);
        Shown += async (_, _) => await LoadProgramsAsync();
    }

    public IReadOnlyList<string> SelectedPaths =>
        _programs.Where(program => _checked.Contains(WinPath.Normalize(program.ExecutablePath)))
            .Select(program => program.ExecutablePath)
            .ToList();

    public static IReadOnlyList<string>? Pick(IWin32Window owner, IEnumerable<string> alreadyChecked)
    {
        using var form = new ProgramPickerForm(alreadyChecked);
        return form.ShowDialog(owner) == DialogResult.OK ? form.SelectedPaths : null;
    }

    private async Task LoadProgramsAsync()
    {
        _status.Text = "Reading installed programs from Windows...";
        try
        {
            _programs = await Task.Run(InstalledProgramQuery.Load);
            Fill();
            _status.Text = _programs.Count + " programs with an executable path. Programs Windows did not register are not listed.";
        }
        catch (Exception ex)
        {
            _status.Text = "Could not read installed programs. " + ex.Message;
        }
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
    }
}
