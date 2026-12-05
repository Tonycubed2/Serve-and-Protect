using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class ScheduledTasksForm : Form
{
    private readonly ListView _list = new();
    private readonly Label _status = new();
    private List<ScheduledTaskInfo> _tasks = new();

    public ScheduledTasksForm()
    {
        Theme.Style(this);
        Text = "Scheduled tasks";
        ClientSize = new Size(900, 560);
        var intro = Theme.Body("This list is what Task Scheduler reported. Serve and Protect sees a new task only after it has been created, then can disable or delete it if you block it.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(860, 40);
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.Location = new Point(16, 56);
        _list.Size = new Size(860, 400);
        _list.BackColor = Theme.Card;
        _list.ForeColor = Theme.Text;
        _list.Columns.Add("Task", 280);
        _list.Columns.Add("State", 80);
        _list.Columns.Add("Note", 180);
        _list.Columns.Add("Runs", 300);
        _status.Location = new Point(16, 464);
        _status.Size = new Size(860, 24);
        _status.ForeColor = Theme.Muted;
        var refresh = Theme.Secondary("Refresh");
        var ask = Theme.Secondary("Ask AI about the selected task");
        refresh.Location = new Point(16, 500);
        ask.Location = new Point(140, 500);
        refresh.Click += (_, _) => LoadTasks();
        ask.Click += (_, _) => AskSelected();
        Controls.Add(intro);
        Controls.Add(_list);
        Controls.Add(_status);
        Controls.Add(refresh);
        Controls.Add(ask);
        Shown += (_, _) => LoadTasks();
    }

    private void LoadTasks()
    {
        try
        {
            _tasks = ScheduledTaskQuery.Read().ToList();
            _list.Items.Clear();
            foreach (var task in _tasks.OrderBy(task => task.Name, StringComparer.OrdinalIgnoreCase))
            {
                var suspicion = ScheduledTaskGuard.Classify(task);
                var item = new ListViewItem(task.Name);
                item.SubItems.Add(task.Enabled ? "Enabled" : "Disabled");
                item.SubItems.Add(suspicion == ScheduledTaskSuspicion.None ? "" : ScheduledTaskGuard.Explain(suspicion));
                item.SubItems.Add(task.Action ?? "");
                item.Tag = task;
                _list.Items.Add(item);
            }

            _status.Text = _tasks.Count + " tasks.";
        }
        catch (Exception ex)
        {
            _status.Text = ex.Message;
        }
    }

    private void AskSelected()
    {
        if (_list.SelectedItems.Count == 0 || _list.SelectedItems[0].Tag is not ScheduledTaskInfo task)
        {
            _status.Text = "Select a task first.";
            return;
        }

        var details = "Task: " + task.Name
            + "\r\nRuns: " + (task.Action ?? "not recorded")
            + "\r\nAuthor: " + (task.Author ?? "not recorded")
            + "\r\nState: " + (task.Enabled ? "Enabled" : "Disabled")
            + "\r\n" + ScheduledTaskGuard.Explain(ScheduledTaskGuard.Classify(task));
        AiAskBar.ShowDialog(this, "Scheduled task", details);
    }
}
