using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>The words on the "Undo this install?" window. Kept in one place so the window and the tests agree.</summary>
internal static class UndoOfferText
{
    public const string UndoButton = "Undo the install";
    public const string KeepButton = "Keep it";
    public const string DetailsButton = "Show details";
    public const string Title = "Undo this install?";

    public const string CloseNote = "Closing this window does not answer. The question stays under Quarantine, in \"Waiting for your answer\", until you choose.";

    public static string Question(PendingUndoOffer offer, string program) =>
        "While a program was installing, Serve and Protect found something:\r\n\r\n"
        + string.Join("\r\n\r\n", offer.Findings)
        + (program.Length > 0 ? "\r\n\r\nProgram that was installing: " + program : "")
        + "\r\n\r\n" + UndoButton + " puts the original files back from the snapshot and removes what the install added. " + KeepButton + " leaves everything as it is.";
}

/// <summary>
/// The real question shown when something is found while a program installs. It has buttons: Undo the install,
/// Keep it, Show details. Closing it does not decide anything; the question stays in the Quarantine window.
/// </summary>
internal sealed class UndoOfferForm : Form
{
    private readonly IGuardControl _guard;
    private readonly PendingUndoOffer _offer;
    private readonly TextBox _question = new();
    private readonly TextBox _details = new();
    private readonly Label _status = new();
    private readonly Button _undo = Theme.Primary(UndoOfferText.UndoButton);
    private readonly Button _keep = Theme.Secondary(UndoOfferText.KeepButton);
    private readonly Button _show = Theme.Secondary(UndoOfferText.DetailsButton);
    private readonly Button _openLater = Theme.Secondary("Decide later");
    private readonly Button _inspect = Theme.Secondary(AlertForm.InspectText);

    public string JournalId => _offer.JournalId;

    public UndoOfferForm(IGuardControl guard, PendingUndoOffer offer)
    {
        _guard = guard;
        _offer = offer;
        Theme.Style(this);
        Text = ProductText.Name + " — " + UndoOfferText.Title;
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = true;
        TopMost = true;
        ClientSize = new Size(680, 460);
        MinimumSize = new Size(560, 380);

        var heading = Theme.Heading(UndoOfferText.Title);
        heading.Dock = DockStyle.Top;
        heading.Padding = new Padding(12, 12, 12, 4);

        ConfigureBox(_question);
        _question.Dock = DockStyle.Fill;
        var program = InstallUndoRunner.FindJournal(offer.JournalId)?.ProcessPath ?? "";
        _question.Text = UndoOfferText.Question(offer, program);

        ConfigureBox(_details);
        _details.Dock = DockStyle.Bottom;
        _details.Height = 170;
        _details.Visible = false;

        _status.Dock = DockStyle.Bottom;
        _status.AutoSize = false;
        _status.Height = 52;
        _status.Padding = new Padding(12, 4, 12, 0);
        _status.ForeColor = Theme.Muted;
        _status.Text = UndoOfferText.CloseNote;

        _undo.Click += (_, _) => Answer(QuarantineActions.UndoInstall);
        _keep.Click += (_, _) => Answer(QuarantineActions.KeepInstall);
        _show.Click += (_, _) => ToggleDetails();
        _openLater.Text = "Open Quarantine";
        _openLater.Click += (_, _) => QuarantineForm.ShowFor(null, _guard, "undo:" + _offer.JournalId);
        _inspect.Click += (_, _) => ExaminationForm.Open(this, _guard, new InspectRequest("undo:" + _offer.JournalId, null, null, null, _offer.JournalId));

        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(12, 0, 12, 0) };
        body.Controls.Add(_question);
        body.Controls.Add(_details);
        Controls.Add(body);
        Controls.Add(heading);
        Controls.Add(_status);
        Controls.Add(Theme.ButtonRow(_undo, _keep, _show, _inspect, _openLater));
        AcceptButton = null;
        CancelButton = null;
        ActiveControl = _keep;
    }

    private static void ConfigureBox(TextBox box)
    {
        box.Multiline = true;
        box.ReadOnly = true;
        box.ScrollBars = ScrollBars.Vertical;
        box.BackColor = Theme.Card;
        box.ForeColor = Theme.Text;
        box.BorderStyle = BorderStyle.None;
        box.TabStop = false;
    }

    private void ToggleDetails()
    {
        if (_details.Visible)
        {
            _details.Visible = false;
            _show.Text = UndoOfferText.DetailsButton;
            return;
        }

        _details.Text = DetailsText();
        _details.Visible = true;
        _show.Text = "Hide details";
    }

    private string DetailsText()
    {
        var document = InstallUndoRunner.FindJournal(_offer.JournalId);
        if (document is null)
            return "The record of this install could not be read here. First seen " + _offer.FirstAt.ToString("yyyy-MM-dd HH:mm:ss") + ", last " + _offer.LastAt.ToString("HH:mm:ss") + ".";
        var counts = InstallRestorePlanner.Counts(document);
        var files = string.Join("\r\n", document.Files.Take(15).Select(file => file.Kind + " " + file.Path));
        return "Program: " + document.ProcessPath
            + "\r\nPublisher: " + (document.Publisher ?? "not signed")
            + "\r\nWhy it was watched: " + (document.Trigger ?? "not recorded")
            + "\r\nStarted: " + document.StartedAt.ToString("yyyy-MM-dd HH:mm:ss")
            + "\r\nFiles changed " + counts.Changed + ", added " + counts.Added + ", deleted " + counts.Deleted
            + "\r\nFirst files (names only):\r\n" + files;
    }

    private async void Answer(string action)
    {
        if (action == QuarantineActions.UndoInstall)
        {
            var confirm = MessageBox.Show(this,
                "Undo this install?\r\n\r\nThe original files are put back from the snapshot taken when it started, and files, startup entries, services and tasks it added are removed. Every file that is overwritten or deleted is saved first.",
                ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes)
                return;
        }

        SetBusy(true, action == QuarantineActions.UndoInstall ? "Undoing the install…" : "Saving your answer…");
        try
        {
            var reply = await Task.Run(() => _guard.UndoAnswer(_offer.JournalId, action));
            var result = reply.Results.FirstOrDefault();
            var ok = result?.Ok == true;
            MessageBox.Show(this, result?.Message ?? "Done.", ProductText.Name, MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            if (ok)
            {
                DialogResult = DialogResult.OK;
                Close();
                return;
            }
        }
        catch (Exception ex)
        {
            Log.Error("The install answer failed. " + ex.Message);
            MessageBox.Show(this, "That did not work: " + ex.Message + "\r\n\r\nThe question is still waiting under Quarantine.", ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        SetBusy(false, UndoOfferText.CloseNote);
    }

    private void SetBusy(bool busy, string text)
    {
        _undo.Enabled = !busy;
        _keep.Enabled = !busy;
        _status.Text = text;
        UseWaitCursor = busy;
    }
}
