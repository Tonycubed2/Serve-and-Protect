using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>The words on the missed-block window. Kept in one place so the window and the tests agree.</summary>
internal static class BlockedReviewText
{
    public const string Title = "A blocked change still needs you";
    public const string Allow = "Allow";
    public const string AllowOnce = "Allow this one time";
    public const string KeepBlocked = "Keep blocked";
    public const string OpenQuarantine = "Open Quarantine";

    public const string CloseNote = "Closing this window does not answer. It stays under Quarantine until you choose Allow, Allow this one time, or Keep blocked.";

    public static string Body(BlockedReview review)
    {
        var when = (review.LastAt == default ? review.AskedAt : review.LastAt).ToString("yyyy-MM-dd HH:mm:ss");
        return review.Outcome + "\r\nWhen: " + when
            + "\r\nWhat: " + (review.ItemName.Length > 0 ? review.ItemName : review.Title)
            + (string.IsNullOrWhiteSpace(review.Path) ? "" : "\r\nLinked program: " + review.Path)
            + "\r\n\r\n" + review.Details
            + "\r\n\r\nAllow turns it back on when that is still possible. Allow this one time does the same and remembers nothing. Keep blocked leaves it blocked and keeps it in Quarantine.";
    }
}

/// <summary>
/// Shown when a blocked change was not answered: the prompt timed out, the PC was locked, or the window was closed.
/// Closing it does not decide anything. The same item stays in Quarantine until the person chooses.
/// </summary>
internal sealed class BlockedReviewForm : Form
{
    private readonly IGuardControl _guard;
    private readonly BlockedReview _review;
    private readonly TextBox _body = new();
    private readonly Label _status = new();
    private readonly Button _allow = Theme.Primary(BlockedReviewText.Allow);
    private readonly Button _once = Theme.Secondary(BlockedReviewText.AllowOnce);
    private readonly Button _keep = Theme.Secondary(BlockedReviewText.KeepBlocked);
    private readonly Button _quarantine = Theme.Secondary(BlockedReviewText.OpenQuarantine);
    private bool _working;

    public string ReviewId => _review.Id;

    public BlockedReviewForm(IGuardControl guard, BlockedReview review)
    {
        _guard = guard;
        _review = review;
        Theme.Style(this);
        Text = ProductText.Name + " — " + BlockedReviewText.Title;
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = true;
        TopMost = true;
        ClientSize = new Size(720, 520);
        MinimumSize = new Size(560, 420);

        var heading = Theme.Heading(review.Title.Length > 0 ? review.Title : BlockedReviewText.Title);
        heading.Dock = DockStyle.Top;
        heading.Padding = new Padding(12, 12, 12, 4);

        _body.Multiline = true;
        _body.ReadOnly = true;
        _body.ScrollBars = ScrollBars.Vertical;
        _body.BackColor = Theme.Card;
        _body.ForeColor = Theme.Text;
        _body.BorderStyle = BorderStyle.None;
        _body.Dock = DockStyle.Fill;
        _body.TabStop = false;
        _body.Text = BlockedReviewText.Body(review);

        _status.Dock = DockStyle.Bottom;
        _status.AutoSize = false;
        _status.Height = 56;
        _status.Padding = new Padding(12, 4, 12, 0);
        _status.ForeColor = Theme.Muted;
        _status.Text = BlockedReviewText.CloseNote;

        _allow.Click += (_, _) => Answer(QuarantineActions.Allow);
        _once.Click += (_, _) => Answer(QuarantineActions.AllowOnce);
        _keep.Click += (_, _) => Answer(QuarantineActions.KeepBlocked);
        _quarantine.Click += (_, _) => QuarantineForm.ShowFor(this, _guard, EntryId());

        var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(12, 0, 12, 0) };
        host.Controls.Add(_body);
        Controls.Add(host);
        Controls.Add(heading);
        Controls.Add(_status);
        Controls.Add(Theme.ButtonRow(_allow, _once, _keep, _quarantine));
        AcceptButton = null;
        CancelButton = null;
        ActiveControl = _keep;
    }

    private string EntryId() =>
        string.IsNullOrWhiteSpace(_review.QuarantineId) ? "review:" + _review.Id : "q:" + _review.QuarantineId;

    private async void Answer(string action)
    {
        if (_working)
            return;
        _working = true;
        _allow.Enabled = false;
        _once.Enabled = false;
        _keep.Enabled = false;
        UseWaitCursor = true;
        try
        {
            var reply = await Task.Run(() => _guard.QuarantineAct(new[] { EntryId() }, action, null));
            var failed = reply.Results.Any(item => !item.Ok);
            var text = string.Join("\r\n\r\n", reply.Results.Select(item => item.Message));
            if (failed)
            {
                _status.Text = text.Length > 0 ? text : "That did not work.";
                _working = false;
                _allow.Enabled = true;
                _once.Enabled = true;
                _keep.Enabled = true;
                return;
            }

            DialogResult = DialogResult.OK;
            Close();
        }
        catch (Exception ex)
        {
            Log.Error("Reviewing a blocked change failed. " + ex.Message);
            _status.Text = "That did not work: " + ex.Message;
            _working = false;
            _allow.Enabled = true;
            _once.Enabled = true;
            _keep.Enabled = true;
        }
        finally
        {
            if (!IsDisposed)
                UseWaitCursor = false;
        }
    }
}
