using System.Globalization;

namespace ServeAndProtect.Core;

/// <summary>How often the service looks for a newer release.</summary>
public enum UpdateScheduleMode
{
    Interval,
    Daily,
    Weekly,
}

/// <summary>User-chosen automatic update schedule, stored in settings.ini so the elevated service follows it.</summary>
public sealed class UpdateSchedule
{
    public const int DefaultIntervalMinutes = 60;
    public const int MinIntervalMinutes = 15;
    public const int MaxIntervalMinutes = 7 * 24 * 60;
    public static readonly int[] IntervalPresets = [15, 30, 60, 120, 360, 720];
    public static readonly TimeSpan DefaultClockTime = new(3, 0, 0);

    public bool AutoUpdate { get; set; } = true;
    public UpdateScheduleMode Mode { get; set; } = UpdateScheduleMode.Interval;
    public int IntervalMinutes { get; set; } = DefaultIntervalMinutes;
    public TimeSpan DailyTime { get; set; } = DefaultClockTime;
    public TimeSpan WeeklyTime { get; set; } = DefaultClockTime;
    public List<DayOfWeek> WeeklyDays { get; set; } = [DayOfWeek.Sunday];

    public TimeSpan Interval => TimeSpan.FromMinutes(ClampInterval(IntervalMinutes));

    public static int ClampInterval(int minutes) =>
        Math.Clamp(minutes <= 0 ? DefaultIntervalMinutes : minutes, MinIntervalMinutes, MaxIntervalMinutes);

    public static UpdateSchedule FromSetup(SetupIni ini) => new()
    {
        AutoUpdate = ini.AutoUpdate,
        Mode = ParseMode(ini.UpdateScheduleMode),
        IntervalMinutes = ClampInterval(ini.UpdateIntervalMinutes),
        DailyTime = ParseTime(ini.UpdateDailyTime, DefaultClockTime),
        WeeklyTime = ParseTime(ini.UpdateWeeklyTime, DefaultClockTime),
        WeeklyDays = ParseDays(ini.UpdateWeeklyDays),
    };

    public void ApplyTo(SetupIni ini)
    {
        ini.AutoUpdate = AutoUpdate;
        ini.UpdateScheduleMode = FormatMode(Mode);
        ini.UpdateIntervalMinutes = ClampInterval(IntervalMinutes);
        ini.UpdateDailyTime = FormatTime(DailyTime);
        ini.UpdateWeeklyTime = FormatTime(WeeklyTime);
        ini.UpdateWeeklyDays = FormatDays(WeeklyDays);
    }

    public static UpdateScheduleMode ParseMode(string? text)
    {
        if (string.Equals(text, "daily", StringComparison.OrdinalIgnoreCase))
            return UpdateScheduleMode.Daily;
        if (string.Equals(text, "weekly", StringComparison.OrdinalIgnoreCase))
            return UpdateScheduleMode.Weekly;
        return UpdateScheduleMode.Interval;
    }

    public static string FormatMode(UpdateScheduleMode mode) => mode switch
    {
        UpdateScheduleMode.Daily => "daily",
        UpdateScheduleMode.Weekly => "weekly",
        _ => "interval",
    };

    public static TimeSpan ParseTime(string? text, TimeSpan fallback)
    {
        if (string.IsNullOrWhiteSpace(text))
            return fallback;
        if (TimeSpan.TryParseExact(text.Trim(), @"hh\:mm", CultureInfo.InvariantCulture, out var parsed)
            || TimeSpan.TryParseExact(text.Trim(), @"h\:mm", CultureInfo.InvariantCulture, out parsed)
            || TimeSpan.TryParse(text.Trim(), CultureInfo.InvariantCulture, out parsed))
        {
            if (parsed >= TimeSpan.Zero && parsed < TimeSpan.FromDays(1))
                return new TimeSpan(parsed.Hours, parsed.Minutes, 0);
        }

        return fallback;
    }

    public static string FormatTime(TimeSpan time) =>
        new TimeSpan(Math.Clamp(time.Hours, 0, 23), Math.Clamp(time.Minutes, 0, 59), 0).ToString(@"hh\:mm", CultureInfo.InvariantCulture);

    public static List<DayOfWeek> ParseDays(string? text)
    {
        var days = new List<DayOfWeek>();
        if (!string.IsNullOrWhiteSpace(text))
        {
            foreach (var part in text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (Enum.TryParse<DayOfWeek>(part.Trim(), ignoreCase: true, out var named) && !days.Contains(named))
                    days.Add(named);
                else if (int.TryParse(part.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var number)
                    && number is >= 0 and <= 6)
                {
                    var day = (DayOfWeek)number;
                    if (!days.Contains(day))
                        days.Add(day);
                }
            }
        }

        if (days.Count == 0)
            days.Add(DayOfWeek.Sunday);
        days.Sort();
        return days;
    }

    public static string FormatDays(IEnumerable<DayOfWeek>? days)
    {
        var list = (days ?? []).Distinct().OrderBy(day => day).ToList();
        if (list.Count == 0)
            list.Add(DayOfWeek.Sunday);
        return string.Join(",", list.Select(day => day.ToString()));
    }

    /// <summary>When the next automatic check should run. Null when automatic updates are off.</summary>
    public DateTimeOffset? NextCheck(DateTimeOffset? lastCheck, DateTimeOffset now)
    {
        if (!AutoUpdate)
            return null;
        if (lastCheck is null || lastCheck.Value > now.AddMinutes(5))
            return now;
        return Mode switch
        {
            UpdateScheduleMode.Daily => NextDailySlot(lastCheck.Value),
            UpdateScheduleMode.Weekly => NextWeeklySlot(lastCheck.Value),
            _ => lastCheck.Value + Interval,
        };
    }

    public bool IsDue(DateTimeOffset? lastCheck, DateTimeOffset now)
    {
        var next = NextCheck(lastCheck, now);
        return next is DateTimeOffset when && when <= now;
    }

    public string Describe()
    {
        if (!AutoUpdate)
            return "Automatic updates are off.";
        return Mode switch
        {
            UpdateScheduleMode.Daily => "Every day at " + FormatTime(DailyTime) + ".",
            UpdateScheduleMode.Weekly => "Every " + FormatDays(WeeklyDays).Replace(",", ", ") + " at " + FormatTime(WeeklyTime) + ".",
            _ => IntervalMinutes % 60 == 0 && IntervalMinutes >= 60
                ? "Every " + (IntervalMinutes / 60) + (IntervalMinutes == 60 ? " hour." : " hours.")
                : "Every " + ClampInterval(IntervalMinutes) + " minutes.",
        };
    }

    private DateTimeOffset NextDailySlot(DateTimeOffset lastCheck)
    {
        var local = lastCheck.ToLocalTime();
        var slot = AtLocalTime(local, DailyTime);
        return slot > lastCheck ? slot : slot.AddDays(1);
    }

    private DateTimeOffset NextWeeklySlot(DateTimeOffset lastCheck)
    {
        var days = WeeklyDays.Count == 0 ? new List<DayOfWeek> { DayOfWeek.Sunday } : WeeklyDays;
        var local = lastCheck.ToLocalTime();
        for (var offset = 0; offset <= 7; offset++)
        {
            var day = local.Date.AddDays(offset);
            if (!days.Contains(day.DayOfWeek))
                continue;
            var slot = AtLocalTime(new DateTimeOffset(day, local.Offset), WeeklyTime);
            if (slot > lastCheck)
                return slot;
        }

        return lastCheck.AddDays(7);
    }

    private static DateTimeOffset AtLocalTime(DateTimeOffset local, TimeSpan time)
    {
        var clock = ParseTime(FormatTime(time), DefaultClockTime);
        return new DateTimeOffset(local.Year, local.Month, local.Day, clock.Hours, clock.Minutes, 0, local.Offset);
    }
}

/// <summary>Records when this PC last installed a new Serve and Protect version.</summary>
public static class UpdateHistory
{
    public static UpdateStatus RecordRunningVersion(UpdateStatus status, string currentVersion, DateTimeOffset now)
    {
        status.CurrentVersion = currentVersion ?? "";
        if (string.IsNullOrWhiteSpace(currentVersion))
            return status;
        if (string.IsNullOrWhiteSpace(status.LastUpdatedVersion)
            || !status.LastUpdatedVersion.Equals(currentVersion, StringComparison.OrdinalIgnoreCase)
            || status.LastUpdated is null)
        {
            status.LastUpdated = now;
            status.LastUpdatedVersion = currentVersion;
        }

        return status;
    }

    public static string FormatTimestamp(DateTimeOffset? when) =>
        when is DateTimeOffset value ? value.ToLocalTime().ToString("g", CultureInfo.CurrentCulture) : "never";
}
