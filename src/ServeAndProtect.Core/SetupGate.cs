namespace ServeAndProtect.Core;

/// <summary>
/// Protection starts only after setup Finish has succeeded.
/// A stale FirstRunComplete flag in config.json cannot start guards when settings.ini still says setup is unfinished.
/// </summary>
public static class SetupGate
{
    /// <param name="configComplete">UserConfig.FirstRunComplete, written only after Finish succeeds.</param>
    /// <param name="iniFilePresent">True when settings.ini exists on disk.</param>
    /// <param name="iniComplete">FirstRunComplete from settings.ini (ignored when the file is absent).</param>
    public static bool ProtectionMayStart(bool configComplete, bool iniFilePresent, bool iniComplete)
    {
        if (!configComplete)
            return false;
        if (iniFilePresent && !iniComplete)
            return false;
        return true;
    }
}
