namespace ServeAndProtect.Core;

/// <summary>
/// Protection starts only after setup Finish has written FirstRunComplete to both
/// config.json and settings.ini. A stale config flag or a missing INI cannot start the engine.
/// </summary>
public static class SetupGate
{
    /// <param name="configComplete">UserConfig.FirstRunComplete, written only after Finish succeeds.</param>
    /// <param name="iniFilePresent">True when settings.ini exists on disk.</param>
    /// <param name="iniComplete">FirstRunComplete from settings.ini (false when the file is absent).</param>
    public static bool ProtectionMayStart(bool configComplete, bool iniFilePresent, bool iniComplete)
    {
        return configComplete && iniFilePresent && iniComplete;
    }
}
