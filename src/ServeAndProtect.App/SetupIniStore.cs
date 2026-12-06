using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class SetupIniStore
{
    public static string FilePath => Path.Combine(AppPaths.Root, "settings.ini");

    public static SetupIni Load()
    {
        AppPaths.Ensure();
        if (!File.Exists(FilePath))
            return new SetupIni();
        try
        {
            return SetupIni.FromIni(File.ReadAllText(FilePath));
        }
        catch (Exception ex)
        {
            Log.Error("settings.ini could not be read. " + ex.Message);
            return new SetupIni();
        }
    }

    public static void Save(SetupIni settings)
    {
        AppPaths.Ensure();
        File.WriteAllText(FilePath, settings.ToIni());
    }

    /// <summary>
    /// Guards, Defender pause, canaries, prompts, and the watchdog's protection path stay off until Finish has succeeded.
    /// </summary>
    public static bool ProtectionMayStart(UserConfig config)
    {
        var present = File.Exists(FilePath);
        var iniComplete = present && Load().FirstRunComplete;
        return SetupGate.ProtectionMayStart(config.FirstRunComplete, present, iniComplete);
    }

    public static void SaveAiModel(AiProvider provider, string? model)
    {
        var settings = Load();
        settings.SetAiModel(provider, model ?? "");
        Save(settings);
    }
}
