using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class UserExitMarker
{
    public static bool Present() => File.Exists(AppPaths.UserExitedMarker);

    public static void Write()
    {
        AppPaths.Ensure();
        File.WriteAllText(AppPaths.UserExitedMarker, DateTimeOffset.Now.ToString("o"));
    }

    public static void Clear()
    {
        try
        {
            if (File.Exists(AppPaths.UserExitedMarker))
                File.Delete(AppPaths.UserExitedMarker);
        }
        catch (Exception ex)
        {
            Log.Error("The user-exited marker could not be cleared. " + ex.Message);
        }
    }
}
