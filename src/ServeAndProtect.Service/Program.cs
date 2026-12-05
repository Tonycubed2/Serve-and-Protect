namespace ServeAndProtect.ServiceHostExe;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args) => ServeAndProtect.ServiceEntry.Run(args);
}
