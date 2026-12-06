namespace ServeAndProtect;

/// <summary>
/// Swallows keyboard input while a block decision is active. The hook does not read,
/// store, or forward the key. It is not a keylogger.
/// The hook callback is static so the GC cannot collect it while Windows still holds it.
/// </summary>
internal sealed class InputSwallowGate : IDisposable
{
    private static readonly NativeMethods.HookProc HookCallback = OnHook;
    private static Func<bool>? ShouldBlock;
    private static IntPtr HookHandle;

    public void Install(Func<bool> shouldBlock)
    {
        ShouldBlock = shouldBlock;
        if (HookHandle != IntPtr.Zero)
            return;

        var module = NativeMethods.GetModuleHandle(null);
        HookHandle = NativeMethods.SetWindowsHookEx(NativeMethods.WhKeyboardLl, HookCallback, module, 0);
        if (HookHandle == IntPtr.Zero)
            Log.Error("The keyboard block hook did not install. The browser extension can still stop a password submit. Win32 error " + System.Runtime.InteropServices.Marshal.GetLastWin32Error());
        else
            Log.Info("Keyboard block hook installed. Keys are discarded only while a block is active, and they are not recorded.");
    }

    private static IntPtr OnHook(int code, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (code >= 0 && ShouldBlock?.Invoke() == true)
                return (IntPtr)1;
        }
        catch (Exception ex)
        {
            Log.Error("Keyboard hook callback failed. " + ex.Message);
        }

        return NativeMethods.CallNextHookEx(IntPtr.Zero, code, wParam, lParam);
    }

    public void Dispose()
    {
        ShouldBlock = null;
        if (HookHandle != IntPtr.Zero)
        {
            NativeMethods.UnhookWindowsHookEx(HookHandle);
            HookHandle = IntPtr.Zero;
        }
    }
}
