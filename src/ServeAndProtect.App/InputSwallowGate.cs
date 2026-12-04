namespace ServeAndProtect;

/// <summary>
/// Swallows keyboard input while a block decision is active. The hook does not read,
/// store, or forward the key. It is not a keylogger.
/// </summary>
internal sealed class InputSwallowGate : IDisposable
{
    private readonly NativeMethods.HookProc _callback;
    private IntPtr _hook;
    private Func<bool>? _shouldBlock;

    public InputSwallowGate()
    {
        _callback = Callback;
    }

    public void Install(Func<bool> shouldBlock)
    {
        _shouldBlock = shouldBlock;
        var module = Process.GetCurrentProcess().MainModule?.ModuleName;
        var handle = NativeMethods.GetModuleHandle(module);
        _hook = NativeMethods.SetWindowsHookEx(NativeMethods.WhKeyboardLl, _callback, handle, 0);
        if (_hook == IntPtr.Zero)
            Log.Error("The keyboard block hook did not install. The browser extension can still stop a password submit. Win32 error " + System.Runtime.InteropServices.Marshal.GetLastWin32Error());
        else
            Log.Info("Keyboard block hook installed. Keys are discarded only while a block is active, and they are not recorded.");
    }

    private IntPtr Callback(int code, IntPtr wParam, IntPtr lParam)
    {
        if (code >= 0 && _shouldBlock?.Invoke() == true)
            return (IntPtr)1;

        return NativeMethods.CallNextHookEx(_hook, code, wParam, lParam);
    }

    public void Dispose()
    {
        if (_hook != IntPtr.Zero)
        {
            NativeMethods.UnhookWindowsHookEx(_hook);
            _hook = IntPtr.Zero;
        }
    }
}
