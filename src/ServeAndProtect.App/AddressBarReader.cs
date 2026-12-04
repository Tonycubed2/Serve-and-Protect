using System.Reflection;

namespace ServeAndProtect;

/// <summary>
/// Best-effort read of a browser address bar through UI Automation.
/// This does not read page text or form fields. If the address cannot be read, the caller is told.
/// </summary>
internal static class AddressBarReader
{
    public static string? TryRead(IntPtr window)
    {
        try
        {
            var client = Assembly.LoadFrom(@"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\UIAutomationClient.dll");
            var types = Assembly.LoadFrom(@"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\UIAutomationTypes.dll");
            var elementType = client.GetType("System.Windows.Automation.AutomationElement");
            var valuePatternType = client.GetType("System.Windows.Automation.ValuePattern");
            if (elementType is null || valuePatternType is null)
                return null;

            var root = elementType.GetMethod("FromHandle", new[] { typeof(IntPtr) })?.Invoke(null, new object[] { window });
            if (root is null)
                return null;

            var treeScope = Enum.Parse(types.GetType("System.Windows.Automation.TreeScope")!, "Descendants");
            var edit = types.GetType("System.Windows.Automation.ControlType")!.GetField("Edit")!.GetValue(null);
            var controlTypeProperty = elementType.GetField("ControlTypeProperty")!.GetValue(null);
            var condition = Activator.CreateInstance(client.GetType("System.Windows.Automation.PropertyCondition")!, controlTypeProperty, edit);
            var findAll = elementType.GetMethods().First(method => method.Name == "FindAll" && method.GetParameters().Length == 2);
            var all = findAll.Invoke(root, new[] { treeScope, condition });
            if (all is null)
                return null;

            var count = (int)all.GetType().GetProperty("Count")!.GetValue(all)!;
            var item = all.GetType().GetProperty("Item");
            var patternId = valuePatternType.GetField("Pattern")!.GetValue(null);
            var getPattern = elementType.GetMethod("GetCurrentPattern");
            for (var index = 0; index < count; index++)
            {
                var element = item!.GetValue(all, new object[] { index });
                if (element is null)
                    continue;

                var current = elementType.GetProperty("Current")!.GetValue(element);
                var name = current?.GetType().GetProperty("Name")?.GetValue(current) as string ?? "";
                if (!name.Contains("address", StringComparison.OrdinalIgnoreCase)
                    && !name.Contains("url", StringComparison.OrdinalIgnoreCase)
                    && !name.Contains("search", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var pattern = getPattern!.Invoke(element, new[] { patternId });
                if (pattern is null)
                    continue;

                var patternCurrent = pattern.GetType().GetProperty("Current")!.GetValue(pattern);
                var value = patternCurrent?.GetType().GetProperty("Value")?.GetValue(patternCurrent) as string;
                if (!string.IsNullOrWhiteSpace(value) && value.Contains("://", StringComparison.Ordinal))
                    return value.Trim();
            }
        }
        catch (Exception ex)
        {
            Log.Info("Address bar was not readable. " + ex.Message);
        }

        return null;
    }
}
