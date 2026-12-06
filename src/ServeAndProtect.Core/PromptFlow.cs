namespace ServeAndProtect.Core;

/// <summary>
/// The order in which a finding is settled. Each step runs only when the ones before it did not settle it:
/// 1. remembered (the user trusted the program, maybe while this question waited in line);
/// 2. a burst (the same program or item was answered a moment ago);
/// 3. AI auto-vet, when it is on and an engine is ready;
/// 4. only then a question to the person.
/// </summary>
public static class PromptFlow
{
    public enum Source
    {
        Remembered,
        Burst,
        Ai,
        User,
    }

    public static (T Choice, Source From) Settle<T>(
        bool remembered,
        T trustChoice,
        Func<(bool Found, T Choice)> reuse,
        Func<T?> vet,
        Func<T> askUser) where T : struct
    {
        if (remembered)
            return (trustChoice, Source.Remembered);
        var earlier = reuse();
        if (earlier.Found)
            return (earlier.Choice, Source.Burst);
        if (vet() is T decided)
            return (decided, Source.Ai);
        return (askUser(), Source.User);
    }
}
