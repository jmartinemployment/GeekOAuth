using System.Reflection;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>Stands in for an interface whose calls are the thing being checked, and answers each with the value given for it.</summary>
public class CallRecorder : DispatchProxy
{
    private readonly Dictionary<string, object?> _answers = [];

    public List<string> Calls { get; } = [];

    public static (T Instance, CallRecorder Recorder) For<T>() where T : class
    {
        var instance = DispatchProxy.Create<T, CallRecorder>();
        return (instance, (CallRecorder)(object)instance);
    }

    public CallRecorder Answering(string method, object? value)
    {
        _answers[method] = value;
        return this;
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var name = targetMethod!.Name;
        Calls.Add($"{name}({string.Join(", ", (args ?? []).Where(a => a is not CancellationToken).Select(a => a ?? "null"))})");
        if (_answers.TryGetValue(name, out var answer)) return answer;
        if (targetMethod.ReturnType == typeof(void)) return null;
        if (targetMethod.ReturnType == typeof(Task)) return Task.CompletedTask;
        throw new NotSupportedException($"No answer was given for {name}.");
    }
}
