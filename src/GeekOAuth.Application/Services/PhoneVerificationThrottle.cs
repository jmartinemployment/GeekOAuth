using System.Collections.Concurrent;

namespace GeekOAuth.Application.Services;

/// <summary>
/// Caps how many verification texts can be triggered, so the phone page cannot be used to pump SMS (each text costs money,
/// and a stolen session or a batch of throwaway accounts could otherwise send them indefinitely). Three caps, all of which
/// must allow a send: per account, per client address, and for the whole server per day.
/// Kept in memory, per instance: a restart resets the counts. Twilio's Fraud Guard and Geo Permissions are the limit that
/// survives a restart, and must be on before Twilio is configured.
/// </summary>
public sealed class PhoneVerificationThrottle(TimeProvider clock)
{
    public const int MaxPerHour = 3;
    public const int MaxPerDay = 10;
    public const int MaxPerAddressPerHour = 5;
    public const int MaxPerAddressPerDay = 20;
    public const int MaxAllPerDay = 200;

    private const string Everyone = "*";

    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);
    private static readonly TimeSpan Day = TimeSpan.FromHours(24);

    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _byAccount = new();
    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _byAddress = new();
    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _all = new();
    private readonly object _gate = new();

    /// <summary>Whether a send would be allowed now, recording nothing; false with how long until one would be.</summary>
    public bool WouldAllow(string userId, string? clientAddress, out TimeSpan retryAfter)
    {
        lock (_gate)
            return Check(userId, clientAddress, clock.GetUtcNow(), out retryAfter);
    }

    /// <summary>Records a send and returns true, or returns false with how long until another is allowed.</summary>
    public bool TryAcquire(string userId, string? clientAddress, out TimeSpan retryAfter)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            if (!Check(userId, clientAddress, now, out retryAfter)) return false;

            Window(_byAccount, userId).Enqueue(now);
            Window(_byAddress, AddressKey(clientAddress)).Enqueue(now);
            Window(_all, Everyone).Enqueue(now);
            return true;
        }
    }

    private bool Check(string userId, string? clientAddress, DateTimeOffset now, out TimeSpan retryAfter)
    {
        var waits = new[]
        {
            Wait(Window(_byAccount, userId), now, MaxPerHour, MaxPerDay),
            Wait(Window(_byAddress, AddressKey(clientAddress)), now, MaxPerAddressPerHour, MaxPerAddressPerDay),
            Wait(Window(_all, Everyone), now, perHour: null, MaxAllPerDay),
        };
        retryAfter = waits.Max();
        return retryAfter == TimeSpan.Zero;
    }

    /// <summary>Zero when a send fits in both windows, else how long until it would.</summary>
    private static TimeSpan Wait(Queue<DateTimeOffset> sends, DateTimeOffset now, int? perHour, int perDay)
    {
        while (sends.Count > 0 && now - sends.Peek() >= Day)
            sends.Dequeue();

        var wait = TimeSpan.Zero;
        if (perHour is { } hourly)
        {
            var lastHour = sends.Where(sentAt => now - sentAt < Hour).ToList();
            if (lastHour.Count >= hourly) wait = lastHour[lastHour.Count - hourly] + Hour - now;
        }

        if (sends.Count >= perDay)
        {
            var dayWait = sends.ElementAt(sends.Count - perDay) + Day - now;
            if (dayWait > wait) wait = dayWait;
        }

        return wait;
    }

    private static Queue<DateTimeOffset> Window(ConcurrentDictionary<string, Queue<DateTimeOffset>> windows, string key) =>
        windows.GetOrAdd(key, _ => new Queue<DateTimeOffset>());

    /// <summary>Requests with no known address share one bucket, so a missing address is never a way around the cap.</summary>
    private static string AddressKey(string? clientAddress) => string.IsNullOrWhiteSpace(clientAddress) ? "unknown" : clientAddress;
}
