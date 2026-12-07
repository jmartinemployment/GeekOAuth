using System.Collections.Concurrent;

namespace GeekOAuth.Application.Services;

/// <summary>
/// Caps how many two-factor codes one account can have emailed, so the "email me a code" buttons cannot be used to flood
/// an inbox. Per account only: the pages' own rate limit already caps each client address. In memory, per instance.
/// </summary>
public sealed class EmailCodeThrottle(TimeProvider clock)
{
    public const int MaxPerHour = 5;
    public const int MaxPerDay = 20;

    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);
    private static readonly TimeSpan Day = TimeSpan.FromHours(24);

    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _sends = new();

    /// <summary>Records a send and returns true, or returns false with how long until another is allowed.</summary>
    public bool TryAcquire(string userId, out TimeSpan retryAfter)
    {
        var now = clock.GetUtcNow();
        var sends = _sends.GetOrAdd(userId, _ => new Queue<DateTimeOffset>());

        lock (sends)
        {
            while (sends.Count > 0 && now - sends.Peek() >= Day)
                sends.Dequeue();

            var lastHour = sends.Where(sentAt => now - sentAt < Hour).ToList();
            if (lastHour.Count >= MaxPerHour)
            {
                retryAfter = lastHour[lastHour.Count - MaxPerHour] + Hour - now;
                return false;
            }

            if (sends.Count >= MaxPerDay)
            {
                retryAfter = sends.ElementAt(sends.Count - MaxPerDay) + Day - now;
                return false;
            }

            sends.Enqueue(now);
            retryAfter = TimeSpan.Zero;
            return true;
        }
    }
}
