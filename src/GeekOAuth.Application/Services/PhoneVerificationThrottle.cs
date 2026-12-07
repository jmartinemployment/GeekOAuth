using System.Collections.Concurrent;

namespace GeekOAuth.Application.Services;

/// <summary>
/// Caps how many verification texts one account can trigger, so the phone page cannot be used to pump SMS
/// (each text costs money, and a stolen session could otherwise send them indefinitely).
/// Kept in memory, per instance: a restart resets the counts. The SMS provider enforces its own limits on top.
/// </summary>
public sealed class PhoneVerificationThrottle(TimeProvider clock)
{
    public const int MaxPerHour = 3;
    public const int MaxPerDay = 10;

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
                retryAfter = lastHour[0] + Hour - now;
                return false;
            }

            if (sends.Count >= MaxPerDay)
            {
                retryAfter = sends.Peek() + Day - now;
                return false;
            }

            sends.Enqueue(now);
            retryAfter = TimeSpan.Zero;
            return true;
        }
    }
}
