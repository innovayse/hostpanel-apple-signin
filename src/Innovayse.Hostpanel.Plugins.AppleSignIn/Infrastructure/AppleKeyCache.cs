using System.Security.Cryptography;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure;

/// <summary>
/// Keeps Apple's id_token signing keys between sign-ins. The set is read when the cache is empty or older than
/// <see cref="MaxAge"/>, and again when a token names a key id the cache does not know (Apple rotates keys), but never
/// more than once per <see cref="MinRefreshInterval"/>, so tokens with made-up key ids cannot make the plugin hammer
/// Apple. One read runs at a time.
/// </summary>
internal sealed class AppleKeyCache
{
    /// <summary>How long a key set is used before it is read again.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);

    /// <summary>The shortest time between two reads of the key set.</summary>
    public static readonly TimeSpan MinRefreshInterval = TimeSpan.FromMinutes(1);

    /// <summary>Lets one read run at a time.</summary>
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>The clock the ages are measured on.</summary>
    private readonly TimeProvider _time;

    /// <summary>The keys by key id.</summary>
    private IReadOnlyDictionary<string, RSAParameters> _keys = new Dictionary<string, RSAParameters>();

    /// <summary>When the keys were last read, or <see langword="null"/> before the first read.</summary>
    private DateTimeOffset? _readAt;

    /// <summary>Initializes a new instance of the <see cref="AppleKeyCache"/> class.</summary>
    /// <param name="time">The clock the ages are measured on.</param>
    public AppleKeyCache(TimeProvider time)
    {
        _time = time;
    }

    /// <summary>Finds a key, reading the set when the rules above allow it.</summary>
    /// <param name="keyId">The key id.</param>
    /// <param name="read">Reads the key set from Apple.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The key, or <see langword="null"/> when Apple publishes none with that id.</returns>
    public async Task<RSAParameters?> FindAsync(
        string keyId,
        Func<CancellationToken, Task<IReadOnlyDictionary<string, RSAParameters>>> read,
        CancellationToken ct)
    {
        if (Lookup(keyId, out var cached))
        {
            return cached;
        }

        if (!MayRead())
        {
            return null;
        }

        await _gate.WaitAsync(ct);
        try
        {
            // Another sign-in may have read the set while this one waited.
            if (Lookup(keyId, out cached))
            {
                return cached;
            }

            if (!MayRead())
            {
                return null;
            }

            // The time is recorded only after a successful read, so a failed read is retried by the next sign-in.
            var keys = await read(ct);
            _keys = keys;
            _readAt = _time.GetUtcNow();
            return keys.TryGetValue(keyId, out var key) ? key : null;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Looks a key up in a set that is not too old.</summary>
    /// <param name="keyId">The key id.</param>
    /// <param name="key">The key, when found.</param>
    /// <returns><see langword="true"/> when a fresh set holds the key.</returns>
    private bool Lookup(string keyId, out RSAParameters key)
    {
        key = default;
        return _readAt is { } readAt
            && _time.GetUtcNow() - readAt < MaxAge
            && _keys.TryGetValue(keyId, out key);
    }

    /// <summary>Tells whether the set may be read now.</summary>
    /// <returns><see langword="true"/> before the first read and once <see cref="MinRefreshInterval"/> has passed.</returns>
    private bool MayRead()
    {
        return _readAt is not { } readAt || _time.GetUtcNow() - readAt >= MinRefreshInterval;
    }
}
