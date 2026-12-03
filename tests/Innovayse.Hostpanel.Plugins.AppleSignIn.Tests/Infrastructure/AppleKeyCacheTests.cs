using System.Security.Cryptography;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure;
using Microsoft.Extensions.Time.Testing;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Infrastructure;

/// <summary>The signing key cache: read once, refreshed on an unknown key id, never more than once a minute.</summary>
public sealed class AppleKeyCacheTests
{
    /// <summary>The clock.</summary>
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>How many times the set was read.</summary>
    private int _reads;

    /// <summary>The key ids the next read answers.</summary>
    private string[] _published = ["k1"];

    /// <summary>A known key is served from the cache without another read.</summary>
    [Fact]
    public async Task Find_ServesAKnownKeyFromTheCache()
    {
        var cache = new AppleKeyCache(_time);

        Assert.NotNull(await cache.FindAsync("k1", ReadAsync, CancellationToken.None));
        Assert.NotNull(await cache.FindAsync("k1", ReadAsync, CancellationToken.None));

        Assert.Equal(1, _reads);
    }

    /// <summary>An unknown key id is not read again within a minute, then is, so a rotated key is found.</summary>
    [Fact]
    public async Task Find_RefreshesOnAnUnknownKeyAtMostOnceAMinute()
    {
        var cache = new AppleKeyCache(_time);
        await cache.FindAsync("k1", ReadAsync, CancellationToken.None);
        _published = ["k1", "k2"];

        Assert.Null(await cache.FindAsync("k2", ReadAsync, CancellationToken.None));
        Assert.Null(await cache.FindAsync("made-up", ReadAsync, CancellationToken.None));
        Assert.Equal(1, _reads);

        _time.Advance(AppleKeyCache.MinRefreshInterval);

        Assert.NotNull(await cache.FindAsync("k2", ReadAsync, CancellationToken.None));
        Assert.Equal(2, _reads);
    }

    /// <summary>A set older than a day is read again even for a known key.</summary>
    [Fact]
    public async Task Find_ReadsAnOldSetAgain()
    {
        var cache = new AppleKeyCache(_time);
        await cache.FindAsync("k1", ReadAsync, CancellationToken.None);

        _time.Advance(AppleKeyCache.MaxAge);
        await cache.FindAsync("k1", ReadAsync, CancellationToken.None);

        Assert.Equal(2, _reads);
    }

    /// <summary>A failed read is not remembered, so the next sign-in tries again.</summary>
    [Fact]
    public async Task Find_RetriesAfterAFailedRead()
    {
        var cache = new AppleKeyCache(_time);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => cache.FindAsync("k1", _ => throw new InvalidOperationException("down"), CancellationToken.None));

        Assert.NotNull(await cache.FindAsync("k1", ReadAsync, CancellationToken.None));
    }

    /// <summary>Answers the published key ids, counting the reads.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The keys.</returns>
    private Task<IReadOnlyDictionary<string, RSAParameters>> ReadAsync(CancellationToken ct)
    {
        _reads++;
        IReadOnlyDictionary<string, RSAParameters> keys = _published.ToDictionary(id => id, _ => new RSAParameters());
        return Task.FromResult(keys);
    }
}
