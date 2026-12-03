using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Dtos;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure;

/// <summary>
/// Calls Apple's token endpoint and reads its key set. Every call goes only to the configured Apple endpoint, is bounded
/// in time and size through <see cref="PluginHttp"/>, and fails with an <see cref="AppleSignInException"/> whose message
/// holds no secret, code, token or response body.
/// </summary>
internal sealed class AppleIdApiClient : IAppleIdApi
{
    /// <summary>The grant type of the code exchange.</summary>
    private const string AuthorizationCodeGrant = "authorization_code";

    /// <summary>Apple's error for a code that is invalid, expired, already used or issued to another client.</summary>
    private const string InvalidGrant = "invalid_grant";

    /// <summary>Apple's error for a client secret or client id it does not accept.</summary>
    private const string InvalidClient = "invalid_client";

    /// <summary>The only key type accepted.</summary>
    private const string RsaKeyType = "RSA";

    /// <summary>The only key use accepted, when a key states one.</summary>
    private const string SignatureUse = "sig";

    /// <summary>The most keys taken from one key set; Apple publishes a handful.</summary>
    private const int MaxKeys = 20;

    /// <summary>The smallest RSA modulus accepted, in bytes (2048 bits).</summary>
    private const int MinModulusBytes = 256;

    /// <summary>The largest RSA modulus accepted, in bytes (8192 bits).</summary>
    private const int MaxModulusBytes = 1024;

    /// <summary>The largest RSA exponent accepted, in bytes.</summary>
    private const int MaxExponentBytes = 8;

    /// <summary>HTTP client every call is sent on.</summary>
    private readonly HttpClient _http;

    /// <summary>The SDK helper every call is sent and read through.</summary>
    private readonly PluginHttp _pluginHttp;

    /// <summary>Apple's endpoints.</summary>
    private readonly AppleEndpoints _endpoints;

    /// <summary>The signing keys kept between sign-ins.</summary>
    private readonly AppleKeyCache _keys;

    /// <summary>Initializes a new instance of the <see cref="AppleIdApiClient"/> class.</summary>
    /// <param name="http">HTTP client every call is sent on.</param>
    /// <param name="pluginHttp">The SDK helper every call is sent and read through.</param>
    /// <param name="endpoints">Apple's endpoints.</param>
    /// <param name="time">The clock the key cache runs on.</param>
    public AppleIdApiClient(HttpClient http, PluginHttp pluginHttp, AppleEndpoints endpoints, TimeProvider time)
    {
        _http = http;
        _pluginHttp = pluginHttp;
        _endpoints = endpoints;
        _keys = new AppleKeyCache(time);
    }

    /// <inheritdoc/>
    public async Task<string> ExchangeCodeAsync(
        string servicesId, string clientSecret, string code, Uri redirectUri, CancellationToken ct)
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("client_id", servicesId),
            new("client_secret", clientSecret),
            new("code", code),
            new("grant_type", AuthorizationCodeGrant),
            new("redirect_uri", redirectUri.AbsoluteUri),
        };

        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoints.Token) { Content = new FormUrlEncodedContent(form) };
        var (status, answer) = await SendAsync(request, _endpoints.Token, ct);
        if (status == HttpStatusCode.OK)
        {
            var idToken = Read<AppleTokenWire>(answer)?.IdToken;
            if (string.IsNullOrEmpty(idToken))
            {
                throw Unavailable("Apple's token answer holds no id_token.");
            }

            return idToken;
        }

        if (status is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)
        {
            var error = Read<AppleErrorWire>(answer)?.Error;
            if (error == InvalidGrant)
            {
                throw new AppleSignInException(SignInFailureReason.InvalidToken, "Apple refused the authorization code (invalid_grant).");
            }

            if (error == InvalidClient)
            {
                throw new AppleSignInException(
                    SignInFailureReason.NotConfigured, "Apple refused the client (invalid_client): check the Services ID, team id, key id and key.");
            }
        }

        throw Unavailable("Apple's token endpoint answered an error.");
    }

    /// <inheritdoc/>
    public Task<RSAParameters?> FindSigningKeyAsync(string keyId, CancellationToken ct)
    {
        return _keys.FindAsync(keyId, ReadKeySetAsync, ct);
    }

    /// <summary>Parses a JSON answer.</summary>
    /// <typeparam name="T">The wire type.</typeparam>
    /// <param name="answer">The answer body.</param>
    /// <returns>The document, or <see langword="null"/> when the body is not one.</returns>
    private static T? Read<T>(byte[] answer)
        where T : class
    {
        try
        {
            return JsonSerializer.Deserialize<T>(answer);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Builds the failure of a provider that cannot be used now.</summary>
    /// <param name="message">A fixed sentence.</param>
    /// <returns>The exception.</returns>
    private static AppleSignInException Unavailable(string message)
    {
        return new AppleSignInException(SignInFailureReason.ProviderUnavailable, message);
    }

    /// <summary>Turns one published key into RSA parameters.</summary>
    /// <param name="key">The published key.</param>
    /// <param name="parameters">The parameters, when the key is a usable RS256 signing key.</param>
    /// <returns><see langword="true"/> for an RSA signing key of an accepted size.</returns>
    private static bool TryRsa(AppleJwkWire key, out RSAParameters parameters)
    {
        parameters = default;
        if (key.KeyType != RsaKeyType
            || (key.Use is not null && key.Use != SignatureUse)
            || (key.Algorithm is not null && key.Algorithm != AppleConstants.IdTokenAlgorithm)
            || string.IsNullOrEmpty(key.KeyId)
            || !Base64Url.TryDecode(key.Modulus, out var modulus)
            || !Base64Url.TryDecode(key.Exponent, out var exponent)
            || modulus.Length < MinModulusBytes
            || modulus.Length > MaxModulusBytes
            || exponent.Length == 0
            || exponent.Length > MaxExponentBytes)
        {
            return false;
        }

        parameters = new RSAParameters { Modulus = modulus, Exponent = exponent };
        return true;
    }

    /// <summary>Reads Apple's key set.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The usable keys by key id.</returns>
    /// <exception cref="AppleSignInException">The set could not be read (<see cref="SignInFailureReason.ProviderUnavailable"/>).</exception>
    private async Task<IReadOnlyDictionary<string, RSAParameters>> ReadKeySetAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, _endpoints.Keys);
        var (status, answer) = await SendAsync(request, _endpoints.Keys, ct);
        if (status != HttpStatusCode.OK)
        {
            throw Unavailable("Apple's key set endpoint answered an error.");
        }

        var set = Read<AppleJwksWire>(answer)?.Keys ?? throw Unavailable("Apple's key set is not readable.");
        var keys = new Dictionary<string, RSAParameters>(StringComparer.Ordinal);
        foreach (var key in set.Take(MaxKeys))
        {
            if (key is not null && TryRsa(key, out var parameters) && key.KeyId is { } keyId)
            {
                keys[keyId] = parameters;
            }
        }

        return keys;
    }

    /// <summary>Sends a request and reads the answer, whatever its status.</summary>
    /// <param name="request">The request.</param>
    /// <param name="address">The address the request was built for.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The status and the body.</returns>
    /// <exception cref="AppleSignInException">The call did not complete (<see cref="SignInFailureReason.ProviderUnavailable"/>).</exception>
    private async Task<(HttpStatusCode Status, byte[] Answer)> SendAsync(HttpRequestMessage request, Uri address, CancellationToken ct)
    {
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        try
        {
            using var response = await _pluginHttp.SendAsync(_http, request, AppleEndpoints.Timeout, ct);
            PluginHttp.EnsureFinalHost(response, address);
            var answer = await _pluginHttp.ReadBoundedAsync(response, AppleEndpoints.MaxAnswerBytes, AppleEndpoints.Timeout, ct);
            return (response.StatusCode, answer);
        }
        catch (PluginHttpException)
        {
            // A timeout, a dropped connection, an answer too large or one from another host; the fixed message is enough.
            throw Unavailable("Apple could not be reached.");
        }
    }
}
