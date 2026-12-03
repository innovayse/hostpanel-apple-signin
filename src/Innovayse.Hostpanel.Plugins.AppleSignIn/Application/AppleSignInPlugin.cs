using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Application;

/// <summary>
/// Sign in with Apple (<see cref="ISignInPlugin"/>, capability <c>signIn</c>, provider key <c>apple</c>). The host owns
/// the state, the nonce, the PKCE verifier, the single use of the state and every account rule; this plugin builds
/// Apple's authorization address and, on the callback, exchanges the code and answers the identity the verified id_token
/// vouches for. Configured from the admin Integrations page through the <c>integration:apple-signin:*</c> settings; the
/// private key is a secret setting, stored encrypted by the host and never logged.
/// </summary>
public sealed class AppleSignInPlugin : ISignInPlugin
{
    /// <summary>The plugin id as declared in plugin.json.</summary>
    public const string PluginId = "apple-signin";

    /// <summary>Reads the settings.</summary>
    private readonly AppleSettingsReader _settings;

    /// <summary>Apple's endpoints.</summary>
    private readonly AppleEndpoints _endpoints;

    /// <summary>The client for Apple's token and key endpoints; it keeps the signing key cache between sign-ins.</summary>
    private readonly AppleIdApiClient _api;

    /// <summary>The clock the client secret and the token checks use.</summary>
    private readonly TimeProvider _time;

    /// <summary>Structured logger.</summary>
    private readonly ILogger<AppleSignInPlugin> _logger;

    /// <summary>Initializes the plugin; called by the plugin activator through its public constructor.</summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClientFactory">Factory for the outbound HTTP client.</param>
    public AppleSignInPlugin(
        IConfiguration configuration,
        ILogger<AppleSignInPlugin> logger,
        IHttpClientFactory httpClientFactory)
        : this(configuration, logger, httpClientFactory.CreateClient(PluginId), TimeProvider.System, AppleEndpoints.Production)
    {
    }

    /// <summary>
    /// Test seam: initializes the plugin with an explicit HTTP client, clock and endpoints. Internal, so the activator only
    /// ever sees the factory constructor and the endpoints are Apple's in production.
    /// </summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClient">HTTP client used for Apple calls.</param>
    /// <param name="time">The clock the client secret, the token checks and the key cache use.</param>
    /// <param name="endpoints">Apple's endpoints.</param>
    internal AppleSignInPlugin(
        IConfiguration configuration,
        ILogger<AppleSignInPlugin> logger,
        HttpClient httpClient,
        TimeProvider time,
        AppleEndpoints endpoints)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(endpoints);

        _settings = new AppleSettingsReader(configuration);
        _endpoints = endpoints;
        _logger = logger;
        _time = time;
        _api = new AppleIdApiClient(httpClient, new PluginHttp(time), endpoints, time);
    }

    /// <inheritdoc/>
    public string ProviderKey => AppleConstants.ProviderKey;

    /// <inheritdoc/>
    /// <remarks>True when every setting is present and well formed and the private key imports; Apple is not contacted.</remarks>
    public bool IsConfigured
    {
        get
        {
            try
            {
                _settings.Read();
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">The plugin is not configured; the host shows no button then.</exception>
    public Task<SignInChallenge> CreateChallengeAsync(SignInChallengeContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        var credentials = _settings.Read();
        var address = AuthorizationRequest.Build(_endpoints.Authorize, credentials.ServicesId, context);
        return Task.FromResult(new SignInChallenge(address, SignInResponseMode.FormPost));
    }

    /// <inheritdoc/>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        AppleCredentials credentials;
        try
        {
            credentials = _settings.Read();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning("Apple sign-in is not configured: {Reason}", ex.Message);
            return SignInResult.Failed(SignInFailureReason.NotConfigured);
        }

        return await new AppleSignInFlow(_api, credentials, _time, _logger).CompleteAsync(context, ct);
    }
}
