using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using AgentTokenModel = Locksmith.Sdk.Management.AgentToken;
using AgentTokenRequestModel = Locksmith.Sdk.Management.AgentTokenRequest;
using WorkloadTokenRequestModel = Locksmith.Sdk.Management.WorkloadTokenRequest;

namespace Locksmith.Sdk.Agent;

/// <summary>Where a <see cref="LocksmithAgentClient"/> exchanges its token and sends its calls.</summary>
public sealed class LocksmithAgentClientOptions
{
    /// <summary>The control plane's base URL, where tokens are exchanged.</summary>
    public required Uri ControlPlaneUrl { get; init; }

    /// <summary>The gateway's base URL, where grants are listed and calls relayed.</summary>
    public required Uri GatewayUrl { get; init; }

    /// <summary>
    /// The HTTP client to send with. Unset: the client makes and owns one. A supplied client must
    /// not carry an <c>Authorization</c> default header.
    /// </summary>
    [JsonIgnore]
    public HttpClient? HttpClient { get; init; }

    /// <summary>The clock used to decide when the token needs refreshing. Unset: the system clock.</summary>
    [JsonIgnore]
    public TimeProvider? TimeProvider { get; init; }

    /// <inheritdoc/>
    public override string ToString() => $"LocksmithAgentClientOptions {{ ControlPlaneUrl = {ControlPlaneUrl}, GatewayUrl = {GatewayUrl} }}";
}

/// <summary>
/// What an agent calls. It holds no stored secret: it exchanges its enrollment secret (or a
/// workload's OIDC token) for a short-lived agent token, keeps that token fresh, lists its grants
/// and asks the gateway to relay HTTP calls with the secret injected.
/// </summary>
/// <remarks>
/// The token is exchanged before a call when there is none, when it has expired or when it
/// expires within 60 seconds. Concurrent callers share one exchange. Errors raise
/// <see cref="LocksmithException"/>; nothing is retried. Instances are thread-safe.
/// </remarks>
public sealed class LocksmithAgentClient : IDisposable
{
    /// <summary>A token this close to its expiry is exchanged again before use.</summary>
    public static readonly TimeSpan RefreshMargin = TimeSpan.FromSeconds(60);

    private const string ControlPlane = "control plane";
    private const string Gateway = "gateway";

    private readonly Uri _controlPlane;
    private readonly Uri _gateway;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _exchangeLock = new(1, 1);

    private readonly SecretString? _enrollmentSecret;
    private readonly string? _policy;
    private readonly Func<CancellationToken, ValueTask<string>>? _oidcToken;

    private TokenState? _token;

    private LocksmithAgentClient(
        LocksmithAgentClientOptions options,
        SecretString? enrollmentSecret,
        string? policy,
        Func<CancellationToken, ValueTask<string>>? oidcToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ControlPlaneUrl);
        ArgumentNullException.ThrowIfNull(options.GatewayUrl);
        _controlPlane = options.ControlPlaneUrl;
        _gateway = options.GatewayUrl;
        _ownsHttp = options.HttpClient is null;
        _http = options.HttpClient ?? new HttpClient();
        _time = options.TimeProvider ?? TimeProvider.System;
        _enrollmentSecret = enrollmentSecret;
        _policy = policy;
        _oidcToken = oidcToken;
    }

    /// <summary>The control plane's base URL.</summary>
    public Uri ControlPlaneUrl => _controlPlane;

    /// <summary>The gateway's base URL.</summary>
    public Uri GatewayUrl => _gateway;

    /// <summary>An agent that signs in with its enrollment secret (<c>POST /v1/agent-tokens</c>).</summary>
    public static LocksmithAgentClient FromEnrollmentSecret(string enrollmentSecret, LocksmithAgentClientOptions options)
    {
        if (string.IsNullOrEmpty(enrollmentSecret))
        {
            throw new ArgumentException("An enrollment secret is required.", nameof(enrollmentSecret));
        }

        return new LocksmithAgentClient(options, new SecretString(enrollmentSecret), null, null);
    }

    /// <summary>
    /// A CI job or Kubernetes workload that signs in with its OIDC token and a workload policy
    /// handle (<c>POST /v1/workload-tokens</c>).
    /// </summary>
    public static LocksmithAgentClient FromWorkloadIdentity(string policy, string oidcToken, LocksmithAgentClientOptions options)
    {
        if (string.IsNullOrEmpty(oidcToken))
        {
            throw new ArgumentException("An OIDC token is required.", nameof(oidcToken));
        }

        var secret = new SecretString(oidcToken);
        return FromWorkloadIdentity(policy, _ => new ValueTask<string>(secret.Reveal()), options);
    }

    /// <summary>
    /// Like <see cref="FromWorkloadIdentity(string, string, LocksmithAgentClientOptions)"/>, reading
    /// a fresh OIDC token for every exchange (projected Kubernetes tokens rotate).
    /// </summary>
    public static LocksmithAgentClient FromWorkloadIdentity(string policy, Func<CancellationToken, ValueTask<string>> oidcTokenProvider, LocksmithAgentClientOptions options)
    {
        if (string.IsNullOrEmpty(policy))
        {
            throw new ArgumentException("A workload policy handle is required.", nameof(policy));
        }

        ArgumentNullException.ThrowIfNull(oidcTokenProvider);
        return new LocksmithAgentClient(options, null, policy, oidcTokenProvider);
    }

    /// <summary>Exchanges for a new agent token now, whether or not the current one is fresh.</summary>
    public async Task RefreshTokenAsync(CancellationToken cancellationToken = default)
    {
        await _exchangeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var fresh = await ExchangeAsync(cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _token, fresh);
        }
        finally
        {
            _exchangeLock.Release();
        }
    }

    /// <summary>The calling agent's unexpired grants (<c>GET /v1/grants</c>).</summary>
    public async Task<GrantList> ListGrantsAsync(CancellationToken cancellationToken = default)
    {
        var body = await GatewayAsync(HttpMethod.Get, "/v1/grants", null, cancellationToken).ConfigureAwait(false);
        return LocksmithHttp.ParseJson<GrantList>(body, Gateway, 200);
    }

    /// <summary>
    /// Sends one HTTP call through the gateway with the grant's secret injected
    /// (<c>POST /v1/relay</c>). The upstream's status comes back in the result, not as an exception.
    /// </summary>
    public async Task<RelayResponse> RelayAsync(RelayRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = new RelayPayload
        {
            SecretId = request.SecretId,
            Version = request.Version,
            Method = request.Method,
            Url = request.Url,
        };
        if (request.Headers.Count > 0)
        {
            payload.Headers = new List<string[]>(request.Headers.Count);
            foreach (var header in request.Headers)
            {
                payload.Headers.Add(new[] { header.Key, header.Value });
            }
        }

        if (request.Body is not null)
        {
            if (TryDecodeUtf8(request.Body, out var text))
            {
                payload.Body = text;
            }
            else
            {
                payload.BodyBase64 = Convert.ToBase64String(request.Body);
            }
        }

        var body = await GatewayAsync(HttpMethod.Post, "/v1/relay", LocksmithHttp.JsonContent(payload), cancellationToken).ConfigureAwait(false);
        var answer = LocksmithHttp.ParseJson<RelayAnswer>(body, Gateway, 200);

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var pair in answer.Headers ?? new List<List<string>>())
        {
            if (pair is { Count: 2 })
            {
                headers.Add(new KeyValuePair<string, string>(pair[0], pair[1]));
            }
        }

        byte[] bytes;
        if (answer.BodyBase64 is not null)
        {
            try
            {
                bytes = Convert.FromBase64String(answer.BodyBase64);
            }
            catch (FormatException)
            {
                throw new LocksmithException("Locksmith gateway returned a relay body_base64 that is not base64", 200);
            }
        }
        else
        {
            bytes = answer.Body is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(answer.Body);
        }

        return new RelayResponse(answer.Status, headers, bytes);
    }

    /// <summary>
    /// Short-lived AWS credentials from STS for a bound role (<c>POST /v1/aws/credentials</c>),
    /// in the <c>credential_process</c> shape.
    /// </summary>
    public async Task<AwsCredentials> GetAwsCredentialsAsync(AwsCredentialsRequest? request = null, CancellationToken cancellationToken = default)
    {
        var payload = new AwsPayload
        {
            RoleArn = request?.RoleArn,
            SecretId = request?.SecretId,
            DurationSecs = request?.DurationSecs,
        };
        var body = await GatewayAsync(HttpMethod.Post, "/v1/aws/credentials", LocksmithHttp.JsonContent(payload), cancellationToken).ConfigureAwait(false);
        var answer = LocksmithHttp.ParseJson<AwsAnswer>(body, Gateway, 200);
        if (string.IsNullOrEmpty(answer.AccessKeyId) || string.IsNullOrEmpty(answer.SecretAccessKey)
            || string.IsNullOrEmpty(answer.SessionToken) || answer.Expiration is null)
        {
            throw new LocksmithException("Locksmith gateway returned incomplete AWS credentials", 200);
        }

        return new AwsCredentials(
            answer.Version,
            answer.AccessKeyId,
            new SecretString(answer.SecretAccessKey),
            new SecretString(answer.SessionToken),
            answer.Expiration.Value);
    }

    /// <summary>Names of the upstream MCP servers this agent may use (<c>GET /v1/mcp/upstreams</c>).</summary>
    public async Task<IReadOnlyList<string>> ListMcpUpstreamsAsync(CancellationToken cancellationToken = default)
    {
        var body = await GatewayAsync(HttpMethod.Get, "/v1/mcp/upstreams", null, cancellationToken).ConfigureAwait(false);
        var answer = LocksmithHttp.ParseJson<UpstreamAnswer>(body, Gateway, 200);
        return answer.Upstreams ?? new List<string>();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _exchangeLock.Dispose();
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        var credential = _enrollmentSecret is not null ? "enrollment secret" : $"workload identity ({_policy})";
        return $"LocksmithAgentClient {{ ControlPlaneUrl = {_controlPlane}, GatewayUrl = {_gateway}, Credential = {credential} }}";
    }

    private static bool TryDecodeUtf8(byte[] bytes, out string text)
    {
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    private bool IsFresh(TokenState token) => token.ExpiresAt - _time.GetUtcNow() > RefreshMargin;

    private async ValueTask<TokenState> GetTokenAsync(CancellationToken cancellationToken)
    {
        var current = Volatile.Read(ref _token);
        if (current is not null && IsFresh(current))
        {
            return current;
        }

        await _exchangeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Another caller may have exchanged while this one waited.
            current = Volatile.Read(ref _token);
            if (current is not null && IsFresh(current))
            {
                return current;
            }

            // A token that is already stale on arrival (clock skew) is still used once rather than
            // exchanged again in a loop; the gateway is the judge.
            var fresh = await ExchangeAsync(cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _token, fresh);
            return fresh;
        }
        finally
        {
            _exchangeLock.Release();
        }
    }

    private async Task<TokenState> ExchangeAsync(CancellationToken cancellationToken)
    {
        string path;
        HttpContent content;
        var scrub = new List<string>(2);
        if (_enrollmentSecret is not null)
        {
            path = "/v1/agent-tokens";
            scrub.Add(_enrollmentSecret.Reveal());
            content = LocksmithHttp.JsonContent(new AgentTokenRequestModel { EnrollmentSecret = _enrollmentSecret.Reveal() });
        }
        else
        {
            var oidc = await _oidcToken!(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(oidc))
            {
                throw new InvalidOperationException("The OIDC token provider returned no token.");
            }

            path = "/v1/workload-tokens";
            scrub.Add(oidc);
            content = LocksmithHttp.JsonContent(new WorkloadTokenRequestModel { Policy = _policy!, Token = oidc });
        }

        // No Authorization header: the body is the credential.
        using var request = new HttpRequestMessage(HttpMethod.Post, LocksmithHttp.BuildUri(_controlPlane, path, null));
        request.Content = content;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        var body = await LocksmithHttp.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw LocksmithException.FromResponse(ControlPlane, status, body, scrub);
        }

        var token = LocksmithHttp.ParseJson<AgentTokenModel>(body, ControlPlane, status);
        if (string.IsNullOrEmpty(token.AccessToken))
        {
            throw new LocksmithException("Locksmith control plane returned a token response without an access token", status);
        }

        var expiresAt = token.ExpiresAt != default
            ? token.ExpiresAt
            : _time.GetUtcNow() + TimeSpan.FromSeconds(token.ExpiresIn);
        return new TokenState(new SecretString(token.AccessToken), expiresAt);
    }

    private async Task<byte[]> GatewayAsync(HttpMethod method, string path, HttpContent? content, CancellationToken cancellationToken)
    {
        TokenState token;
        try
        {
            token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            content?.Dispose();
            throw;
        }

        using var request = new HttpRequestMessage(method, LocksmithHttp.BuildUri(_gateway, path, null));
        request.Content = content;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken.Reveal());
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        var body = await LocksmithHttp.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            if (status == 401)
            {
                // The gateway no longer accepts this token (revoked or expired early): forget it so
                // the next call exchanges again. This call still fails; nothing is retried.
                Interlocked.CompareExchange(ref _token, null, token);
            }

            throw LocksmithException.FromResponse(Gateway, status, body, new[] { token.AccessToken.Reveal() });
        }

        return body;
    }

    private sealed class TokenState
    {
        public TokenState(SecretString accessToken, DateTimeOffset expiresAt)
        {
            AccessToken = accessToken;
            ExpiresAt = expiresAt;
        }

        public SecretString AccessToken { get; }

        public DateTimeOffset ExpiresAt { get; }

        public override string ToString() => $"TokenState {{ AccessToken = {SecretString.Redacted}, ExpiresAt = {ExpiresAt:O} }}";
    }

    private sealed class RelayPayload
    {
        [JsonPropertyName("secret_id")]
        public string SecretId { get; set; } = string.Empty;

        [JsonPropertyName("version")]
        public long Version { get; set; }

        [JsonPropertyName("method")]
        public string Method { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("headers")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<string[]>? Headers { get; set; }

        [JsonPropertyName("body")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Body { get; set; }

        [JsonPropertyName("body_base64")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? BodyBase64 { get; set; }
    }

    private sealed class RelayAnswer
    {
        [JsonPropertyName("status")]
        public int Status { get; set; }

        [JsonPropertyName("headers")]
        public List<List<string>>? Headers { get; set; }

        [JsonPropertyName("body")]
        public string? Body { get; set; }

        [JsonPropertyName("body_base64")]
        public string? BodyBase64 { get; set; }
    }

    private sealed class AwsPayload
    {
        [JsonPropertyName("role_arn")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RoleArn { get; set; }

        [JsonPropertyName("secret_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SecretId { get; set; }

        [JsonPropertyName("duration_secs")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? DurationSecs { get; set; }
    }

    // Holds the secret values only between parsing and wrapping them in SecretString.
    private sealed class AwsAnswer
    {
        [JsonPropertyName("Version")]
        public int Version { get; set; }

        [JsonPropertyName("AccessKeyId")]
        public string? AccessKeyId { get; set; }

        [JsonPropertyName("SecretAccessKey")]
        public string? SecretAccessKey { get; set; }

        [JsonPropertyName("SessionToken")]
        public string? SessionToken { get; set; }

        [JsonPropertyName("Expiration")]
        public DateTimeOffset? Expiration { get; set; }

        public override string ToString() => "AwsAnswer";
    }

    private sealed class UpstreamAnswer
    {
        [JsonPropertyName("upstreams")]
        public List<string>? Upstreams { get; set; }
    }
}
