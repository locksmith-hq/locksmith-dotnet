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
    /// <summary>
    /// The control plane's base URL, where tokens are exchanged. Unset: <c>LOCKSMITH_CONTROL_PLANE_URL</c>.
    /// Not needed with an agent token.
    /// </summary>
    public Uri? ControlPlaneUrl { get; init; }

    /// <summary>
    /// The gateway's base URL, where grants are listed and calls relayed. Unset: <c>LOCKSMITH_GATEWAY_URL</c>.
    /// </summary>
    public Uri? GatewayUrl { get; init; }

    /// <summary>
    /// The handler to send with, for a proxy, extra root certificates or tests. The client turns
    /// redirects off on it and does not dispose it. Unset: the client makes and owns one.
    /// </summary>
    [JsonIgnore]
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>How long a call may take. Unset: 30 seconds.</summary>
    public TimeSpan? Timeout { get; init; }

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
/// The token is exchanged before a call when there is none or it has less than 60 seconds left.
/// Concurrent callers share one exchange, and one that is cancelled does not cancel it for the
/// others. A 401 from the gateway fails that call and drops the token, so the next call exchanges
/// again. Failures raise <see cref="LocksmithException"/>; nothing is retried and no redirect is
/// followed. Instances are thread-safe.
/// </remarks>
public sealed class LocksmithAgentClient : IDisposable
{
    /// <summary>A token with less than this left is exchanged again before use.</summary>
    public static readonly TimeSpan RefreshMargin = TimeSpan.FromSeconds(60);

    private const string ControlPlane = "control plane";
    private const string Gateway = "gateway";

    private readonly Uri? _controlPlane;
    private readonly Uri _gateway;
    private readonly HttpClient _http;
    private readonly HttpMessageHandler? _handler;
    private readonly TimeSpan _timeout;
    private readonly TimeProvider _time;
    private readonly CancellationTokenSource _disposed = new();

    private readonly SecretString? _enrollmentSecret;
    private readonly string? _policy;
    private readonly Func<CancellationToken, ValueTask<string>>? _oidcToken;
    private readonly Func<CancellationToken, ValueTask<string>>? _agentToken;

    private readonly object _lock = new();
    private TokenState? _token;
    private Task<TokenState>? _exchange;

    private LocksmithAgentClient(
        LocksmithAgentClientOptions? options,
        SecretString? enrollmentSecret = null,
        string? policy = null,
        Func<CancellationToken, ValueTask<string>>? oidcToken = null,
        Func<CancellationToken, ValueTask<string>>? agentToken = null)
    {
        options ??= new LocksmithAgentClientOptions();
        _gateway = LocksmithHttp.BaseUrl(options.GatewayUrl ?? FromVariable("LOCKSMITH_GATEWAY_URL"), nameof(options.GatewayUrl));
        _controlPlane = options.ControlPlaneUrl ?? FromVariable("LOCKSMITH_CONTROL_PLANE_URL");
        if (agentToken is null)
        {
            LocksmithHttp.BaseUrl(_controlPlane, nameof(options.ControlPlaneUrl));
        }

        _timeout = LocksmithHttp.TimeoutOrDefault(options.Timeout);
        _handler = options.HttpMessageHandler;
        _http = LocksmithHttp.CreateClient(_handler);
        _time = options.TimeProvider ?? TimeProvider.System;
        _enrollmentSecret = enrollmentSecret;
        _policy = policy;
        _oidcToken = oidcToken;
        _agentToken = agentToken;
        Kms = new AgentKms((path, body, ct) => GatewayAsync(HttpMethod.Post, path, body, ct));
    }

    /// <summary>The control plane's base URL, if one was set.</summary>
    public Uri? ControlPlaneUrl => _controlPlane;

    /// <summary>The gateway's base URL.</summary>
    public Uri GatewayUrl => _gateway;

    /// <summary>The gateway's own MCP endpoint, for an MCP client that sends with <see cref="CreateGatewayHttpClient"/>.</summary>
    public Uri McpUrl => LocksmithHttp.BuildUri(_gateway, "/mcp", null);

    /// <summary>KMS operations with the keys this agent has a grant on.</summary>
    public AgentKms Kms { get; }

    /// <summary>
    /// An agent set up by the environment: <c>LOCKSMITH_ENROLLMENT_SECRET</c>, and the two URLs
    /// unless <paramref name="options"/> has them.
    /// </summary>
    public static LocksmithAgentClient FromEnvironment(LocksmithAgentClientOptions? options = null)
    {
        var secret = Environment.GetEnvironmentVariable("LOCKSMITH_ENROLLMENT_SECRET");
        return string.IsNullOrEmpty(secret)
            ? throw new InvalidOperationException("LOCKSMITH_ENROLLMENT_SECRET is not set.")
            : FromEnrollmentSecret(secret, options);
    }

    /// <summary>An agent with a token it already has. The client cannot renew it.</summary>
    public static LocksmithAgentClient FromToken(string agentToken, LocksmithAgentClientOptions? options = null) =>
        new(options, agentToken: LocksmithHttp.FixedToken(agentToken, nameof(agentToken)));

    /// <summary>An agent whose token something else keeps fresh; the provider is asked before every call.</summary>
    public static LocksmithAgentClient FromToken(Func<CancellationToken, ValueTask<string>> agentTokenProvider, LocksmithAgentClientOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(agentTokenProvider);
        return new LocksmithAgentClient(options, agentToken: agentTokenProvider);
    }

    /// <summary>An agent that signs in with its enrollment secret (<c>POST /v1/agent-tokens</c>).</summary>
    public static LocksmithAgentClient FromEnrollmentSecret(string enrollmentSecret, LocksmithAgentClientOptions? options = null)
    {
        if (string.IsNullOrEmpty(enrollmentSecret))
        {
            throw new ArgumentException("An enrollment secret is required.", nameof(enrollmentSecret));
        }

        return new LocksmithAgentClient(options, enrollmentSecret: new SecretString(enrollmentSecret));
    }

    /// <summary>
    /// A CI job or Kubernetes workload that signs in with its OIDC token and a workload policy
    /// handle (<c>POST /v1/workload-tokens</c>).
    /// </summary>
    public static LocksmithAgentClient FromWorkloadIdentity(string policy, string oidcToken, LocksmithAgentClientOptions? options = null)
    {
        return FromWorkloadIdentity(policy, LocksmithHttp.FixedToken(oidcToken, nameof(oidcToken)), options);
    }

    /// <summary>
    /// Like <see cref="FromWorkloadIdentity(string, string, LocksmithAgentClientOptions)"/>, reading
    /// a fresh OIDC token for every exchange (projected Kubernetes tokens rotate).
    /// </summary>
    public static LocksmithAgentClient FromWorkloadIdentity(string policy, Func<CancellationToken, ValueTask<string>> oidcTokenProvider, LocksmithAgentClientOptions? options = null)
    {
        if (string.IsNullOrEmpty(policy))
        {
            throw new ArgumentException("A workload policy handle is required.", nameof(policy));
        }

        ArgumentNullException.ThrowIfNull(oidcTokenProvider);
        return new LocksmithAgentClient(options, policy: policy, oidcToken: oidcTokenProvider);
    }

    /// <summary>
    /// Gets a token now if there is no fresh one, to check the credential up front. Calling it is
    /// optional: every call does the same.
    /// </summary>
    public async Task AuthenticateAsync(CancellationToken cancellationToken = default) =>
        await GetTokenAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// An HTTP client that adds a fresh agent token to every request, for an MCP or HTTP client
    /// that talks to the gateway directly. It refuses any origin other than the gateway's, follows
    /// no redirect and has no overall timeout, because MCP answers may stream. Dispose it before
    /// this client.
    /// </summary>
    public HttpClient CreateGatewayHttpClient()
    {
        var inner = new HttpMessageInvoker(LocksmithHttp.WithoutRedirects(_handler), disposeHandler: _handler is null);
        return new HttpClient(new GatewayHandler(this, inner)) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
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
        _disposed.Cancel();
        _http.Dispose();
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        var credential = _enrollmentSecret is not null ? "enrollment secret"
            : _policy is not null ? $"workload identity ({_policy})"
            : "agent token";
        return $"LocksmithAgentClient {{ ControlPlaneUrl = {_controlPlane}, GatewayUrl = {_gateway}, Credential = {credential} }}";
    }

    private static Uri? FromVariable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return Uri.TryCreate(value, UriKind.Absolute, out var url) ? url : null;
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

    /// <summary>
    /// The current token, or the result of one exchange. The exchange is shared and has its own
    /// time limit, so a caller that is cancelled only stops waiting for it.
    /// </summary>
    private async Task<TokenState> GetTokenAsync(CancellationToken cancellationToken)
    {
        if (_agentToken is not null)
        {
            var given = await LocksmithHttp.ReadTokenAsync(_agentToken, "agent token", cancellationToken).ConfigureAwait(false);
            return new TokenState(new SecretString(given), DateTimeOffset.MaxValue);
        }

        Task<TokenState> exchange;
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed.IsCancellationRequested, this);
            if (_token is not null && _time.GetUtcNow() < _token.RefreshAt)
            {
                return _token;
            }

            exchange = _exchange ??= Task.Run(RunExchangeAsync, CancellationToken.None);
        }

        return await exchange.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<TokenState> RunExchangeAsync()
    {
        TokenState? fresh = null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_disposed.Token);
            deadline.CancelAfter(_timeout);
            return fresh = await ExchangeAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!_disposed.IsCancellationRequested)
        {
            throw new LocksmithException("Locksmith token exchange did not finish in time", new TimeoutException("The token exchange timed out.", e));
        }
        finally
        {
            lock (_lock)
            {
                _token = fresh ?? _token;
                _exchange = null;
            }
        }
    }

    private async Task<TokenState> ExchangeAsync(CancellationToken cancellationToken)
    {
        // The token's life counts from before the exchange, on this machine's clock: expires_at is
        // the server's, which may disagree.
        var start = _time.GetUtcNow();
        string path, held;
        HttpContent content;
        if (_enrollmentSecret is not null)
        {
            path = "/v1/agent-tokens";
            held = _enrollmentSecret.Reveal();
            content = LocksmithHttp.JsonContent(new AgentTokenRequestModel { EnrollmentSecret = held });
        }
        else
        {
            path = "/v1/workload-tokens";
            held = await LocksmithHttp.ReadTokenAsync(_oidcToken!, "OIDC token", cancellationToken).ConfigureAwait(false);
            content = LocksmithHttp.JsonContent(new WorkloadTokenRequestModel { Policy = _policy!, Token = held });
        }

        // No Authorization header: the body is the credential.
        using var request = new HttpRequestMessage(HttpMethod.Post, LocksmithHttp.BuildUri(_controlPlane!, path, null));
        request.Content = content;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        var body = await LocksmithHttp.SendAsync(_http, request, ControlPlane, _timeout, held, cancellationToken).ConfigureAwait(false);
        var token = LocksmithHttp.ParseJson<AgentTokenModel>(body, ControlPlane, 200);
        if (string.IsNullOrEmpty(token.AccessToken) || token.ExpiresIn <= 0)
        {
            throw new LocksmithException("Locksmith control plane returned no usable token", 200);
        }

        // One that is already due for a refresh is still used by the calls that waited for it.
        return new TokenState(new SecretString(token.AccessToken), start + TimeSpan.FromSeconds(token.ExpiresIn) - RefreshMargin);
    }

    /// <summary>Drops a token the gateway answered 401 to, unless a newer one took its place.</summary>
    private void Refused(TokenState token)
    {
        lock (_lock)
        {
            if (ReferenceEquals(_token, token))
            {
                _token = null;
            }
        }
    }

    private async Task<byte[]> GatewayAsync(HttpMethod method, string path, HttpContent? content, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, LocksmithHttp.BuildUri(_gateway, path, null)) { Content = content };
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
        var bearer = token.AccessToken.Reveal();
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        try
        {
            return await LocksmithHttp.SendAsync(_http, request, Gateway, _timeout, bearer, cancellationToken).ConfigureAwait(false);
        }
        catch (LocksmithException e) when (e.Status == 401)
        {
            Refused(token);
            throw;
        }
    }

    private sealed class GatewayHandler : HttpMessageHandler
    {
        private readonly LocksmithAgentClient _agent;
        private readonly HttpMessageInvoker _inner;

        public GatewayHandler(LocksmithAgentClient agent, HttpMessageInvoker inner)
        {
            _agent = agent;
            _inner = inner;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is null || Uri.Compare(request.RequestUri, _agent._gateway, UriComponents.SchemeAndServer, UriFormat.UriEscaped, StringComparison.OrdinalIgnoreCase) != 0)
            {
                throw new InvalidOperationException("Refused to send the agent token to another origin than the gateway.");
            }

            var token = await _agent.GetTokenAsync(cancellationToken).ConfigureAwait(false);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken.Reveal());
            var response = await _inner.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode == 401)
            {
                _agent.Refused(token);
            }

            return response;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class TokenState
    {
        public TokenState(SecretString accessToken, DateTimeOffset refreshAt)
        {
            AccessToken = accessToken;
            RefreshAt = refreshAt;
        }

        public SecretString AccessToken { get; }

        public DateTimeOffset RefreshAt { get; }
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
