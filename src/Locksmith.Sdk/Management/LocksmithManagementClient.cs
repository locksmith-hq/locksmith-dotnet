using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Locksmith.Sdk.Management;

/// <summary>Where and as whom a <see cref="LocksmithManagementClient"/> calls the control plane.</summary>
public sealed class LocksmithManagementClientOptions
{
    /// <summary>The control plane's base URL, for example <c>https://locksmith.example.com</c>.</summary>
    public required Uri BaseUrl { get; init; }

    /// <summary>
    /// The org to act in (its public id, <c>org_...</c>), sent as <c>X-Locksmith-Org</c>. Unset:
    /// the person's personal org.
    /// </summary>
    public string? OrgId { get; init; }

    /// <summary>
    /// The handler to send with, for a proxy, extra root certificates or tests. The client turns
    /// redirects off on it and does not dispose it. Unset: the client makes and owns one.
    /// </summary>
    [JsonIgnore]
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>How long a call may take. Unset: 30 seconds.</summary>
    public TimeSpan? Timeout { get; init; }

    /// <inheritdoc/>
    public override string ToString() => $"LocksmithManagementClientOptions {{ BaseUrl = {BaseUrl}, OrgId = {OrgId} }}";
}

/// <summary>
/// The management API (<c>spec/control-plane.json</c>), signed in with an API key, or a
/// person's access token from the install's OIDC issuer. The operations are generated; this half holds the transport.
/// Failed calls raise <see cref="LocksmithException"/> with the problem's status, title and detail.
/// </summary>
public sealed partial class LocksmithManagementClient : IDisposable
{
    private const string Api = "control plane";

    private readonly Func<CancellationToken, ValueTask<string>> _personToken;
    private readonly Uri _baseUrl;
    private readonly string? _orgId;
    private readonly HttpClient _http;
    private readonly TimeSpan _timeout;

    /// <summary>Signs in with a fixed API key or person access token.</summary>
    public LocksmithManagementClient(string personToken, LocksmithManagementClientOptions options)
        : this(LocksmithHttp.FixedToken(personToken, nameof(personToken)), options)
    {
    }

    /// <summary>
    /// Signs in with a token from <paramref name="personTokenProvider"/>, called before every
    /// request, so a caller can refresh the person's token as it expires.
    /// </summary>
    public LocksmithManagementClient(Func<CancellationToken, ValueTask<string>> personTokenProvider, LocksmithManagementClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(personTokenProvider);
        ArgumentNullException.ThrowIfNull(options);
        _personToken = personTokenProvider;
        _baseUrl = LocksmithHttp.BaseUrl(options.BaseUrl, nameof(options.BaseUrl));
        _orgId = string.IsNullOrEmpty(options.OrgId) ? null : options.OrgId;
        _timeout = LocksmithHttp.TimeoutOrDefault(options.Timeout);
        _http = LocksmithHttp.CreateClient(options.HttpMessageHandler);
    }

    /// <summary>Signs in with the API key in the environment variable <c>LOCKSMITH_API_KEY</c>.</summary>
    public static LocksmithManagementClient FromEnvironment(LocksmithManagementClientOptions options)
    {
        var key = System.Environment.GetEnvironmentVariable("LOCKSMITH_API_KEY");
        return string.IsNullOrEmpty(key)
            ? throw new InvalidOperationException("LOCKSMITH_API_KEY is not set.")
            : new LocksmithManagementClient(key, options);
    }

    /// <summary>The control plane's base URL.</summary>
    public Uri BaseUrl => _baseUrl;

    /// <summary>The org this client acts in, if one was set.</summary>
    public string? OrgId => _orgId;

    /// <inheritdoc/>
    public void Dispose() => _http.Dispose();

    /// <inheritdoc/>
    public override string ToString() => $"LocksmithManagementClient {{ BaseUrl = {_baseUrl}, OrgId = {_orgId} }}";

    private async Task<T> InvokeAsync<T>(
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        var body = await SendAsync("application/json", method, path, query, content, authenticated, cancellationToken).ConfigureAwait(false);
        return LocksmithHttp.ParseJson<T>(body, Api, 200);
    }

    private Task InvokeWithoutResultAsync(
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        return SendAsync("application/json", method, path, query, content, authenticated, cancellationToken);
    }

    private Task<byte[]> InvokeForBytesAsync(
        string accept,
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        return SendAsync(accept, method, path, query, content, authenticated, cancellationToken);
    }

    private async Task<byte[]> SendAsync(
        string accept,
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, LocksmithHttp.BuildUri(_baseUrl, path, query));
        request.Content = content;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(accept));
        string? token = null;
        if (authenticated)
        {
            token = await LocksmithHttp.ReadTokenAsync(_personToken, "person token", cancellationToken).ConfigureAwait(false);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (_orgId is not null)
            {
                request.Headers.Add("X-Locksmith-Org", _orgId);
            }
        }

        return await LocksmithHttp.SendAsync(_http, request, Api, _timeout, token, cancellationToken).ConfigureAwait(false);
    }

    private static HttpContent JsonBody<T>(T body) => LocksmithHttp.JsonContent(body);

    private static HttpContent FormBody<T>(T body) => LocksmithHttp.FormContent(body);

    private static string PathSegment(long value) => value.ToString(CultureInfo.InvariantCulture);

    private static string PathSegment(string value) => LocksmithHttp.PathSegment(value);

    private static string? QueryValue(string? value) => value;

    private static string? QueryValue(int? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static string? QueryValue(long? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static string? QueryValue(bool? value) => value is null ? null : (value.Value ? "true" : "false");
}
