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
    /// The HTTP client to send with. Unset: the client makes and owns one. A supplied client must
    /// not carry an <c>Authorization</c> default header.
    /// </summary>
    [JsonIgnore]
    public HttpClient? HttpClient { get; init; }

    /// <inheritdoc/>
    public override string ToString() => $"LocksmithManagementClientOptions {{ BaseUrl = {BaseUrl}, OrgId = {OrgId} }}";
}

/// <summary>
/// The management API (<c>spec/control-plane.json</c>), signed in with a person's access token from
/// the install's OIDC issuer. The operations are generated; this half holds the transport.
/// Failed calls raise <see cref="LocksmithException"/> with the problem's status, title and detail.
/// </summary>
public sealed partial class LocksmithManagementClient : IDisposable
{
    private const string Api = "control plane";

    private readonly Func<CancellationToken, ValueTask<string>> _personToken;
    private readonly Uri _baseUrl;
    private readonly string? _orgId;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    /// <summary>Signs in with a fixed person access token.</summary>
    public LocksmithManagementClient(string personToken, LocksmithManagementClientOptions options)
        : this(FixedToken(personToken), options)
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
        ArgumentNullException.ThrowIfNull(options.BaseUrl);
        _personToken = personTokenProvider;
        _baseUrl = options.BaseUrl;
        _orgId = string.IsNullOrEmpty(options.OrgId) ? null : options.OrgId;
        _ownsHttp = options.HttpClient is null;
        _http = options.HttpClient ?? new HttpClient();
    }

    /// <summary>The control plane's base URL.</summary>
    public Uri BaseUrl => _baseUrl;

    /// <summary>The org this client acts in, if one was set.</summary>
    public string? OrgId => _orgId;

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }

    /// <inheritdoc/>
    public override string ToString() => $"LocksmithManagementClient {{ BaseUrl = {_baseUrl}, OrgId = {_orgId} }}";

    private static Func<CancellationToken, ValueTask<string>> FixedToken(string personToken)
    {
        if (string.IsNullOrEmpty(personToken))
        {
            throw new ArgumentException("A person token is required.", nameof(personToken));
        }

        var secret = new SecretString(personToken);
        return _ => new ValueTask<string>(secret.Reveal());
    }

    private async Task<T> InvokeAsync<T>(
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        using var response = await SendAsync(method, path, query, content, authenticated, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        var body = await LocksmithHttp.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw LocksmithException.FromResponse(Api, status, body);
        }

        return LocksmithHttp.ParseJson<T>(body, Api, status);
    }

    private async Task InvokeWithoutResultAsync(
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        using var response = await SendAsync(method, path, query, content, authenticated, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var body = await LocksmithHttp.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
            throw LocksmithException.FromResponse(Api, (int)response.StatusCode, body);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        IReadOnlyList<KeyValuePair<string, string?>>? query,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, LocksmithHttp.BuildUri(_baseUrl, path, query));
        request.Content = content;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (authenticated)
        {
            var token = await _personToken(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(token))
            {
                throw new InvalidOperationException("The person token provider returned no token.");
            }

            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (_orgId is not null)
            {
                request.Headers.Add("X-Locksmith-Org", _orgId);
            }
        }

        return await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
    }

    private static HttpContent JsonBody<T>(T body) => LocksmithHttp.JsonContent(body);

    private static HttpContent FormBody<T>(T body) => LocksmithHttp.FormContent(body);

    private static string PathSegment(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ArgumentException("A path parameter must not be empty.", nameof(value));
        }

        return Uri.EscapeDataString(value);
    }

    private static string? QueryValue(string? value) => value;

    private static string? QueryValue(int? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static string? QueryValue(long? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static string? QueryValue(bool? value) => value is null ? null : (value.Value ? "true" : "false");
}
