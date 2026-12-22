using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Locksmith.Sdk;

/// <summary>Transport helpers shared by the management and agent clients.</summary>
internal static class LocksmithHttp
{
    internal static readonly JsonSerializerOptions JsonOptions = new();

    /// <summary>Joins a base URL (which may have a path) with an absolute API path and a query.</summary>
    internal static Uri BuildUri(Uri baseUrl, string path, IReadOnlyList<KeyValuePair<string, string?>>? query)
    {
        var url = new StringBuilder(baseUrl.AbsoluteUri.TrimEnd('/'));
        url.Append(path);
        if (query is not null)
        {
            var first = true;
            foreach (var pair in query)
            {
                if (pair.Value is null)
                {
                    continue;
                }

                url.Append(first ? '?' : '&');
                url.Append(Uri.EscapeDataString(pair.Key)).Append('=').Append(Uri.EscapeDataString(pair.Value));
                first = false;
            }
        }

        return new Uri(url.ToString(), UriKind.Absolute);
    }

    /// <summary>
    /// A JSON body with a known length. (Streaming JSON content would be sent chunked, which some
    /// servers and proxies do not read.)
    /// </summary>
    internal static HttpContent JsonContent<T>(T value)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }

    /// <summary>An <c>application/x-www-form-urlencoded</c> body from a record's JSON properties.</summary>
    internal static HttpContent FormContent<T>(T value)
    {
        var element = JsonSerializer.SerializeToElement(value, JsonOptions);
        var fields = new List<KeyValuePair<string?, string?>>();
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                switch (property.Value.ValueKind)
                {
                    case JsonValueKind.Null:
                    case JsonValueKind.Undefined:
                        break;
                    case JsonValueKind.String:
                        fields.Add(new KeyValuePair<string?, string?>(property.Name, property.Value.GetString()));
                        break;
                    default:
                        fields.Add(new KeyValuePair<string?, string?>(property.Name, property.Value.GetRawText()));
                        break;
                }
            }
        }

        return new FormUrlEncodedContent(fields);
    }

    /// <summary>
    /// One escaped path segment. An empty or dot segment is refused: <see cref="Uri"/> would resolve
    /// it, and the call would reach another resource.
    /// </summary>
    internal static string PathSegment(string value) => value is null or "" or "." or ".."
        ? throw new ArgumentException("An id must not be empty, \".\" or \"..\".", nameof(value))
        : Uri.EscapeDataString(value);

    /// <summary>How long a call may take unless the options say otherwise.</summary>
    internal static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// An HTTP client that never follows a redirect, because a 307 would send the request, and the
    /// credential in it, to another address. Timeouts are the caller's: see <see cref="SendAsync"/>.
    /// It disposes the handler only when that is not the caller's.
    /// </summary>
    internal static HttpClient CreateClient(HttpMessageHandler? handler) =>
        new(WithoutRedirects(handler), disposeHandler: handler is null) { Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>The given handler with redirects turned off, or a new one.</summary>
    internal static HttpMessageHandler WithoutRedirects(HttpMessageHandler? handler)
    {
        if (handler is null)
        {
            return new SocketsHttpHandler { AllowAutoRedirect = false };
        }

        var inner = handler;
        while (inner is DelegatingHandler { InnerHandler: not null } outer)
        {
            inner = outer.InnerHandler;
        }

        try
        {
            switch (inner)
            {
                case SocketsHttpHandler { AllowAutoRedirect: true } sockets:
                    sockets.AllowAutoRedirect = false;
                    break;
                case HttpClientHandler { AllowAutoRedirect: true } client:
                    client.AllowAutoRedirect = false;
                    break;
            }
        }
        catch (InvalidOperationException e)
        {
            throw new ArgumentException("The HTTP handler is already in use and follows redirects. Set AllowAutoRedirect to false on it.", nameof(handler), e);
        }

        return handler;
    }

    /// <summary>
    /// Sends a request and reads its whole body. An error status, a network failure and a timeout
    /// raise <see cref="LocksmithException"/>; the caller's own cancellation stays an
    /// <see cref="OperationCanceledException"/>. Anything in <paramref name="held"/> is kept out of the error.
    /// </summary>
    internal static async Task<byte[]> SendAsync(
        HttpClient http, HttpRequestMessage request, string api, TimeSpan timeout, string? held, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseContentRead, deadline.Token).ConfigureAwait(false);
            var body = await response.Content.ReadAsByteArrayAsync(deadline.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw LocksmithException.FromResponse(api, (int)response.StatusCode, body, held);
            }

            return body;
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LocksmithException($"Locksmith {api} did not answer in time", new TimeoutException($"No answer within {timeout.TotalSeconds} seconds.", e));
        }
        catch (Exception e) when (e is HttpRequestException or System.IO.IOException)
        {
            throw new LocksmithException($"Locksmith {api} could not be reached", e);
        }
    }

    /// <summary>Checks an absolute http or https base URL.</summary>
    internal static Uri BaseUrl(Uri? url, string name)
    {
        if (url is null || !url.IsAbsoluteUri || (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException($"{name} must be an absolute http or https URL.", name);
        }

        return url;
    }

    /// <summary>Checks a timeout option and fills in the default.</summary>
    internal static TimeSpan TimeoutOrDefault(TimeSpan? timeout)
    {
        var value = timeout ?? DefaultTimeout;
        if (value <= TimeSpan.Zero && value != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentException("Timeout must be positive, or Timeout.InfiniteTimeSpan.", nameof(timeout));
        }

        return value;
    }

    /// <summary>A token provider that always gives this token.</summary>
    internal static Func<CancellationToken, ValueTask<string>> FixedToken(string token, string name)
    {
        if (string.IsNullOrEmpty(token))
        {
            throw new ArgumentException("The token is empty.", name);
        }

        var secret = new SecretString(token);
        return _ => new ValueTask<string>(secret.Reveal());
    }

    /// <summary>Asks a token provider for a token and refuses an empty one.</summary>
    internal static async Task<string> ReadTokenAsync(Func<CancellationToken, ValueTask<string>> provider, string what, CancellationToken cancellationToken)
    {
        var token = await provider(cancellationToken).ConfigureAwait(false);
        return string.IsNullOrEmpty(token)
            ? throw new InvalidOperationException($"The {what} provider returned no token.")
            : token;
    }

    /// <summary>
    /// Reads a success body. A body that does not parse raises <see cref="LocksmithException"/>
    /// without the parser's message, since that can quote the body.
    /// </summary>
    internal static T ParseJson<T>(byte[] body, string api, int status)
    {
        T? value;
        try
        {
            value = JsonSerializer.Deserialize<T>(body, JsonOptions);
        }
        catch (JsonException)
        {
            throw new LocksmithException($"Locksmith {api} returned HTTP {status} with a body that is not the expected JSON", status);
        }
        catch (NotSupportedException)
        {
            throw new LocksmithException($"Locksmith {api} returned HTTP {status} with a body that is not the expected JSON", status);
        }

        if (value is null)
        {
            throw new LocksmithException($"Locksmith {api} returned HTTP {status} with an empty body", status);
        }

        return value;
    }
}
