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

    internal static async Task<byte[]> ReadBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        return await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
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
