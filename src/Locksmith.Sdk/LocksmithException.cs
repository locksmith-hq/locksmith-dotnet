using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;

namespace Locksmith.Sdk;

/// <summary>
/// A Locksmith API answered with an error, or with a response the SDK could not read.
/// From the control plane it carries the problem's <see cref="Title"/> and <see cref="Detail"/>
/// (RFC 9457); from the gateway the error slug in <see cref="Error"/> and the
/// <see cref="RequestId"/>. The SDK never retries; the message never contains a credential.
/// </summary>
public sealed class LocksmithException : Exception
{
    private const int MaxFieldLength = 500;

    internal LocksmithException(string message, int status)
        : base(message)
    {
        Status = status;
    }

    private LocksmithException(string message, int status, string? title, string? detail, string? error, string? requestId, string? reason)
        : base(message)
    {
        Status = status;
        Title = title;
        Detail = detail;
        Error = error;
        RequestId = requestId;
        Reason = reason;
    }

    /// <summary>The HTTP status of the response (0 when there was no usable response).</summary>
    public int Status { get; }

    /// <summary>The problem's title (control plane).</summary>
    public string? Title { get; }

    /// <summary>The problem's detail (control plane), or an OAuth error description.</summary>
    public string? Detail { get; }

    /// <summary>The error slug, such as <c>no_grant</c> or <c>unauthenticated</c> (gateway).</summary>
    public string? Error { get; }

    /// <summary>The gateway's request id, for support and the audit log.</summary>
    public string? RequestId { get; }

    /// <summary>For <c>bad_request</c>: which check failed.</summary>
    public string? Reason { get; }

    /// <summary>
    /// Builds the exception from an error response body. Only known fields are read, each is
    /// shortened, and any of <paramref name="scrub"/> that appears in them is replaced, so neither
    /// the raw body nor a credential reaches the message.
    /// </summary>
    internal static LocksmithException FromResponse(string api, int status, byte[] body, IReadOnlyList<string>? scrub = null)
    {
        string? title = null, detail = null, error = null, requestId = null, reason = null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var root = doc.RootElement;
                title = Field(root, "title", scrub);
                detail = Field(root, "detail", scrub) ?? Field(root, "error_description", scrub);
                error = Field(root, "error", scrub);
                requestId = Field(root, "request_id", scrub);
                reason = Field(root, "reason", scrub);
            }
        }
        catch (JsonException)
        {
            // Not JSON: the status alone describes the failure.
        }

        var message = new StringBuilder();
        message.Append("Locksmith ").Append(api).Append(" returned HTTP ").Append(status);
        if (title is not null)
        {
            message.Append(' ').Append(title);
        }

        if (error is not null)
        {
            message.Append(" (").Append(error).Append(')');
        }

        if (reason is not null)
        {
            message.Append(", reason ").Append(reason);
        }

        if (detail is not null)
        {
            message.Append(": ").Append(detail);
        }

        if (requestId is not null)
        {
            message.Append(" [request ").Append(requestId).Append(']');
        }

        return new LocksmithException(message.ToString(), status, title, detail, error, requestId, reason);
    }

    private static string? Field(JsonElement root, string name, IReadOnlyList<string>? scrub)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var text = value.GetString();
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        if (scrub is not null)
        {
            foreach (var secret in scrub)
            {
                if (!string.IsNullOrEmpty(secret))
                {
                    text = text.Replace(secret, SecretString.Redacted, StringComparison.Ordinal);
                }
            }
        }

        return text.Length > MaxFieldLength ? text.Substring(0, MaxFieldLength) + "..." : text;
    }
}
