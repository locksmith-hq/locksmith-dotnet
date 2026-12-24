using System;
using System.Text;
using System.Text.Json;

namespace Locksmith.Sdk;

/// <summary>
/// A Locksmith API answered with an error or with a response the SDK could not read, or could not
/// be reached (<see cref="Status"/> is then 0 and <see cref="IsTimeout"/> says whether time ran out).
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

    internal LocksmithException(string message, Exception inner)
        : base(message, inner)
    {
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

    /// <summary>Whether the call took longer than the client's <c>Timeout</c>.</summary>
    public bool IsTimeout => InnerException is TimeoutException;

    /// <summary>The problem's title (control plane).</summary>
    public string? Title { get; }

    /// <summary>The problem's detail (control plane), the gateway's explanation of a refusal, or an OAuth error description.</summary>
    public string? Detail { get; }

    /// <summary>The error slug, such as <c>no_grant</c> or <c>unauthenticated</c> (gateway).</summary>
    public string? Error { get; }

    /// <summary>The gateway's request id, for support and the audit log.</summary>
    public string? RequestId { get; }

    /// <summary>For <c>bad_request</c>: which check failed.</summary>
    public string? Reason { get; }

    /// <summary>
    /// Builds the exception from an error response body. Only known fields are read, each is
    /// shortened, and <paramref name="held"/>, the credential the call carried, is replaced, so neither
    /// the raw body nor a credential reaches the message.
    /// </summary>
    internal static LocksmithException FromResponse(string api, int status, byte[] body, string? held = null)
    {
        string? title = null, detail = null, error = null, requestId = null, reason = null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var root = doc.RootElement;
                title = Field(root, "title", held);
                detail = Field(root, "detail", held) ?? Field(root, "error_description", held) ?? Field(root, "message", held);
                error = Field(root, "error", held);
                requestId = Field(root, "request_id", held);
                reason = Field(root, "reason", held);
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

    private static string? Field(JsonElement root, string name, string? held)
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

        if (!string.IsNullOrEmpty(held))
        {
            text = text.Replace(held, SecretString.Redacted, StringComparison.Ordinal);
        }

        return text.Length > MaxFieldLength ? text.Substring(0, MaxFieldLength) + "..." : text;
    }
}
