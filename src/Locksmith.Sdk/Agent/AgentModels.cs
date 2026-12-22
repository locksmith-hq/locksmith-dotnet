using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Locksmith.Sdk.Agent;

/// <summary>One of the calling agent's grants (names and ids, never a value).</summary>
public sealed record Grant
{
    /// <summary>The secret's id; pass it to <see cref="LocksmithAgentClient.RelayAsync"/>.</summary>
    [JsonPropertyName("secret_id")]
    public string SecretId { get; init; } = string.Empty;

    /// <summary>The secret's public id (<c>sec_...</c>), as the console shows it.</summary>
    [JsonPropertyName("public_id")]
    public string? PublicId { get; init; }

    /// <summary>The secret's name.</summary>
    [JsonPropertyName("secret_name")]
    public string SecretName { get; init; } = string.Empty;

    /// <summary>The name of the secret's project.</summary>
    [JsonPropertyName("project")]
    public string? Project { get; init; }

    /// <summary>The name of the secret's environment; with <see cref="Project"/>, tells apart two keys with one name.</summary>
    [JsonPropertyName("environment")]
    public string? Environment { get; init; }

    /// <summary>How the grant may be used, for example <c>relay</c>.</summary>
    [JsonPropertyName("mode")]
    public string Mode { get; init; } = string.Empty;

    /// <summary>When the grant ends; null when it does not.</summary>
    [JsonPropertyName("expires_at")]
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>The origin the gateway sends the secret to; null when it has no binding for it.</summary>
    [JsonPropertyName("allowed_origin")]
    public string? AllowedOrigin { get; init; }

    /// <summary>The secret's newest version, when known.</summary>
    [JsonPropertyName("current_version")]
    public long? CurrentVersion { get; init; }
}

/// <summary>The calling agent's unexpired grants.</summary>
public sealed record GrantList
{
    /// <summary>The agent's id.</summary>
    [JsonPropertyName("agent_id")]
    public string AgentId { get; init; } = string.Empty;

    /// <summary>The grants.</summary>
    [JsonPropertyName("grants")]
    public IReadOnlyList<Grant> Grants { get; init; } = Array.Empty<Grant>();
}

/// <summary>One HTTP call for the gateway to send with a granted secret injected.</summary>
public sealed class RelayRequest
{
    /// <summary>The grant's secret id.</summary>
    public required string SecretId { get; init; }

    /// <summary>The secret version to inject (a grant's <see cref="Grant.CurrentVersion"/>).</summary>
    public required long Version { get; init; }

    /// <summary>The HTTP method, for example <c>GET</c>.</summary>
    public string Method { get; init; } = "GET";

    /// <summary>The upstream URL; its origin must match the secret's binding.</summary>
    public required string Url { get; init; }

    /// <summary>
    /// Request headers, in order. <c>Authorization</c>, <c>Proxy-Authorization</c> and
    /// <c>Cookie</c> are refused by the gateway, which adds the credential itself.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>
    /// The request body, if any. A body that is valid UTF-8 is sent as text (<c>body</c>),
    /// anything else as base64 (<c>body_base64</c>); either way the upstream gets these bytes.
    /// </summary>
    public byte[]? Body { get; init; }

    /// <summary>A UTF-8 body from text.</summary>
    public static byte[] TextBody(string text) => Encoding.UTF8.GetBytes(text);

    /// <inheritdoc/>
    public override string ToString() =>
        $"RelayRequest {{ SecretId = {SecretId}, Version = {Version}, Method = {Method}, Headers = {Headers.Count}, Body = {Body?.Length ?? 0} bytes }}";
}

/// <summary>
/// The upstream's answer, redacted by the gateway. <see cref="Status"/> is the upstream's status,
/// which may itself be an error: that is data, not an exception.
/// </summary>
public sealed class RelayResponse
{
    internal RelayResponse(int status, IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body)
    {
        Status = status;
        Headers = headers;
        Body = body;
    }

    /// <summary>The upstream's HTTP status.</summary>
    public int Status { get; }

    /// <summary>The upstream's response headers, in order.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; }

    /// <summary>The response body as bytes, decoded from <c>body</c> or <c>body_base64</c>.</summary>
    public byte[] Body { get; }

    /// <summary>Whether <see cref="Status"/> is 2xx.</summary>
    public bool IsSuccessStatusCode => Status >= 200 && Status <= 299;

    /// <summary>The body decoded as UTF-8.</summary>
    public string GetBodyText() => Encoding.UTF8.GetString(Body);

    /// <summary>The first header with this name (case-insensitive), or null.</summary>
    public string? GetHeader(string name)
    {
        foreach (var header in Headers)
        {
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return header.Value;
            }
        }

        return null;
    }

    /// <inheritdoc/>
    public override string ToString() => $"RelayResponse {{ Status = {Status}, Headers = {Headers.Count}, Body = {Body.Length} bytes }}";
}

/// <summary>What AWS credentials to ask for. Give a role ARN or a secret id.</summary>
public sealed class AwsCredentialsRequest
{
    /// <summary>The bound role, instead of <see cref="SecretId"/>.</summary>
    public string? RoleArn { get; init; }

    /// <summary>The binding's base-credential secret.</summary>
    public string? SecretId { get; init; }

    /// <summary>Requested lifetime in seconds; default 900, clamped to the grant and binding.</summary>
    public int? DurationSecs { get; init; }

    /// <inheritdoc/>
    public override string ToString() => $"AwsCredentialsRequest {{ RoleArn = {RoleArn}, SecretId = {SecretId}, DurationSecs = {DurationSecs} }}";
}

/// <summary>
/// Short-lived AWS credentials. The secret key and session token are <see cref="SecretString"/>s;
/// <see cref="ToCredentialProcessJson"/> writes the AWS CLI <c>credential_process</c> document.
/// </summary>
public sealed class AwsCredentials
{
    internal AwsCredentials(int version, string accessKeyId, SecretString secretAccessKey, SecretString sessionToken, DateTimeOffset expiration)
    {
        Version = version;
        AccessKeyId = accessKeyId;
        SecretAccessKey = secretAccessKey;
        SessionToken = sessionToken;
        Expiration = expiration;
    }

    /// <summary>Always 1.</summary>
    public int Version { get; }

    /// <summary>The access key id.</summary>
    public string AccessKeyId { get; }

    /// <summary>The secret access key.</summary>
    public SecretString SecretAccessKey { get; }

    /// <summary>The session token.</summary>
    public SecretString SessionToken { get; }

    /// <summary>When the credentials stop working.</summary>
    public DateTimeOffset Expiration { get; }

    /// <summary>
    /// The credentials, secrets included, in the AWS CLI <c>credential_process</c> format. Write it
    /// only to the process that asked for it.
    /// </summary>
    public string ToCredentialProcessJson()
    {
        var payload = new CredentialProcessPayload
        {
            Version = Version,
            AccessKeyId = AccessKeyId,
            SecretAccessKey = SecretAccessKey.Reveal(),
            SessionToken = SessionToken.Reveal(),
            Expiration = Expiration.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
        };
        return JsonSerializer.Serialize(payload, LocksmithHttp.JsonOptions);
    }

    /// <inheritdoc/>
    public override string ToString() =>
        $"AwsCredentials {{ Version = {Version}, AccessKeyId = {AccessKeyId}, SecretAccessKey = {SecretString.Redacted}, SessionToken = {SecretString.Redacted}, Expiration = {Expiration:O} }}";

    private sealed class CredentialProcessPayload
    {
        public int Version { get; set; }

        public string AccessKeyId { get; set; } = string.Empty;

        public string SecretAccessKey { get; set; } = string.Empty;

        public string SessionToken { get; set; } = string.Empty;

        public string Expiration { get; set; } = string.Empty;
    }
}
