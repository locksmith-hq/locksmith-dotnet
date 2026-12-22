using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Locksmith.Sdk.Agent;
using Locksmith.Sdk.Management;
using Xunit;

namespace Locksmith.Sdk.Tests;

/// <summary>
/// Runs one scenario's flow with the SDK against a mock server and asserts its results. Returns
/// every text the SDK produced along the way (error messages, exception and object string forms,
/// JSON forms), so the canary test can look for leaks in them.
/// </summary>
internal static class ScenarioRunner
{
    private const string SecretId = "0190d8a4-0000-7000-8000-000000000001";

    public static async Task<List<string>> RunAsync(string scenario, Uri baseUrl)
    {
        var texts = new List<string>();
        switch (scenario)
        {
            case "agent-relay":
                await AgentRelay(baseUrl, texts);
                break;
            case "agent-token-refresh":
                await AgentTokenRefresh(baseUrl, texts);
                break;
            case "aws-credentials":
                await AwsCredentialsScenario(baseUrl, texts);
                break;
            case "bad-request-reason":
                await BadRequestReason(baseUrl, texts);
                break;
            case "enrollment-refused":
                await EnrollmentRefused(baseUrl, texts);
                break;
            case "gateway-unauthenticated":
                await GatewayUnauthenticated(baseUrl, texts);
                break;
            case "kms-encrypt":
                await KmsEncrypt(baseUrl, texts);
                break;
            case "kms-sign":
                await KmsSign(baseUrl, texts);
                break;
            case "management-org-header":
                await ManagementOrgHeader(baseUrl, texts);
                break;
            case "management-paging":
                await ManagementPaging(baseUrl, texts);
                break;
            case "management-problem":
                await ManagementProblem(baseUrl, texts);
                break;
            case "mcp-upstreams":
                await McpUpstreams(baseUrl, texts);
                break;
            case "redirect-refused":
                await RedirectRefused(baseUrl, texts);
                break;
            case "relay-binary":
                await RelayBinary(baseUrl, texts);
                break;
            case "relay-refused":
                await RelayRefused(baseUrl, texts);
                break;
            case "token-rejected":
                await TokenRejected(baseUrl, texts);
                break;
            case "workload-token":
                await WorkloadToken(baseUrl, texts);
                break;
            default:
                throw new InvalidOperationException($"no runner for scenario {scenario}; add one to ScenarioRunner");
        }

        return texts;
    }

    private static LocksmithAgentClientOptions AgentOptions(Uri baseUrl) => new()
    {
        ControlPlaneUrl = baseUrl,
        GatewayUrl = baseUrl,
        HttpMessageHandler = TestHttp.Handler(),
    };

    private static LocksmithAgentClient EnrolledAgent(Uri baseUrl, List<string> texts)
    {
        var options = AgentOptions(baseUrl);
        var client = LocksmithAgentClient.FromEnrollmentSecret(Fixtures.Canary["enrollment_secret"], options);
        AddForms(texts, options);
        AddForms(texts, client);
        return client;
    }

    private static LocksmithManagementClient Management(Uri baseUrl, List<string> texts, string? orgId = null)
    {
        var options = new LocksmithManagementClientOptions { BaseUrl = baseUrl, OrgId = orgId, HttpMessageHandler = TestHttp.Handler() };
        var client = new LocksmithManagementClient(Fixtures.Canary["person_token"], options);
        AddForms(texts, options);
        AddForms(texts, client);
        return client;
    }

    /// <summary>The string form and the JSON form of an object.</summary>
    private static void AddForms(List<string> texts, object value)
    {
        texts.Add(value.ToString() ?? string.Empty);
        texts.Add(JsonSerializer.Serialize(value, value.GetType()));
    }

    private static void AddError(List<string> texts, Exception error)
    {
        texts.Add(error.Message);
        texts.Add(error.ToString());
    }

    private static async Task AgentRelay(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var grants = await client.ListGrantsAsync();
        AddForms(texts, grants);
        Assert.Equal("0190d8a4-0000-7000-8000-0000000000a1", grants.AgentId);
        var grant = Assert.Single(grants.Grants);
        AddForms(texts, grant);
        Assert.Equal(SecretId, grant.SecretId);
        Assert.Equal("sec_openai", grant.PublicId);
        Assert.Equal("OPENAI_API_KEY", grant.SecretName);
        Assert.Equal("relay", grant.Mode);
        Assert.Null(grant.ExpiresAt);
        Assert.Equal("https://api.openai.com", grant.AllowedOrigin);
        Assert.Equal(3L, grant.CurrentVersion);

        var request = new RelayRequest
        {
            SecretId = grant.SecretId,
            Version = grant.CurrentVersion ?? 0,
            Method = "POST",
            Url = "https://api.openai.com/v1/chat/completions",
            Headers = new[] { new KeyValuePair<string, string>("content-type", "application/json") },
            Body = RelayRequest.TextBody("{\"model\":\"x\"}"),
        };
        texts.Add(request.ToString());
        var response = await client.RelayAsync(request);
        AddForms(texts, response);
        Assert.Equal(200, response.Status);
        Assert.True(response.IsSuccessStatusCode);
        Assert.Equal("application/json", response.GetHeader("Content-Type"));
        Assert.Equal("{\"id\":\"chatcmpl-1\",\"key\":\"[REDACTED]\"}", response.GetBodyText());
    }

    private static async Task AgentTokenRefresh(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        // The first token arrives with too little life left: it serves this call ...
        AddForms(texts, await client.ListGrantsAsync());
        AddForms(texts, client);
        // ... and the next one exchanges again first.
        var grants = await client.ListGrantsAsync();
        AddForms(texts, grants);
        Assert.Empty(grants.Grants);
    }

    private static async Task AwsCredentialsScenario(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var request = new AwsCredentialsRequest { RoleArn = "arn:aws:iam::000000000000:role/deploy", DurationSecs = 900 };
        AddForms(texts, request);
        var credentials = await client.GetAwsCredentialsAsync(request);
        AddForms(texts, credentials);
        Assert.Equal(1, credentials.Version);
        Assert.Equal("ASIAEXAMPLE", credentials.AccessKeyId);
        Assert.Equal(new DateTimeOffset(2099, 1, 1, 0, 15, 0, TimeSpan.Zero), credentials.Expiration);
        // The values are there for the caller who asks for them explicitly ...
        Assert.Equal(Fixtures.Canary["aws_secret"], credentials.SecretAccessKey.Reveal());
        Assert.Equal(Fixtures.Canary["aws_session"], credentials.SessionToken.Reveal());
        using var processJson = JsonDocument.Parse(credentials.ToCredentialProcessJson());
        Assert.Equal(Fixtures.Canary["aws_secret"], processJson.RootElement.GetProperty("SecretAccessKey").GetString());
        Assert.Equal("2099-01-01T00:15:00Z", processJson.RootElement.GetProperty("Expiration").GetString());
        // ... and in no string or JSON form (checked by the canary test through `texts`).
        AddForms(texts, credentials.SecretAccessKey);
        AddForms(texts, credentials.SessionToken);
    }

    private static async Task EnrollmentRefused(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());
        AddError(texts, error);
        Assert.Equal(401, error.Status);
        Assert.Equal("Unauthorized", error.Title);
        Assert.Equal("invalid enrollment secret", error.Detail);
        AddForms(texts, client);
    }

    private static async Task GatewayUnauthenticated(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());
        AddError(texts, error);
        Assert.Equal(401, error.Status);
        Assert.Equal("unauthenticated", error.Error);
        Assert.Equal("req-401", error.RequestId);
        AddForms(texts, client);
    }

    private static async Task ManagementOrgHeader(Uri baseUrl, List<string> texts)
    {
        // This one signs in with a token callback, the other management scenarios with a string.
        var options = new LocksmithManagementClientOptions { BaseUrl = baseUrl, OrgId = "org_team", HttpMessageHandler = TestHttp.Handler() };
        var personToken = Fixtures.Canary["person_token"];
        using var client = new LocksmithManagementClient(_ => new ValueTask<string>(personToken), options);
        AddForms(texts, options);
        AddForms(texts, client);
        var agent = await client.GetAgentAsync("agt_a");
        AddForms(texts, agent);
        Assert.Equal("agt_a", agent.Id);
        Assert.Equal("a", agent.Name);
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero), agent.CreatedAt);
    }

    private static async Task ManagementPaging(Uri baseUrl, List<string> texts)
    {
        using var client = Management(baseUrl, texts);
        var ids = new List<string>();
        await foreach (var agent in Paging.EnumerateAsync((cursor, ct) =>
            client.ListAgentsAsync(limit: 2, cursor: cursor, cancellationToken: ct)))
        {
            AddForms(texts, agent);
            ids.Add(agent.Id);
        }

        Assert.Equal(new[] { "agt_a", "agt_b", "agt_c" }, ids);
    }

    private static async Task ManagementProblem(Uri baseUrl, List<string> texts)
    {
        using var client = Management(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.GetAgentAsync("agt_missing"));
        AddError(texts, error);
        Assert.Equal(404, error.Status);
        Assert.Equal("Not Found", error.Title);
        Assert.Equal("no such agent", error.Detail);
    }

    private static async Task RelayBinary(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var response = await client.RelayAsync(new RelayRequest
        {
            SecretId = SecretId,
            Version = 3,
            Method = "GET",
            Url = "https://api.openai.com/v1/files/file-1/content",
        });
        AddForms(texts, response);
        Assert.Equal(404, response.Status);
        Assert.False(response.IsSuccessStatusCode);
        Assert.Equal(new byte[] { 0x00, 0x01, 0x02, 0xff }, response.Body);
        Assert.Equal("application/octet-stream", response.GetHeader("content-type"));
    }

    private static async Task RelayRefused(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.RelayAsync(new RelayRequest
        {
            SecretId = SecretId,
            Version = 3,
            Method = "GET",
            Url = "https://api.openai.com/v1/models",
        }));
        AddError(texts, error);
        Assert.Equal(403, error.Status);
        Assert.Equal("no_grant", error.Error);
        Assert.Equal("req-403", error.RequestId);
    }

    private static async Task WorkloadToken(Uri baseUrl, List<string> texts)
    {
        var options = AgentOptions(baseUrl);
        using var client = LocksmithAgentClient.FromWorkloadIdentity("lsw_ci_deploy", Fixtures.Canary["oidc_token"], options);
        AddForms(texts, client);
        var grants = await client.ListGrantsAsync();
        AddForms(texts, grants);
        var grant = Assert.Single(grants.Grants);
        Assert.Equal(SecretId, grant.SecretId);
        AddForms(texts, client);
    }

    private static async Task BadRequestReason(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() =>
            client.GetAwsCredentialsAsync(new AwsCredentialsRequest { RoleArn = "not-an-arn" }));
        AddError(texts, error);
        Assert.Equal(400, error.Status);
        Assert.Equal("bad_request", error.Error);
        Assert.Equal("role_arn", error.Reason);
        Assert.Equal("req-400", error.RequestId);
    }

    private static async Task KmsEncrypt(Uri baseUrl, List<string> texts)
    {
        const string key = "kms_orders";
        using var client = EnrolledAgent(baseUrl, texts);
        var plaintext = Encoding.UTF8.GetBytes(Fixtures.Canary["kms_plaintext"]);
        var context = Encoding.UTF8.GetBytes("order=42");

        var encrypted = await client.Kms.EncryptAsync(key, plaintext, context);
        AddForms(texts, encrypted);
        Assert.Equal(1, encrypted.KeyVersion);
        Assert.Null(encrypted.SourceKeyVersion);

        var decrypted = await client.Kms.DecryptAsync(key, encrypted.Ciphertext, context);
        AddForms(texts, decrypted);
        Assert.Equal(plaintext, decrypted.Plaintext);

        var again = await client.Kms.ReEncryptAsync(key, encrypted.Ciphertext, context, Encoding.UTF8.GetBytes("order=43"));
        AddForms(texts, again);
        Assert.Equal(2, again.KeyVersion);
        Assert.Equal(1, again.SourceKeyVersion);

        var dataKey = await client.Kms.GenerateDataKeyAsync(key);
        AddForms(texts, dataKey);
        Assert.Equal(Fixtures.Canary["kms_data_key"], Encoding.UTF8.GetString(dataKey.Plaintext));
        Assert.NotEmpty(dataKey.Ciphertext);
    }

    private static async Task KmsSign(Uri baseUrl, List<string> texts)
    {
        const string key = "kms_orders";
        using var client = EnrolledAgent(baseUrl, texts);
        var message = Encoding.UTF8.GetBytes("release-1.2.3");

        var signature = await client.Kms.SignAsync(key, message);
        AddForms(texts, signature);
        Assert.True(await client.Kms.VerifyAsync(key, message, signature.Signature));

        var mac = await client.Kms.GenerateMacAsync(key, message);
        AddForms(texts, mac);
        Assert.False(await client.Kms.VerifyMacAsync(key, message, mac.Mac));
    }

    private static async Task McpUpstreams(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        Assert.Equal(new[] { "github", "linear" }, await client.ListMcpUpstreamsAsync());
        Assert.Equal(new Uri(baseUrl, "/mcp"), client.McpUrl);
    }

    private static async Task RedirectRefused(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());
        AddError(texts, error);
        Assert.Equal(307, error.Status);
    }

    private static async Task TokenRejected(Uri baseUrl, List<string> texts)
    {
        using var client = EnrolledAgent(baseUrl, texts);
        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());
        AddError(texts, error);
        Assert.Equal(401, error.Status);
        var grants = await client.ListGrantsAsync();
        AddForms(texts, grants);
        Assert.Empty(grants.Grants);
    }
}
