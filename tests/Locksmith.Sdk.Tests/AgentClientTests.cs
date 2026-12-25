using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Locksmith.Sdk.Agent;
using Locksmith.Sdk.Management;
using Xunit;

namespace Locksmith.Sdk.Tests;

/// <summary>Behaviour the shared scenarios do not reach: concurrency, the refresh margin, encodings, failures.</summary>
public class AgentClientTests
{
    private static readonly DateTimeOffset T0 = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ConcurrentCallersShareOneExchange()
    {
        var exchanges = 0;
        var handler = new FakeHandler(async request =>
        {
            if (request.RequestUri!.AbsolutePath == "/v1/agent-tokens")
            {
                Interlocked.Increment(ref exchanges);
                await Task.Delay(200);
                return Token("tok-1");
            }

            return Json("{\"agent_id\":\"a\",\"grants\":[]}");
        });
        using var client = Client(handler, new ManualClock(T0));

        var calls = Enumerable.Range(0, 8).Select(_ => client.ListGrantsAsync()).ToArray();
        await Task.WhenAll(calls);

        Assert.Equal(1, Volatile.Read(ref exchanges));
        Assert.Equal(8, handler.Calls("/v1/grants"));
    }

    [Fact]
    public async Task RefreshesWithinSixtySecondsOfExpiry()
    {
        var clock = new ManualClock(T0);
        var handler = new FakeHandler(request => Task.FromResult(request.RequestUri!.AbsolutePath == "/v1/agent-tokens"
            ? Token("tok", 120)
            : Json("{\"agent_id\":\"a\",\"grants\":[]}")));
        using var client = Client(handler, clock);

        await client.ListGrantsAsync();
        Assert.Equal(1, handler.Calls("/v1/agent-tokens"));

        clock.Now = T0.AddSeconds(59); // 61 seconds left: still fresh
        await client.ListGrantsAsync();
        Assert.Equal(1, handler.Calls("/v1/agent-tokens"));

        clock.Now = T0.AddSeconds(61); // 59 seconds left: exchange first
        await client.ListGrantsAsync();
        Assert.Equal(2, handler.Calls("/v1/agent-tokens"));
        Assert.Equal(3, handler.Calls("/v1/grants"));
    }

    [Fact]
    public async Task GatewayRefusalForgetsTheTokenWithoutRetrying()
    {
        var grantsCalls = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsolutePath == "/v1/agent-tokens")
            {
                return Task.FromResult(Token("tok"));
            }

            grantsCalls++;
            return Task.FromResult(grantsCalls == 1
                ? Json("{\"error\":\"unauthenticated\",\"request_id\":\"r1\"}", HttpStatusCode.Unauthorized)
                : Json("{\"agent_id\":\"a\",\"grants\":[]}"));
        });
        using var client = Client(handler, new ManualClock(T0));

        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());
        Assert.Equal(401, error.Status);
        Assert.Equal(1, handler.Calls("/v1/grants"));

        await client.ListGrantsAsync();
        Assert.Equal(2, handler.Calls("/v1/agent-tokens"));
    }

    [Theory]
    [InlineData("this secret can only be used on https://api.example.com", "this secret can only be used on https://api.example.com")]
    [InlineData("bad token tok-canary", "bad token " + SecretString.Redacted)]
    public async Task GatewayRefusalSaysWhyWithoutTheToken(string message, string expected)
    {
        var handler = new FakeHandler(request => Task.FromResult(request.RequestUri!.AbsolutePath == "/v1/agent-tokens"
            ? Token("tok-canary")
            : Json("{\"error\":\"no_grant\",\"message\":\"" + message + "\",\"request_id\":\"r1\"}", HttpStatusCode.Forbidden)));
        using var client = Client(handler, new ManualClock(T0));

        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.ListGrantsAsync());

        Assert.Equal("no_grant", error.Error);
        Assert.Equal(expected, error.Detail);
        Assert.EndsWith("(no_grant): " + expected + " [request r1]", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RelaySendsTextAsBodyAndOtherBytesAsBase64()
    {
        var handler = new FakeHandler(request => Task.FromResult(request.RequestUri!.AbsolutePath == "/v1/agent-tokens"
            ? Token("tok")
            : Json("{\"status\":201,\"headers\":[[\"x-a\",\"1\"]],\"body\":\"ok\"}")));
        using var client = Client(handler, new ManualClock(T0));

        var text = await client.RelayAsync(new RelayRequest
        {
            SecretId = "s",
            Version = 1,
            Method = "POST",
            Url = "https://example.test/",
            Body = RelayRequest.TextBody("héllo"),
        });
        await client.RelayAsync(new RelayRequest
        {
            SecretId = "s",
            Version = 1,
            Method = "POST",
            Url = "https://example.test/",
            Body = new byte[] { 0xff, 0x00 },
        });

        var bodies = handler.Bodies("/v1/relay");
        Assert.Equal(2, bodies.Count);
        using (var first = JsonDocument.Parse(bodies[0]))
        {
            Assert.Equal("héllo", first.RootElement.GetProperty("body").GetString());
            Assert.False(first.RootElement.TryGetProperty("body_base64", out _));
            Assert.False(first.RootElement.TryGetProperty("headers", out _));
        }

        using (var second = JsonDocument.Parse(bodies[1]))
        {
            Assert.Equal("/wA=", second.RootElement.GetProperty("body_base64").GetString());
            Assert.False(second.RootElement.TryGetProperty("body", out _));
        }

        Assert.Equal(201, text.Status);
        Assert.Equal("1", text.GetHeader("X-A"));
        Assert.Equal("ok", text.GetBodyText());
    }

    [Fact]
    public async Task ACancelledCallerDoesNotCancelTheSharedExchange()
    {
        var release = new TaskCompletionSource();
        var handler = new FakeHandler(async request =>
        {
            if (IsExchange(request))
            {
                await release.Task;
                return Token("tok");
            }

            return Json(NoGrants);
        });
        using var client = Client(handler, new ManualClock(T0));
        using var cancel = new CancellationTokenSource();

        var first = client.ListGrantsAsync(cancel.Token);
        var second = client.ListGrantsAsync();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        release.SetResult();
        await second;

        Assert.Equal(1, handler.Calls("/v1/agent-tokens"));
    }

    [Fact]
    public async Task ATokenStaleOnArrivalIsUsedOnce()
    {
        var handler = new FakeHandler(request => Task.FromResult(IsExchange(request) ? Token("tok", 30) : Json(NoGrants)));
        using var client = Client(handler, new ManualClock(T0));

        await client.ListGrantsAsync();
        Assert.Equal(1, handler.Calls("/v1/agent-tokens"));
        await client.ListGrantsAsync();
        Assert.Equal(2, handler.Calls("/v1/agent-tokens"));
    }

    [Fact]
    public async Task AFailedExchangeIsTriedAgainByTheNextCall()
    {
        var exchanges = 0;
        var handler = new FakeHandler(request => Task.FromResult(!IsExchange(request) ? Json(NoGrants)
            : ++exchanges == 1 ? Json("{}", HttpStatusCode.ServiceUnavailable) : Token("tok")));
        using var client = Client(handler, new ManualClock(T0));

        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.AuthenticateAsync());
        Assert.Equal(503, error.Status);
        await client.AuthenticateAsync();
        await client.ListGrantsAsync();
        Assert.Equal(2, exchanges);
    }

    [Fact]
    public async Task AGivenTokenIsNeverExchanged()
    {
        var tokens = new Queue<string>(new[] { "given-1", "given-2" });
        var sent = new List<string?>();
        var handler = new FakeHandler(request =>
        {
            sent.Add(request.Headers.Authorization?.Parameter);
            return Task.FromResult(Json(NoGrants));
        });
        using var client = LocksmithAgentClient.FromToken(
            _ => new ValueTask<string>(tokens.Dequeue()),
            new LocksmithAgentClientOptions { GatewayUrl = Url, HttpMessageHandler = handler });

        await client.ListGrantsAsync();
        await client.ListGrantsAsync();

        Assert.Equal(new[] { "given-1", "given-2" }, sent);
        Assert.Equal(0, handler.Calls("/v1/agent-tokens"));
    }

    [Fact]
    public async Task TheGatewayHttpClientSendsTheTokenToTheGatewayOnly()
    {
        var status = HttpStatusCode.Unauthorized;
        var sent = new List<string?>();
        var handler = new FakeHandler(request =>
        {
            if (IsExchange(request))
            {
                return Task.FromResult(Token("tok"));
            }

            sent.Add(request.Headers.Authorization?.ToString());
            return Task.FromResult(Json("{}", status));
        });
        using var client = Client(handler, new ManualClock(T0));
        using var http = client.CreateGatewayHttpClient();

        using var refused = await http.GetAsync(client.McpUrl);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        status = HttpStatusCode.OK;
        using var accepted = await http.PostAsync(client.McpUrl, new StringContent("{}"));
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);

        Assert.Equal(2, handler.Calls("/v1/agent-tokens")); // the 401 dropped the first token
        foreach (var other in new[] { "http://other.test/mcp", "https://locksmith.test/mcp", "http://locksmith.test:81/mcp" })
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => http.GetAsync(other));
        }

        Assert.Equal(new[] { "Bearer tok", "Bearer tok" }, sent);
    }

    [Fact]
    public async Task AnEchoedCredentialIsTakenOutOfErrors()
    {
        static Task<HttpResponseMessage> Echo(HttpRequestMessage request) => Task.FromResult(Json(
            $"{{\"title\":\"Refused\",\"detail\":\"bad token {request.Headers.Authorization?.Parameter ?? "lse_fake-secret"}\"}}", HttpStatusCode.Forbidden));

        using var agent = Client(new FakeHandler(Echo), new ManualClock(T0));
        var exchange = await Assert.ThrowsAsync<LocksmithException>(() => agent.ListGrantsAsync());
        Assert.Equal("bad token [REDACTED]", exchange.Detail);

        using var management = Management(new FakeHandler(Echo));
        var call = await Assert.ThrowsAsync<LocksmithException>(() => management.GetAgentAsync("agt_a"));
        Assert.Equal("bad token [REDACTED]", call.Detail);
        Assert.DoesNotContain("person-token", call.ToString());
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"plaintext\":\"not base64 CANARY!\",\"key_version\":1}")]
    [InlineData("not json CANARY")]
    public async Task AnUnexpectedKmsAnswerIsAnErrorThatDoesNotQuoteIt(string answer)
    {
        var handler = new FakeHandler(request => Task.FromResult(IsExchange(request) ? Token("tok") : Json(answer)));
        using var client = Client(handler, new ManualClock(T0));

        var error = await Assert.ThrowsAsync<LocksmithException>(() => client.Kms.DecryptAsync("kms_a", new byte[] { 1 }));
        Assert.DoesNotContain("CANARY", error.ToString());
        await Assert.ThrowsAsync<LocksmithException>(() => client.Kms.VerifyAsync("kms_a", new byte[] { 1 }, new byte[] { 2 }));
    }

    [Fact]
    public async Task IdsStayInTheirPathSegment()
    {
        var handler = new FakeHandler(request => Task.FromResult(IsExchange(request) ? Token("tok") : Json("{\"signature\":\"AQ==\"}")));
        using var client = Client(handler, new ManualClock(T0));

        await client.Kms.SignAsync("a/../b", new byte[] { 1 });
        Assert.Equal(1, handler.Calls("/v1/kms/keys/a%2F..%2Fb/sign"));
        using var management = Management(handler);
        foreach (var id in new[] { string.Empty, ".", ".." })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.Kms.SignAsync(id, new byte[] { 1 }));
            await Assert.ThrowsAsync<ArgumentException>(() => management.DeleteAgentAsync(id));
        }
    }

    [Fact]
    public async Task TimeoutsAndNetworkFailuresAreLocksmithExceptions()
    {
        using var slow = Management(new FakeHandler(async _ =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5));
            return Json("{}");
        }), TimeSpan.FromMilliseconds(50));
        var timeout = await Assert.ThrowsAsync<LocksmithException>(() => slow.GetAgentAsync("agt_a"));
        Assert.True(timeout.IsTimeout);
        Assert.Equal(0, timeout.Status);

        using var broken = Management(new FakeHandler(_ => throw new HttpRequestException("no route")));
        var network = await Assert.ThrowsAsync<LocksmithException>(() => broken.GetAgentAsync("agt_a"));
        Assert.False(network.IsTimeout);
        Assert.IsType<HttpRequestException>(network.InnerException);
    }

    [Fact]
    public async Task ARepeatedCursorIsAnError()
    {
        var pages = 0;
        using var client = Management(new FakeHandler(_ => Task.FromResult(Json($"{{\"items\":[],\"next\":\"c{pages++ % 2}\"}}"))));

        await Assert.ThrowsAsync<LocksmithException>(async () =>
        {
            await foreach (var agent in Paging.EnumerateAsync((cursor, ct) => client.ListAgentsAsync(cursor: cursor, cancellationToken: ct)))
            {
                Assert.Fail(agent.Id);
            }
        });
        Assert.Equal(3, pages);
    }

    [Fact]
    public async Task BinaryAnswersComeBackAsBytes()
    {
        using var client = Management(new FakeHandler(request =>
        {
            Assert.Equal("application/pkix-crl", request.Headers.Accept.ToString());
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 0x30, 0xff }) });
        }));

        Assert.Equal(new byte[] { 0x30, 0xff }, await client.GetCertificateRevocationListAsync("ca_a"));
    }

    [Fact]
    public void EmptyCredentialsAndBadSettingsAreRefusedAtOnce()
    {
        var good = new LocksmithAgentClientOptions { ControlPlaneUrl = Url, GatewayUrl = Url };
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromEnrollmentSecret(string.Empty, good));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromWorkloadIdentity(string.Empty, "oidc", good));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromWorkloadIdentity("lsw_a", string.Empty, good));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromToken(string.Empty, good));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromEnrollmentSecret("lse_a", new LocksmithAgentClientOptions { GatewayUrl = Url }));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromToken("tok", new LocksmithAgentClientOptions { GatewayUrl = new Uri("ftp://x") }));
        Assert.Throws<ArgumentException>(() => LocksmithAgentClient.FromToken("tok", new LocksmithAgentClientOptions { GatewayUrl = Url, Timeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentException>(() => new LocksmithManagementClient(string.Empty, new LocksmithManagementClientOptions { BaseUrl = Url }));
    }

    [Fact]
    public async Task TheManagementClientReadsTheApiKeyFromTheEnvironment()
    {
        const string Name = "LOCKSMITH_API_KEY";
        var before = System.Environment.GetEnvironmentVariable(Name);
        string? sent = null;
        using var handler = new FakeHandler(request =>
        {
            sent = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"items\":[]}", Encoding.UTF8, "application/json") });
        });
        var options = new LocksmithManagementClientOptions { BaseUrl = Url, HttpMessageHandler = handler };
        try
        {
            System.Environment.SetEnvironmentVariable(Name, "lsuk_from-env");
            using var client = LocksmithManagementClient.FromEnvironment(options);
            await client.ListAgentsAsync();
            Assert.Equal("Bearer lsuk_from-env", sent);
            Assert.DoesNotContain("lsuk_", client.ToString(), StringComparison.Ordinal);
            System.Environment.SetEnvironmentVariable(Name, null);
            Assert.Throws<InvalidOperationException>(() => LocksmithManagementClient.FromEnvironment(options));
        }
        finally
        {
            System.Environment.SetEnvironmentVariable(Name, before);
        }
    }

    [Fact]
    public void SecretStringIsRedactedInEveryForm()
    {
        var secret = new SecretString("CANARY-person-token-2d8c");
        Assert.Equal("[REDACTED]", secret.ToString());
        Assert.Equal("\"[REDACTED]\"", JsonSerializer.Serialize(secret));
        Assert.Equal("CANARY-person-token-2d8c", secret.Reveal());
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<SecretString>("\"x\""));
    }

    [Fact]
    public void GeneratedRecordsRedactCredentials()
    {
        var canary = Fixtures.Canary;
        var forms = new[]
        {
            new Management.AgentTokenRequest { EnrollmentSecret = canary["enrollment_secret"] }.ToString(),
            new Management.WorkloadTokenRequest { Policy = "lsw_x", Token = canary["oidc_token"] }.ToString(),
            new Management.AgentToken { AccessToken = canary["agent_token"], TokenType = "Bearer", ExpiresIn = 900, ExpiresAt = T0 }.ToString(),
        };
        foreach (var form in forms)
        {
            Assert.Contains("[REDACTED]", form);
            foreach (var value in canary.Values)
            {
                Assert.DoesNotContain(value, form);
            }
        }
    }

    private const string NoGrants = "{\"agent_id\":\"a\",\"grants\":[]}";

    private static readonly Uri Url = new("http://locksmith.test");

    private static LocksmithManagementClient Management(HttpMessageHandler handler, TimeSpan? timeout = null) =>
        new("person-token", new LocksmithManagementClientOptions { BaseUrl = Url, HttpMessageHandler = handler, Timeout = timeout });

    private static LocksmithAgentClient Client(FakeHandler handler, TimeProvider clock)
    {
        return LocksmithAgentClient.FromEnrollmentSecret("lse_fake-secret", new LocksmithAgentClientOptions
        {
            ControlPlaneUrl = Url,
            GatewayUrl = Url,
            HttpMessageHandler = handler,
            TimeProvider = clock,
        });
    }

    // expires_at is wrong on purpose: only expires_in counts.
    private static HttpResponseMessage Token(string token, int expiresIn = 900) =>
        Json($"{{\"access_token\":\"{token}\",\"token_type\":\"Bearer\",\"expires_in\":{expiresIn},\"expires_at\":\"2000-01-01T00:00:00Z\"}}");

    private static bool IsExchange(HttpRequestMessage request) => request.RequestUri!.AbsolutePath == "/v1/agent-tokens";

    private static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class ManualClock : TimeProvider
    {
        public ManualClock(DateTimeOffset now)
        {
            Now = now;
        }

        public DateTimeOffset Now { get; set; }

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, Task<HttpResponseMessage>> _respond;
        private readonly List<(string Path, string Body)> _seen = new();

        public FakeHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond)
        {
            _respond = respond;
        }

        public int Calls(string path)
        {
            lock (_seen)
            {
                return _seen.Count(entry => entry.Path == path);
            }
        }

        public List<string> Bodies(string path)
        {
            lock (_seen)
            {
                return _seen.Where(entry => entry.Path == path).Select(entry => entry.Body).ToList();
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (_seen)
            {
                _seen.Add((request.RequestUri!.AbsolutePath, body));
            }

            return await _respond(request).WaitAsync(cancellationToken);
        }
    }
}
