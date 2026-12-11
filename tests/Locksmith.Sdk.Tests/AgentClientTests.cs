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
using Xunit;

namespace Locksmith.Sdk.Tests;

/// <summary>Behaviour the shared scenarios do not reach: concurrency, the refresh margin, relay encoding.</summary>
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
                return Token("tok-1", "2099-01-01T00:00:00Z");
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
            ? Token("tok", "2030-01-01T00:02:00Z")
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
                return Task.FromResult(Token("tok", "2099-01-01T00:00:00Z"));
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

    [Fact]
    public async Task RelaySendsTextAsBodyAndOtherBytesAsBase64()
    {
        var handler = new FakeHandler(request => Task.FromResult(request.RequestUri!.AbsolutePath == "/v1/agent-tokens"
            ? Token("tok", "2099-01-01T00:00:00Z")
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
    public async Task ListsMcpUpstreams()
    {
        var handler = new FakeHandler(request => Task.FromResult(request.RequestUri!.AbsolutePath == "/v1/agent-tokens"
            ? Token("tok", "2099-01-01T00:00:00Z")
            : Json("{\"upstreams\":[\"github\",\"linear\"]}")));
        using var client = Client(handler, new ManualClock(T0));

        var upstreams = await client.ListMcpUpstreamsAsync();

        Assert.Equal(new[] { "github", "linear" }, upstreams.ToArray());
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

    private static LocksmithAgentClient Client(FakeHandler handler, TimeProvider clock)
    {
        var url = new Uri("http://locksmith.test");
        return LocksmithAgentClient.FromEnrollmentSecret("lse_fake-secret", new LocksmithAgentClientOptions
        {
            ControlPlaneUrl = url,
            GatewayUrl = url,
            HttpClient = new HttpClient(handler),
            TimeProvider = clock,
        });
    }

    private static HttpResponseMessage Token(string token, string expiresAt) =>
        Json($"{{\"access_token\":\"{token}\",\"token_type\":\"Bearer\",\"expires_in\":900,\"expires_at\":\"{expiresAt}\"}}");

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

            return await _respond(request);
        }
    }
}
