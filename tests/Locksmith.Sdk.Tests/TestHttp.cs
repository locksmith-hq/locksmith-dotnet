using System.Net.Http;

namespace Locksmith.Sdk.Tests;

/// <summary>One HTTP client for talking to the local mock server, never through a proxy.</summary>
internal static class TestHttp
{
    public static readonly HttpClient Client = new(new SocketsHttpHandler { UseProxy = false });
}
