using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Threading.Tasks;

namespace Locksmith.Sdk.Tests;

/// <summary>Runs fixtures/mock_server.py for one scenario as a child process.</summary>
internal sealed class MockServer : IAsyncDisposable
{
    private readonly Process _process;

    private MockServer(Process process, Uri baseUrl)
    {
        _process = process;
        BaseUrl = baseUrl;
    }

    public Uri BaseUrl { get; }

    public static async Task<MockServer> StartAsync(string scenario)
    {
        var python = Environment.GetEnvironmentVariable("PYTHON");
        var start = new ProcessStartInfo(string.IsNullOrEmpty(python) ? "python3" : python)
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(Fixtures.MockServer);
        start.ArgumentList.Add(Fixtures.Scenario(scenario));
        var process = Process.Start(start) ?? throw new InvalidOperationException("python3 did not start");

        var readLine = process.StandardOutput.ReadLineAsync();
        var finished = await Task.WhenAny(readLine, Task.Delay(TimeSpan.FromSeconds(20)));
        string? line = finished == readLine ? await readLine : null;
        if (line is null || !line.StartsWith("PORT ", StringComparison.Ordinal))
        {
            Kill(process);
            process.Dispose();
            throw new InvalidOperationException($"mock server for {scenario} did not print its port");
        }

        var port = int.Parse(line.Substring("PORT ".Length).Trim(), CultureInfo.InvariantCulture);
        return new MockServer(process, new Uri($"http://127.0.0.1:{port}"));
    }

    /// <summary>GET /__mock/verify: whether every step was used, in order, and nothing else.</summary>
    public async Task<(bool Ok, string Errors)> VerifyAsync()
    {
        var text = await TestHttp.Client.GetStringAsync(new Uri(BaseUrl, "/__mock/verify"));
        using var doc = JsonDocument.Parse(text);
        var ok = doc.RootElement.GetProperty("ok").GetBoolean();
        var errors = new List<string>();
        foreach (var error in doc.RootElement.GetProperty("errors").EnumerateArray())
        {
            errors.Add(error.GetString() ?? string.Empty);
        }

        return (ok, string.Join("; ", errors));
    }

    public ValueTask DisposeAsync()
    {
        Kill(_process);
        _process.Dispose();
        return ValueTask.CompletedTask;
    }

    private static void Kill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // Already gone.
        }
    }
}
