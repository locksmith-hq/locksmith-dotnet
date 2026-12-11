using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace Locksmith.Sdk.Tests;

/// <summary>Finds the shared fixtures and reads the canary values.</summary>
internal static class Fixtures
{
    private static readonly Lazy<string> RootPath = new(FindRoot);
    private static readonly Lazy<IReadOnlyDictionary<string, string>> CanaryValues = new(LoadCanary);

    /// <summary>The repository root: LOCKSMITH_SDKS_ROOT, or the nearest parent holding fixtures/mock_server.py.</summary>
    public static string Root => RootPath.Value;

    public static string MockServer => Path.Combine(Root, "fixtures", "mock_server.py");

    public static string Scenario(string name) => Path.Combine(Root, "fixtures", "scenarios", name + ".json");

    public static IReadOnlyDictionary<string, string> Canary => CanaryValues.Value;

    public static IReadOnlyList<string> ScenarioNames()
    {
        return Directory.GetFiles(Path.Combine(Root, "fixtures", "scenarios"), "*.json")
            .Select(path => Path.GetFileNameWithoutExtension(path))
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToList();
    }

    private static string FindRoot()
    {
        var fromEnv = Environment.GetEnvironmentVariable("LOCKSMITH_SDKS_ROOT");
        if (!string.IsNullOrEmpty(fromEnv))
        {
            return Path.GetFullPath(fromEnv);
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "fixtures", "mock_server.py")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("fixtures/mock_server.py not found above the test assembly; set LOCKSMITH_SDKS_ROOT.");
    }

    private static IReadOnlyDictionary<string, string> LoadCanary()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, "fixtures", "canary.json")));
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in doc.RootElement.GetProperty("values").EnumerateObject())
        {
            values[property.Name] = property.Value.GetString() ?? string.Empty;
        }

        return values;
    }
}
