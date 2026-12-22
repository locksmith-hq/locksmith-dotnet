using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace Locksmith.Sdk.Tests;

public class ScenarioTests
{
    public static TheoryData<string> Scenarios()
    {
        var data = new TheoryData<string>();
        foreach (var name in Fixtures.ScenarioNames())
        {
            data.Add(name);
        }

        return data;
    }

    /// <summary>
    /// The SDK does what the scenario says, with the canary values as its inputs, and none of them
    /// appears in any error message, exception, or string or JSON form of an object the SDK returned.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public async Task ScenarioPassesWithoutLeaks(string scenario)
    {
        await using var server = await MockServer.StartAsync(scenario);
        var texts = await ScenarioRunner.RunAsync(scenario, server.BaseUrl);
        var (ok, errors) = await server.VerifyAsync();
        Assert.True(ok, $"{scenario}: {errors}");
        Assert.NotEmpty(texts);
        var leaked = Fixtures.Canary
            .Where(canary => texts.Any(text => text.Contains(canary.Value, System.StringComparison.Ordinal)))
            .Select(canary => canary.Key);
        Assert.Empty(leaked);
    }
}
