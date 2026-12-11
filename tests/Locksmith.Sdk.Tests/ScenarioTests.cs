using System.Collections.Generic;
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

    [Fact]
    public void EveryScenarioFileHasARunner()
    {
        var files = Fixtures.ScenarioNames().ToArray();
        var runners = ScenarioRunner.Known.OrderBy(name => name, System.StringComparer.Ordinal).ToArray();
        Assert.Equal(files, runners);
    }

    [Theory]
    [MemberData(nameof(Scenarios))]
    public async Task ScenarioPasses(string scenario)
    {
        await using var server = await MockServer.StartAsync(scenario);
        await ScenarioRunner.RunAsync(scenario, server.BaseUrl);
        var (ok, errors) = await server.VerifyAsync();
        Assert.True(ok, $"{scenario}: {errors}");
    }

    /// <summary>
    /// Every scenario again, with the canary values as the SDK's inputs: none of them may appear
    /// in any error message, exception, or string or JSON form of an object the SDK returned.
    /// </summary>
    [Fact]
    public async Task NoCanaryValueLeaks()
    {
        var leaks = new List<string>();
        foreach (var scenario in Fixtures.ScenarioNames())
        {
            await using var server = await MockServer.StartAsync(scenario);
            var texts = await ScenarioRunner.RunAsync(scenario, server.BaseUrl);
            var (ok, errors) = await server.VerifyAsync();
            Assert.True(ok, $"{scenario}: {errors}");
            Assert.NotEmpty(texts);
            foreach (var text in texts)
            {
                foreach (var canary in Fixtures.Canary)
                {
                    if (text.Contains(canary.Value, System.StringComparison.Ordinal))
                    {
                        leaks.Add($"{scenario}: {canary.Key}");
                    }
                }
            }
        }

        Assert.Empty(leaks);
    }
}
