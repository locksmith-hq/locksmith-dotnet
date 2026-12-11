# Locksmith.Sdk for .NET

The C# client for [Locksmith](https://github.com/locksmith-hq/locksmith), for .NET 8 and later:

- `Locksmith.Sdk.Management.LocksmithManagementClient`: the management API (`spec/control-plane.json`), generated
  from the spec. A person or an admin tool calls it with the person's access token.
- `Locksmith.Sdk.Agent.LocksmithAgentClient`: what an agent calls. It exchanges an enrollment secret or a workload's
  OIDC token for a short-lived agent token, keeps it fresh, lists grants, relays HTTP calls through the gateway and
  gets AWS credentials. It never holds a stored secret.

Version 0.1.0-beta.1, Apache-2.0. Not published to NuGet yet.

## Install (from source)

```sh
git clone https://github.com/locksmith-hq/locksmith-sdks
dotnet add <your project>.csproj reference locksmith-sdks/csharp/src/Locksmith.Sdk/Locksmith.Sdk.csproj
```

Or build a package locally and add it from a local feed:

```sh
dotnet pack csharp/src/Locksmith.Sdk/Locksmith.Sdk.csproj -c Release -o ./packages
dotnet add <your project>.csproj package Locksmith.Sdk --version 0.1.0-beta.1 --source ./packages
```

## Management client

```csharp
using Locksmith.Sdk;
using Locksmith.Sdk.Management;

using var client = new LocksmithManagementClient(
    personToken,                              // or a Func<CancellationToken, ValueTask<string>> that returns a fresh one
    new LocksmithManagementClientOptions
    {
        BaseUrl = new Uri("https://locksmith.example.com"),
        OrgId = "org_team",                   // optional: sent as X-Locksmith-Org
    });

var agent = await client.GetAgentAsync("agt_a");

// Every page of a {items, next} list:
await foreach (var a in Paging.EnumerateAsync((cursor, ct) =>
    client.ListAgentsAsync(limit: 100, cursor: cursor, cancellationToken: ct)))
{
    Console.WriteLine(a.Name);
}

try
{
    await client.GetAgentAsync("agt_missing");
}
catch (LocksmithException e)
{
    Console.WriteLine($"{e.Status} {e.Title}: {e.Detail}");   // 404 Not Found: no such agent
}
```

The spec has a model named `Environment`; in a file that imports both `System` and `Locksmith.Sdk.Management`,
write `System.Environment` (or alias the model) where you mean the .NET one.

There is one method per operation in the spec (`ListAgentsAsync`, `CreateAgentAsync`, ...). Enums are small string
structs (`ProjectRole.Admin`, or any string), so a value added by a newer server still parses.

## Agent client

```csharp
using Locksmith.Sdk;
using Locksmith.Sdk.Agent;

var options = new LocksmithAgentClientOptions
{
    ControlPlaneUrl = new Uri("https://locksmith.example.com"),
    GatewayUrl = new Uri("https://gateway.locksmith.example.com"),
};

using var agent = LocksmithAgentClient.FromEnrollmentSecret(
    Environment.GetEnvironmentVariable("LOCKSMITH_ENROLLMENT_SECRET")!, options);
// In CI or Kubernetes: LocksmithAgentClient.FromWorkloadIdentity("lsw_ci_deploy", oidcToken, options)
// (or pass a Func that reads a fresh OIDC token for each exchange).

var grants = await agent.ListGrantsAsync();
var grant = grants.Grants[0];

var response = await agent.RelayAsync(new RelayRequest
{
    SecretId = grant.SecretId,
    Version = grant.CurrentVersion ?? 0,
    Method = "POST",
    Url = "https://api.openai.com/v1/chat/completions",
    Headers = new[] { new KeyValuePair<string, string>("content-type", "application/json") },
    Body = RelayRequest.TextBody("{\"model\":\"gpt-4o-mini\"}"),
});
Console.WriteLine(response.Status);          // the upstream's status: data, not an exception
Console.WriteLine(response.GetBodyText());   // or response.Body for the bytes

var aws = await agent.GetAwsCredentialsAsync(new AwsCredentialsRequest { RoleArn = "arn:aws:iam::123456789012:role/deploy" });
Console.Write(aws.ToCredentialProcessJson()); // for an AWS credential_process helper

var upstreams = await agent.ListMcpUpstreamsAsync();
```

The agent token is exchanged before a call when there is none, when it has expired or when it expires within 60
seconds; concurrent callers share one exchange (a `SemaphoreSlim`). A gateway refusal raises `LocksmithException`
with `Status`, `Error` (the slug, such as `no_grant`) and `RequestId`; a control-plane problem with `Status`, `Title`
and `Detail`. Nothing is retried.

## Secrets

The enrollment secret, OIDC token, agent token, person token and AWS secret key and session token never appear in
an exception message or in the `ToString()` or JSON form of any SDK object. Secret values the SDK hands back are
`SecretString`s: `ToString()` and JSON give `[REDACTED]`, and `Reveal()` gives the value. Generated records that
carry a credential (for example `AgentToken`, `AgentEnrollment`) leave it out of `ToString()`. The SDK does no
logging. If you pass your own `HttpClient`, do not give it a default `Authorization` header.

## Regenerate

The generated code is in `src/Locksmith.Sdk/Management/Generated` and is committed. After a spec sync:

```sh
python3 csharp/tools/generate.py           # rewrite the generated files
python3 csharp/tools/generate.py --check   # what CI runs: fail if they are stale
```

The generator is a small Python script (standard library only), so it runs without .NET. It supports exactly the
OpenAPI constructs the spec uses and stops with an error on anything new, rather than generating something wrong.

## Test

Needs the .NET 8 SDK and `python3` (the tests start `fixtures/mock_server.py` for each scenario):

```sh
cd csharp
dotnet test Locksmith.Sdk.sln
```

The tests find the repository root by walking up from the test assembly; set `LOCKSMITH_SDKS_ROOT` to override it,
and `PYTHON` to use another interpreter. Every file in `fixtures/scenarios` is run against the mock server and must
end with `GET /__mock/verify` returning `ok`; a canary test runs them all again with the values from
`fixtures/canary.json` as inputs and fails if any of them shows up in an error or a string or JSON form.
