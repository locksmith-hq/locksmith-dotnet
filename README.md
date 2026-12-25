# Locksmith.Sdk for .NET

The C# client for [Locksmith](https://github.com/locksmith-hq/locksmith), for .NET 8 and later:

- `Locksmith.Sdk.Management.LocksmithManagementClient`: the management API (`spec/control-plane.json`), generated
  from the spec. A person or an admin tool calls it with an API key or the person's access token.
- `Locksmith.Sdk.Agent.LocksmithAgentClient`: what an agent calls. It exchanges an enrollment secret or a workload's
  OIDC token for a short-lived agent token, keeps it fresh, lists grants, relays HTTP calls through the gateway, gets
  AWS credentials and uses KMS keys. It never holds a stored secret.

Version 0.1.0-beta.1, Apache-2.0. Not published to NuGet yet. The package id is `LocksmithHq.Sdk`; `Locksmith.Sdk` on NuGet is
someone else's.

## Install (from source)

```sh
git clone https://github.com/locksmith-hq/locksmith-dotnet
dotnet add <your project>.csproj reference locksmith-dotnet/src/Locksmith.Sdk/Locksmith.Sdk.csproj
```

Or build a package locally and add it from a local feed:

```sh
dotnet pack src/Locksmith.Sdk/Locksmith.Sdk.csproj -c Release -o ./packages
dotnet add <your project>.csproj package LocksmithHq.Sdk --version 0.1.0-beta.1 --source ./packages
```

## Management client

```csharp
using Locksmith.Sdk;
using Locksmith.Sdk.Management;

using var client = new LocksmithManagementClient(
    apiKey,                                   // or a person's token, or a Func<CancellationToken, ValueTask<string>>
    new LocksmithManagementClientOptions
    {
        BaseUrl = new Uri("https://locksmith.example.com"),
        OrgId = "org_team",                   // optional: sent as X-Locksmith-Org; an API key needs none
    });
// LocksmithManagementClient.FromEnvironment(options) takes the API key from LOCKSMITH_API_KEY.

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

Ways to sign in; options may be left out when the environment has `LOCKSMITH_GATEWAY_URL` and
`LOCKSMITH_CONTROL_PLANE_URL`:

| Method | Credential |
|---|---|
| `FromEnvironment()` | `LOCKSMITH_ENROLLMENT_SECRET` |
| `FromEnrollmentSecret(secret, options)` | an enrollment secret |
| `FromWorkloadIdentity("lsw_ci_deploy", oidcToken, options)` | an OIDC token (CI, Kubernetes), or a `Func` that reads a fresh one |
| `FromToken(agentToken, options)` | an agent token from elsewhere, or a `Func`; needs no control plane |

A token is exchanged before a call when there is none or it has less than 60 seconds left, and concurrent callers
share one exchange. If the gateway answers 401, that call fails and the next one exchanges again.
`AuthenticateAsync()` does the exchange up front, to check the credential at start.

### KMS

```csharp
var context = Encoding.UTF8.GetBytes("order=42");      // optional; not secret; needed again to decrypt
var encrypted = await agent.Kms.EncryptAsync("kms_orders", plaintext, context);
var decrypted = await agent.Kms.DecryptAsync("kms_orders", encrypted.Ciphertext, context);

var signature = await agent.Kms.SignAsync("kms_orders", message);
bool valid = await agent.Kms.VerifyAsync("kms_orders", message, signature.Signature);
```

Also `ReEncryptAsync`, `GenerateDataKeyAsync`, `GenerateMacAsync` and `VerifyMacAsync`. Everything is `byte[]`; the
SDK does the base64.

### MCP

`agent.McpUrl` is the gateway's MCP endpoint, and `agent.CreateGatewayHttpClient()` an `HttpClient` that adds a fresh
agent token to each request. Give both to your MCP client. It refuses to send to any other origin.

## Errors, timeouts and redirects

A failure is a `LocksmithException`: from the gateway with `Status`, `Error` (the slug, such as `no_grant`), `Reason`,
`RequestId` and, when the gateway explains it, `Detail`; from the control plane with `Status`, `Title` and `Detail`.
When there was no answer `Status` is 0,
`IsTimeout` says whether time ran out (`Timeout` in the options, 30 seconds by default) and `InnerException` has the
cause. Your own cancellation stays an `OperationCanceledException`. Nothing is retried.

Redirects are never followed, because that could send a credential to another address: a 3xx is an error. For a proxy
or a private root certificate, pass your own handler as `HttpMessageHandler` in the options.

## Secrets

The enrollment secret, OIDC token, agent token, person token, AWS secret key and session token, and KMS plaintexts
and data keys never appear in an exception message or in the `ToString()` or JSON form of any SDK object. Secret values the SDK hands back are
`SecretString`s: `ToString()` and JSON give `[REDACTED]`, and `Reveal()` gives the value. Generated records that
carry a credential (for example `AgentToken`, `AgentEnrollment`) leave it out of `ToString()`. The SDK does no
logging. A credential the server
echoes in an error is taken out.

## Regenerate

The generated code is in `src/Locksmith.Sdk/Management/Generated` and is committed. After a spec sync:

```sh
python3 tools/generate.py           # rewrite the generated files
python3 tools/generate.py --check   # what CI runs: fail if they are stale
```

The generator is a small Python script (standard library only), so it runs without .NET. It supports exactly the
OpenAPI constructs the spec uses and stops with an error on anything new, rather than generating something wrong.

## Test

Needs the .NET 8 and 10 SDKs and `python3` (the tests start `fixtures/mock_server.py` for each scenario; set `PYTHON`
to use another interpreter):

```sh
dotnet test
dotnet test -f net10.0 -p:CollectCoverage=true   # fails under 85% of the code outside Generated/
```

Every file in `fixtures/scenarios` is run against the mock server with the values from `fixtures/canary.json` as
inputs. It must end with `GET /__mock/verify` returning `ok`, and none of the values may show up in an error or a
string or JSON form. `spec/` and `fixtures/` are copies shared by all Locksmith SDKs: do not edit them here.
