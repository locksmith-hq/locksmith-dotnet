# Changelog

## Unreleased (0.1.0-beta.1)

First version in its own repository, moved from `locksmith-sdks` with its history.

### Added

- `agent.Kms`: encrypt, decrypt, re-encrypt, data keys, sign, verify and MACs with a KMS key the agent has a grant on.
- The management client covers the whole current API (229 operations), binary answers included.
- `FromToken`, for a token minted elsewhere, `FromEnvironment`, and environment fallbacks for the URLs.
- `McpUrl` and `CreateGatewayHttpClient()` for MCP clients: the token goes to the gateway's origin only.
- `Grant.Project`, `Grant.Environment`, `LocksmithException.IsTimeout`, and a `Timeout` option (30 seconds by default).
- `LocksmithException.Detail` and the error's text say why the gateway refused a call, when it explains it.
- `LocksmithManagementClient` signs in with an API key; `FromEnvironment` reads it from `LOCKSMITH_API_KEY`.

### Fixed

- A token's life is counted from `expires_in` on the local clock, so a wrong system clock no longer causes an exchange
  before every call or the use of a dead token.
- Redirects are never followed: a 307 would have posted the enrollment secret to another address.
- Cancelling one caller no longer cancels the exchange that the others wait for.
- A network failure or timeout is a `LocksmithException`, not a bare `HttpRequestException` or a cancellation nobody
  asked for.
- A person token that a server echoes in an error is taken out of it.
- `Paging.EnumerateAsync` raises an error when a server repeats a cursor; it used to stop early and look complete.
- Relative and non-HTTP URLs are refused when the client is built.
- The list of redacted fields follows the API instead of a copy kept by hand.
- An id of `..` is refused. It used to be dropped from the URL, so the call reached another resource.

### Changed

- The package id is `LocksmithHq.Sdk`, because `Locksmith.Sdk` is taken on NuGet. The namespace stays.
- The `HttpClient` option is `HttpMessageHandler`, so the SDK can turn redirects off.
- `RefreshTokenAsync` is `AuthenticateAsync`, and does nothing when the token is still fresh.
