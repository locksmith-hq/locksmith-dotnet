using System;
using System.Net.Http;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Locksmith.Sdk.Agent;

/// <summary>
/// Uses KMS keys the agent has a grant on, without ever holding one. Get it from
/// <see cref="LocksmithAgentClient.Kms"/>. A key is named by its id, such as <c>kms_orders</c>. Inputs
/// and results are plain bytes; the SDK does the base64 the API needs. An encryption context is
/// optional, is not secret and must be given again to decrypt.
/// </summary>
public sealed class AgentKms
{
    private readonly Func<string, HttpContent, CancellationToken, Task<byte[]>> _post;

    internal AgentKms(Func<string, HttpContent, CancellationToken, Task<byte[]>> post)
    {
        _post = post;
    }

    /// <summary>Encrypts <paramref name="plaintext"/>.</summary>
    public async Task<KmsCiphertext> EncryptAsync(string keyId, byte[] plaintext, byte[]? context = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        return Ciphertext(await PostAsync(keyId, "encrypt", new Inputs { Plaintext = plaintext, Context = context }, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Decrypts a ciphertext the key made, with the context it was encrypted with.</summary>
    public async Task<KmsPlaintext> DecryptAsync(string keyId, byte[] ciphertext, byte[]? context = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        var answer = await PostAsync(keyId, "decrypt", new Inputs { Ciphertext = ciphertext, Context = context }, cancellationToken).ConfigureAwait(false);
        return new KmsPlaintext(Need(answer.Plaintext), answer.KeyVersion);
    }

    /// <summary>
    /// Encrypts a ciphertext again with the key's newest version, without showing the plaintext to
    /// the agent. <paramref name="newContext"/> replaces the context; null keeps it.
    /// </summary>
    public async Task<KmsCiphertext> ReEncryptAsync(string keyId, byte[] ciphertext, byte[]? context = null, byte[]? newContext = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        var inputs = new Inputs { Ciphertext = ciphertext, Context = context, NewContext = newContext };
        return Ciphertext(await PostAsync(keyId, "re_encrypt", inputs, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Makes a new data key, returned both in plaintext and encrypted with the key.</summary>
    public async Task<KmsDataKey> GenerateDataKeyAsync(string keyId, byte[]? context = null, CancellationToken cancellationToken = default)
    {
        var answer = await PostAsync(keyId, "generate_data_key", new Inputs { Context = context }, cancellationToken).ConfigureAwait(false);
        return new KmsDataKey(Need(answer.Plaintext), Need(answer.Ciphertext), answer.KeyVersion);
    }

    /// <summary>Signs a message.</summary>
    public async Task<KmsSignature> SignAsync(string keyId, byte[] message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        var answer = await PostAsync(keyId, "sign", new Inputs { Message = message }, cancellationToken).ConfigureAwait(false);
        return new KmsSignature(Need(answer.Signature), answer.KeyVersion);
    }

    /// <summary>Whether a signature is the key's signature of the message. One that is not gives false, not an exception.</summary>
    public async Task<bool> VerifyAsync(string keyId, byte[] message, byte[] signature, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(signature);
        var answer = await PostAsync(keyId, "verify", new Inputs { Message = message, Signature = signature }, cancellationToken).ConfigureAwait(false);
        return answer.Valid ?? throw Unexpected();
    }

    /// <summary>Makes a MAC of a message.</summary>
    public async Task<KmsMac> GenerateMacAsync(string keyId, byte[] message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        var answer = await PostAsync(keyId, "generate_mac", new Inputs { Message = message }, cancellationToken).ConfigureAwait(false);
        return new KmsMac(Need(answer.Mac), answer.KeyVersion);
    }

    /// <summary>Whether a MAC is the key's MAC of the message. One that is not gives false, not an exception.</summary>
    public async Task<bool> VerifyMacAsync(string keyId, byte[] message, byte[] mac, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(mac);
        var answer = await PostAsync(keyId, "verify_mac", new Inputs { Message = message, Mac = mac }, cancellationToken).ConfigureAwait(false);
        return answer.Valid ?? throw Unexpected();
    }

    private static KmsCiphertext Ciphertext(Outputs answer) => new(Need(answer.Ciphertext), answer.KeyVersion, answer.SourceKeyVersion);

    private static byte[] Need(byte[]? field) => field ?? throw Unexpected();

    private static LocksmithException Unexpected() => new("Locksmith gateway returned an unexpected KMS answer", 200);

    private async Task<Outputs> PostAsync(string keyId, string operation, Inputs inputs, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(keyId))
        {
            throw new ArgumentException("A KMS key id is required.", nameof(keyId));
        }

        var body = await _post($"/v1/kms/keys/{Uri.EscapeDataString(keyId)}/{operation}", LocksmithHttp.JsonContent(inputs), cancellationToken).ConfigureAwait(false);
        return LocksmithHttp.ParseJson<Outputs>(body, "gateway", 200);
    }

    // System.Text.Json writes and reads byte[] as base64.
    private sealed class Inputs
    {
        [JsonPropertyName("plaintext")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Plaintext { get; init; }

        [JsonPropertyName("ciphertext")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Ciphertext { get; init; }

        [JsonPropertyName("context")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Context { get; init; }

        [JsonPropertyName("new_context")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? NewContext { get; init; }

        [JsonPropertyName("message")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Message { get; init; }

        [JsonPropertyName("signature")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Signature { get; init; }

        [JsonPropertyName("mac")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public byte[]? Mac { get; init; }
    }

    private sealed class Outputs
    {
        [JsonPropertyName("plaintext")]
        public byte[]? Plaintext { get; set; }

        [JsonPropertyName("ciphertext")]
        public byte[]? Ciphertext { get; set; }

        [JsonPropertyName("signature")]
        public byte[]? Signature { get; set; }

        [JsonPropertyName("mac")]
        public byte[]? Mac { get; set; }

        [JsonPropertyName("valid")]
        public bool? Valid { get; set; }

        [JsonPropertyName("key_version")]
        public int? KeyVersion { get; set; }

        [JsonPropertyName("source_key_version")]
        public int? SourceKeyVersion { get; set; }
    }
}

/// <summary>The result of an encryption.</summary>
public sealed class KmsCiphertext
{
    internal KmsCiphertext(byte[] ciphertext, int? keyVersion, int? sourceKeyVersion)
    {
        Ciphertext = ciphertext;
        KeyVersion = keyVersion;
        SourceKeyVersion = sourceKeyVersion;
    }

    /// <summary>The ciphertext, to store.</summary>
    public byte[] Ciphertext { get; }

    /// <summary>The key version used.</summary>
    public int? KeyVersion { get; }

    /// <summary>After a re-encryption: the version that made the old ciphertext.</summary>
    public int? SourceKeyVersion { get; }

    /// <inheritdoc/>
    public override string ToString() => $"KmsCiphertext {{ Ciphertext = {Ciphertext.Length} bytes, KeyVersion = {KeyVersion}, SourceKeyVersion = {SourceKeyVersion} }}";
}

/// <summary>The result of a decryption. Its string and JSON forms leave the plaintext out.</summary>
public sealed class KmsPlaintext
{
    internal KmsPlaintext(byte[] plaintext, int? keyVersion)
    {
        Plaintext = plaintext;
        KeyVersion = keyVersion;
    }

    /// <summary>The plaintext.</summary>
    [JsonIgnore]
    public byte[] Plaintext { get; }

    /// <summary>The key version used.</summary>
    public int? KeyVersion { get; }

    /// <inheritdoc/>
    public override string ToString() => $"KmsPlaintext {{ Plaintext = [REDACTED], KeyVersion = {KeyVersion} }}";
}

/// <summary>A new data key: encrypt locally with <see cref="Plaintext"/> and drop it, store <see cref="Ciphertext"/>
/// and decrypt it later. Its string and JSON forms leave the plaintext key out.</summary>
public sealed class KmsDataKey
{
    internal KmsDataKey(byte[] plaintext, byte[] ciphertext, int? keyVersion)
    {
        Plaintext = plaintext;
        Ciphertext = ciphertext;
        KeyVersion = keyVersion;
    }

    /// <summary>The key.</summary>
    [JsonIgnore]
    public byte[] Plaintext { get; }

    /// <summary>The key, encrypted with the KMS key.</summary>
    public byte[] Ciphertext { get; }

    /// <summary>The key version used.</summary>
    public int? KeyVersion { get; }

    /// <inheritdoc/>
    public override string ToString() => $"KmsDataKey {{ Plaintext = [REDACTED], Ciphertext = {Ciphertext.Length} bytes, KeyVersion = {KeyVersion} }}";
}

/// <summary>A signature.</summary>
public sealed class KmsSignature
{
    internal KmsSignature(byte[] signature, int? keyVersion)
    {
        Signature = signature;
        KeyVersion = keyVersion;
    }

    /// <summary>The signature.</summary>
    public byte[] Signature { get; }

    /// <summary>The key version used.</summary>
    public int? KeyVersion { get; }

    /// <inheritdoc/>
    public override string ToString() => $"KmsSignature {{ Signature = {Signature.Length} bytes, KeyVersion = {KeyVersion} }}";
}

/// <summary>A message authentication code.</summary>
public sealed class KmsMac
{
    internal KmsMac(byte[] mac, int? keyVersion)
    {
        Mac = mac;
        KeyVersion = keyVersion;
    }

    /// <summary>The MAC.</summary>
    public byte[] Mac { get; }

    /// <summary>The key version used.</summary>
    public int? KeyVersion { get; }

    /// <inheritdoc/>
    public override string ToString() => $"KmsMac {{ Mac = {Mac.Length} bytes, KeyVersion = {KeyVersion} }}";
}
