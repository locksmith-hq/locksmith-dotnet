using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Locksmith.Sdk;

/// <summary>
/// A credential held in memory. Its <see cref="ToString"/> and its JSON form are always
/// <c>[REDACTED]</c>; only <see cref="Reveal"/> returns the value, so a secret never ends up in a
/// log line, an exception or a serialized object by accident.
/// </summary>
[JsonConverter(typeof(SecretString.RedactingConverter))]
public sealed class SecretString
{
    internal const string Redacted = "[REDACTED]";

    private readonly string _value;

    /// <summary>Wraps a credential.</summary>
    /// <exception cref="ArgumentException">The value is null or empty.</exception>
    public SecretString(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ArgumentException("A secret value must not be empty.", nameof(value));
        }

        _value = value;
    }

    /// <summary>The credential itself. Pass it only to where it is meant to go.</summary>
    public string Reveal() => _value;

    /// <summary>Always <c>[REDACTED]</c>.</summary>
    public override string ToString() => Redacted;

    internal sealed class RedactingConverter : JsonConverter<SecretString>
    {
        public override SecretString Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            throw new JsonException("A SecretString is never read from JSON.");
        }

        public override void Write(Utf8JsonWriter writer, SecretString value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(Redacted);
        }
    }
}
