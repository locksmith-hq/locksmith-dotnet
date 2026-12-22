using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Locksmith.Sdk;

/// <summary>One page of a list: <c>{items, next}</c>. <see cref="Next"/> is null on the last page.</summary>
public sealed record Page<T>
{
    /// <summary>The items on this page.</summary>
    [JsonPropertyName("items")]
    public IReadOnlyList<T> Items { get; init; } = Array.Empty<T>();

    /// <summary>The cursor of the next page; null on the last page.</summary>
    [JsonPropertyName("next")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Next { get; init; }
}

/// <summary>Walks a cursor-paged list.</summary>
public static class Paging
{
    /// <summary>
    /// Yields every item of a paged list, fetching the next page with its cursor until a page has
    /// no <c>next</c>. A server that repeats a cursor raises <see cref="LocksmithException"/>.
    /// </summary>
    /// <example>
    /// <code>
    /// await foreach (var agent in Paging.EnumerateAsync((cursor, ct) =&gt;
    ///     client.ListAgentsAsync(limit: 100, cursor: cursor, cancellationToken: ct)))
    /// {
    ///     Console.WriteLine(agent.Name);
    /// }
    /// </code>
    /// </example>
    public static async IAsyncEnumerable<T> EnumerateAsync<T>(
        Func<string?, CancellationToken, Task<Page<T>>> fetchPage,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fetchPage);
        string? cursor = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            var page = await fetchPage(cursor, cancellationToken).ConfigureAwait(false);
            foreach (var item in page.Items ?? Array.Empty<T>())
            {
                yield return item;
            }

            if (string.IsNullOrEmpty(page.Next))
            {
                yield break;
            }

            if (!seen.Add(page.Next))
            {
                throw new LocksmithException("Locksmith control plane returned a cursor it already gave", 200);
            }

            cursor = page.Next;
        }
    }
}
