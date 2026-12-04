using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;

namespace AspNetCore.SecurityKey.Tests;

/// <summary>
/// Tests that run SecurityKey authentication emit activities and metrics through
/// process-wide listeners, so they must not run in parallel with each other.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DiagnosticsCollection
{
    public const string Name = "Diagnostics";
}

public sealed record TestLogEntry(string Category, LogLevel Level, string Message);

public sealed class TestLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<TestLogEntry> Entries { get; } = new();

    public ILogger CreateLogger(string categoryName) => new TestLogger(categoryName, Entries);

    public ILogger<T> CreateLogger<T>() => new Logger<T>(new TestLoggerFactory(this));

    public void Dispose()
    {
    }

    private sealed class TestLoggerFactory(TestLoggerProvider provider) : ILoggerFactory
    {
        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName) => provider.CreateLogger(categoryName);

        public void Dispose()
        {
        }
    }

    private sealed class TestLogger(string category, ConcurrentQueue<TestLogEntry> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => entries.Enqueue(new TestLogEntry(category, logLevel, formatter(state, exception)));
    }
}
