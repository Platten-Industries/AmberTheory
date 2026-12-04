using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using AmberTheory.Infrastructure.Data;

namespace AmberTheory.Tests;

/// <summary>What a test class calls when it has finished with the databases it made.</summary>
internal static class SqlitePools
{
    // It is called from Dispose, where the call it replaced could not throw: a directory it may not
    // read is passed over, and a link is not followed into a directory the test did not make.
    private static readonly EnumerationOptions Within = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
    };

    /// <summary>
    /// Releases the pool of every database under a directory the calling test made, so the directory
    /// can be deleted. The files are found as the test named them, directory first, which is how
    /// their pools are named too.
    /// </summary>
    public static void ReleaseUnder(string directory)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        foreach (string db in Directory.EnumerateFiles(directory, "*.db", Within))
        {
            SqliteStorageContext.ReleasePool(db);
        }
    }
}

/// <summary>
/// One database's pooled connections are closed without touching another's.
///
/// The driver keeps its connection pools for the whole process, and xUnit runs test classes side by
/// side in it. SqliteConnection.ClearAllPools therefore reaches into every other class: a query in
/// flight there throws ObjectDisposedException, and a class whose last idle connection is closed for
/// it has its write-ahead log checkpointed under whatever it was doing. On 2026-11-25 one whole-suite
/// run failed two unrelated tests in the same instant that way, and with one thread clearing every
/// pool in a loop, 13 of 53,243 reads on other threads threw.
///
/// So nothing in this repository clears every pool. A class releases the pool of the database it
/// made, by name (<see cref="SqliteStorageContext.ReleasePool"/>), and the tests here hold that: the
/// first shows that doing so leaves a neighbour's queries alone, and the last fails the build if the
/// other call comes back.
///
/// It runs in the serial collection for the first test's sake, which is five busy threads. Beside
/// the rest of the suite it took 25 seconds and slowed whatever ran with it; alone it takes about
/// four, under the conditions its own numbers were measured in.
/// </summary>
[Collection(SerialProcessSpawning.Name)]
public sealed class SqlitePoolIsolationTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("ambertheory-pools-").FullName;

    public void Dispose()
    {
        SqlitePools.ReleaseUnder(_dir);
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    /// <summary>
    /// The measurement behind the rule, kept as a test. Four threads read one database while a fifth
    /// releases another's pool as fast as it can. With only the named pool released, no read fails.
    ///
    /// The number of reads is what makes it a test of the other behaviour too. With every pool
    /// cleared instead (2026-11-26, this test run alone), it failed twelve runs of twelve, each
    /// within three seconds. An earlier form of it that stopped at 30,000 reads passed one run in nine.
    ///
    /// It stops at 100,000 reads or after thirty seconds, whichever comes first. A loaded machine
    /// therefore makes it a weaker measurement and never a failure: a test about tests that fail for
    /// no fault of their own must not become one.
    /// </summary>
    [Fact]
    public async Task ReleasingOneDatabasesPool_NeverDisturbsAQueryOnAnother()
    {
        const int readsWanted = 100_000, readsThatProveItRan = 10_000;
        var neighbour = new SqliteStorageContext(Path.Combine(_dir, "neighbour.db"));
        string mine = Path.Combine(_dir, "mine.db");
        var own = new SqliteStorageContext(mine);

        int reads = 0;
        var failures = new ConcurrentQueue<string>();
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        bool Done() => Volatile.Read(ref reads) >= readsWanted || !failures.IsEmpty || budget.IsCancellationRequested;

        // Threads of their own: five loops that never yield would otherwise sit on the pool's
        // threads for seconds, and every other test's continuations wait on those.
        static Task OnItsOwnThread(Action loop) =>
            Task.Factory.StartNew(loop, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        var releasing = OnItsOwnThread(() =>
        {
            for (int turn = 0; !Done(); turn++)
            {
                // Now and then there is a pooled connection of its own to release, as a test class has.
                if (turn % 64 == 0)
                {
                    using var connection = own.CreateConnection();
                }

                SqliteStorageContext.ReleasePool(mine);
                Thread.Yield();
            }
        });
        var reading = Enumerable.Range(0, 4).Select(_ => OnItsOwnThread(() =>
        {
            while (!Done())
            {
                try
                {
                    using var connection = neighbour.CreateConnection();
                    using var command = connection.CreateCommand();
                    command.CommandText = "SELECT COUNT(*) FROM AuditLedger;";
                    command.ExecuteScalar();
                    Interlocked.Increment(ref reads);
                }
                catch (Exception ex)
                {
                    failures.Enqueue($"{ex.GetType().Name}: {ex.Message}");
                }
            }
        })).ToArray();

        await Task.WhenAll(reading.Append(releasing));

        Assert.Empty(failures);
        Assert.True(reads >= readsThatProveItRan, $"only {reads} reads finished in thirty seconds, which measures nothing");
    }

    /// <summary>
    /// What a release is for: afterwards the file is nobody's, and can be deleted. A second database
    /// that was not named keeps its pooled connection, which is the half that matters to a neighbour.
    /// </summary>
    [Fact]
    public void AReleasedDatabaseCanBeDeleted_AndOneThatWasNotNamedIsStillHeld()
    {
        string released = Path.Combine(_dir, "released.db"), kept = Path.Combine(_dir, "kept.db");
        foreach (string path in new[] { released, kept })
        {
            using var connection = new SqliteStorageContext(path).CreateConnection();
        }

        SqliteStorageContext.ReleasePool(released);

        File.Delete(released);
        Assert.False(File.Exists(released));
        Assert.Throws<IOException>(() => File.Delete(kept));

        SqliteStorageContext.ReleasePool(kept);
        File.Delete(kept);
        Assert.False(File.Exists(kept));
    }

    /// <summary>
    /// A file that is not a database is found out by the first statement run on it, after it has
    /// been opened. The connection that found out is closed like any other and goes back to that
    /// database's pool, so naming the database releases the file. Until 2026-11-26 it was left open
    /// and held the file until the collector reached it, which no release could hurry.
    /// </summary>
    [Fact]
    public void AFileThatIsNotADatabase_IsNotLeftHeldByTheAttemptToOpenIt()
    {
        string path = Path.Combine(_dir, "not-a-database.db");
        File.WriteAllText(path, new string('x', 8192));

        Assert.Throws<SqliteException>(() => new SqliteStorageContext(path));

        SqliteStorageContext.ReleasePool(path);
        File.Delete(path);
        Assert.False(File.Exists(path));
    }

    /// <summary>
    /// The guard. A call that empties every pool is written in one line and works on the desk of
    /// whoever writes it, because nothing else is running there.
    /// </summary>
    [Fact]
    public void NothingInTheRepositoryClearsEveryPool()
    {
        string root = LeaseReplayHarness.RepositoryRoot();
        var offenders = new[] { "src", "tests" }
            .SelectMany(top => Directory.EnumerateFiles(Path.Combine(root, top), "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(file => Regex.IsMatch(File.ReadAllText(file), @"\bClearAllPools\s*\("))
            .Select(file => Path.GetRelativePath(root, file))
            .Order(StringComparer.Ordinal)
            .ToList();

        Assert.True(
            offenders.Count == 0,
            "These files close every database's pooled connections, including those of tests running beside them. " +
            "Release the one database instead, with SqliteStorageContext.ReleasePool: " + string.Join(", ", offenders));
    }
}
