using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace CheckBackdoor.App;

/// <summary>
/// Starts the PowerShell engine and follows its event file (docs/EVENTS.md).
/// The engine can restart itself as administrator in a new process: that is why events
/// are read from a file and the pid given by the latest event is watched.
/// The administrator process writes nothing in the user's folders (-ProtectedOutput): its
/// events and its report are in a folder only administrators can write, so two event files
/// are followed and, at the end, the report is copied into the user's report folder.
/// </summary>
public sealed class ScanRunner : IDisposable
{
    /// <summary>A complete event line, as written by the engine.</summary>
    public event Action<string>? EventReceived;

    /// <summary>The scan ended without a final event (process closed or never started).</summary>
    public event Action<string>? Aborted;

    public bool IsRunning { get; private set; }
    public string? EventsPath { get; private set; }

    /// <summary>Events of the administrator process: %ProgramData%\CheckBackdoor\runs\&lt;scan&gt;\events.jsonl.</summary>
    public string? ProtectedEventsPath { get; private set; }

    string? _outputDir;

    readonly CancellationTokenSource _stop = new();
    Process? _process;

    // Time given to the administrator process to write its first event after the UAC
    // prompt: whoever has to answer the Windows dialog may take a while.
    static readonly TimeSpan ElevationGrace = TimeSpan.FromMinutes(3);

    public void Start(string engineScript, string outputDir, string runsDir, IEnumerable<string>? extraArgs = null)
    {
        if (IsRunning) throw new InvalidOperationException("A scan is already running.");
        if (!File.Exists(engineScript)) throw new FileNotFoundException("Scan engine not found.", engineScript);

        Directory.CreateDirectory(runsDir);
        EventsPath = Path.Combine(runsDir, $"scan-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}.jsonl");
        File.WriteAllText(EventsPath, "");
        ProtectedEventsPath = Path.Combine(AppPaths.ProtectedRunsDir, Path.GetFileNameWithoutExtension(EventsPath), "events.jsonl");
        _outputDir = outputDir;

        var psi = new ProcessStartInfo(AppPaths.PowerShellExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(engineScript)!,
        };
        foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", engineScript,
                                  "-NoOpen", "-Quiet", "-ProtectedOutput", "-OutputDir", outputDir, "-EventsFile", EventsPath })
            psi.ArgumentList.Add(a);
        foreach (var a in extraArgs ?? []) psi.ArgumentList.Add(a);

        _process = Process.Start(psi) ?? throw new InvalidOperationException("Cannot start PowerShell.");
        IsRunning = true;
        _ = Task.Run(() => FollowAsync(_process.Id, _stop.Token));
    }

    /// <summary>Asks the engine to stop before the next check (see "Cancelling a scan").</summary>
    public void RequestCancel()
    {
        if (IsRunning && EventsPath is not null) File.WriteAllText(EventsPath + ".cancel", "");
    }

    async Task FollowAsync(int initialPid, CancellationToken ct)
    {
        int watchedPid = initialPid;
        bool elevating = false;
        bool sawDead = false;
        DateTime elevatingSince = default;

        try
        {
            // The file this app created, then the one of the administrator process (it appears
            // only if the scan was elevated)
            using var own = new Tail(EventsPath!);
            using var elevated = new Tail(ProtectedEventsPath!);
            while (!ct.IsCancellationRequested)
            {
                var lines = await own.ReadLinesAsync(ct);
                lines.AddRange(await elevated.ReadLinesAsync(ct));
                foreach (var raw in lines)
                {
                    var line = raw;
                    var (type, pid) = Peek(line);
                    if (pid is int p && p != watchedPid) { watchedPid = p; elevating = false; }
                    if (type == "scan.elevating") { elevating = true; elevatingSince = DateTime.UtcNow; }
                    if (type == "scan.completed") line = AdoptReport(line);
                    EventReceived?.Invoke(line);
                    if (type is "scan.completed" or "scan.failed" or "scan.cancelled") { Finish(); return; }
                }

                if (!IsAlive(watchedPid))
                {
                    // After the UAC prompt the process that asked exits at once: wait for the new one
                    if (elevating && DateTime.UtcNow - elevatingSince < ElevationGrace) { await Task.Delay(300, ct); continue; }
                    // One last read: the final events may have arrived just now
                    if (!sawDead) { sawDead = true; await Task.Delay(500, ct); continue; }
                    Finish();
                    Aborted?.Invoke(elevating
                        ? "The administrator prompt got no answer."
                        : "The scan process closed without finishing the scan.");
                    return;
                }
                await Task.Delay(200, ct);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Finish();
            Aborted?.Invoke("Error reading the scan progress: " + ex.Message);
        }
    }

    /// <summary>
    /// The report of an administrator scan is in its protected folder: it is copied, with the
    /// rights of this app, into the report folder, and the event is rewritten to point there.
    /// </summary>
    string AdoptReport(string line)
    {
        try
        {
            var evt = JsonNode.Parse(line);
            if (evt?["data"]?["report"] is not JsonObject report || _outputDir is null || ProtectedEventsPath is null) return line;
            var runDir = Path.GetDirectoryName(ProtectedEventsPath)!;
            bool changed = false;
            foreach (var key in new[] { "html", "json", "csv" })
            {
                if ((string?)report[key] is not string src || !AppPaths.IsInside(src, runDir) || !File.Exists(src)) continue;
                Directory.CreateDirectory(_outputDir);
                var dest = Path.Combine(_outputDir, Path.GetFileName(src));
                File.Copy(src, dest, overwrite: true);
                report[key] = dest;
                changed = true;
            }
            return changed ? evt!.ToJsonString() : line;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return line; }
    }

    /// <summary>Reads the complete lines appended to a file that may not exist yet.</summary>
    sealed class Tail(string path) : IDisposable
    {
        FileStream? _fs;
        StreamReader? _reader;
        readonly StringBuilder _pending = new();
        readonly char[] _buffer = new char[16 * 1024];

        public async Task<List<string>> ReadLinesAsync(CancellationToken ct)
        {
            var lines = new List<string>();
            if (_reader is null)
            {
                if (!File.Exists(path)) return lines;
                try
                {
                    _fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    _reader = new StreamReader(_fs, new UTF8Encoding(false));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return lines; }
            }
            int read;
            while ((read = await _reader.ReadAsync(_buffer, ct)) > 0) _pending.Append(_buffer, 0, read);

            // Complete lines only: the last one without "\n" may still be being written
            string text = _pending.ToString();
            int last = text.LastIndexOf('\n');
            if (last < 0) return lines;
            _pending.Remove(0, last + 1);
            foreach (var line in text[..last].Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Length > 0) lines.Add(trimmed);
            }
            return lines;
        }

        public void Dispose() { _reader?.Dispose(); _fs?.Dispose(); }
    }

    static (string? type, int? pid) Peek(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            string? type = root.TryGetProperty("type", out var t) ? t.GetString() : null;
            int? pid = root.TryGetProperty("pid", out var p) && p.TryGetInt32(out var v) ? v : null;
            return (type, pid);
        }
        catch (JsonException) { return (null, null); }
    }

    static bool IsAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch (ArgumentException) { return false; }                 // no process with that pid
        catch (System.ComponentModel.Win32Exception) { return true; } // administrator process: not readable, but it exists
        catch (InvalidOperationException) { return false; }
    }

    void Finish()
    {
        IsRunning = false;
        if (EventsPath is not null) File.Delete(EventsPath + ".cancel");
    }

    public void Dispose()
    {
        _stop.Cancel();
        _process?.Dispose();
    }
}
