using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using OzzieAI.CyberGuy.Models;

namespace OzzieAI.CyberGuy.Services;

public class AgentStatusItem : INotifyPropertyChanged
{
    private string _state = "STARTING";
    private string _stateColor = "#38BDF8";
    private long _sweepCount;
    private string _lastRunText = "--:--:--";
    private int _threatCount;

    public string Name { get; init; } = string.Empty;
    public string IntervalLabel { get; init; } = string.Empty;

    public string State
    {
        get => _state;
        set { if (_state != value) { _state = value; OnPropertyChanged(); } }
    }

    public string StateColor
    {
        get => _stateColor;
        set { if (_stateColor != value) { _stateColor = value; OnPropertyChanged(); } }
    }

    public long SweepCount
    {
        get => _sweepCount;
        set { if (_sweepCount != value) { _sweepCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(SummaryText)); } }
    }

    public string LastRunText
    {
        get => _lastRunText;
        set { if (_lastRunText != value) { _lastRunText = value; OnPropertyChanged(); OnPropertyChanged(nameof(SummaryText)); } }
    }

    public int ThreatCount
    {
        get => _threatCount;
        set { if (_threatCount != value) { _threatCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(SummaryText)); } }
    }

    public string SummaryText => $"#{SweepCount} • {LastRunText}";

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? prop = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
}

public record AgentUpdateMessage(
    string AgentName,
    string State,
    string StateColor,
    long SweepCount,
    DateTime Timestamp,
    int ActiveThreats,
    List<SecurityFinding> AllFindingsSnapshot,
    List<BreachAlertEvent> NewBreaches);

/// <summary>
/// Thread-safe, non-blocking continuous multi-agent security orchestrator.
/// Runs 5 independent background security agents on PeriodicTimers with per-agent
/// SemaphoreSlim guards, ConcurrentDictionary state, and a bounded Channel for
/// zero-blocking UI delivery.
/// </summary>
public sealed class SecurityAgentOrchestrator : IDisposable
{
    private sealed record AgentDefinition(
        string Name,
        TimeSpan Interval,
        string IntervalLabel,
        Func<List<SecurityFinding>> ScanFunc);

    private readonly SecurityScannerService _scanner;
    private readonly List<AgentDefinition> _definitions;
    private readonly ConcurrentDictionary<string, List<SecurityFinding>> _agentFindings = new();
    private readonly ConcurrentDictionary<string, string> _fixedKeys = new(); // key -> fix message
    private readonly ConcurrentDictionary<string, DateTime> _breachAlertCooldown = new();
    private readonly ConcurrentDictionary<string, long> _sweepCounts = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _agentLocks = new();

    private readonly Channel<AgentUpdateMessage> _updateChannel = Channel.CreateBounded<AgentUpdateMessage>(
        new BoundedChannelOptions(64)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

    private CancellationTokenSource? _cts;
    private readonly List<Task> _agentTasks = [];
    private volatile bool _isPaused;
    private int _isStarted;

    public ChannelReader<AgentUpdateMessage> Updates => _updateChannel.Reader;
    public bool IsPaused => _isPaused;

    public IReadOnlyList<(string Name, string IntervalLabel)> AgentMetadata =>
        _definitions.Select(d => (d.Name, d.IntervalLabel)).ToList();

    public SecurityAgentOrchestrator(SecurityScannerService scanner)
    {
        _scanner = scanner;
        _definitions =
        [
            new("NetShield", TimeSpan.FromSeconds(15), "15s", () =>
            {
                var list = new List<SecurityFinding>();
                list.AddRange(_scanner.CheckSuspiciousOutboundConnections());
                list.AddRange(_scanner.CheckListeningPorts());
                return list;
            }),
            new("ProcessGuard", TimeSpan.FromSeconds(20), "20s", () =>
                _scanner.CheckSuspiciousProcesses()),
            new("DefenseWatch", TimeSpan.FromSeconds(25), "25s", () =>
            {
                var list = new List<SecurityFinding>();
                list.AddRange(_scanner.CheckFirewallStatus());
                list.AddRange(_scanner.CheckDefenderStatus());
                list.AddRange(_scanner.CheckHostsFileIntegrity());
                return list;
            }),
            new("LogSentinel", TimeSpan.FromSeconds(45), "45s", () =>
                _scanner.CheckSecurityLogBreachEvents()),
            new("HygieneScout", TimeSpan.FromSeconds(75), "75s", () =>
            {
                var list = new List<SecurityFinding>();
                list.AddRange(_scanner.CheckSuspiciousStartupEntries());
                list.AddRange(_scanner.CheckUacStatus());
                list.AddRange(_scanner.CheckLocalAdminsAndGuest());
                list.AddRange(_scanner.CheckPowerShellPolicy());
                list.AddRange(_scanner.CheckPatchAndWebServices());
                list.AddRange(_scanner.CheckExposedSecretFiles());
                list.AddRange(_scanner.CheckCanaryReadiness());
                return list;
            })
        ];

        foreach (var def in _definitions)
        {
            _agentLocks[def.Name] = new SemaphoreSlim(1, 1);
            _sweepCounts[def.Name] = 0;
        }
    }

    public static string GetFindingKey(SecurityFinding f) =>
        $"{f.Category}|{f.Title}|{f.AutoFixActionId}";

    public void Start()
    {
        if (Interlocked.Exchange(ref _isStarted, 1) == 1)
            return;

        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        // Stagger startup slightly so all 5 agents kick off smoothly without CPU spike
        for (int i = 0; i < _definitions.Count; i++)
        {
            var def = _definitions[i];
            int staggerMs = i * 350;
            _agentTasks.Add(Task.Run(() => RunAgentLoopAsync(def, staggerMs, token), token));
        }
    }

    public void SetPaused(bool paused)
    {
        _isPaused = paused;
        foreach (var def in _definitions)
        {
            PublishUpdate(
                def.Name,
                paused ? "PAUSED" : "ARMED",
                paused ? "#8E95A9" : "#38BDF8",
                _sweepCounts[def.Name],
                CountAgentThreats(def.Name),
                []);
        }
    }

    public void MarkFindingFixed(SecurityFinding finding, string fixMessage)
    {
        string key = GetFindingKey(finding);
        _fixedKeys[key] = fixMessage;
    }

    public void ClearFixedKey(SecurityFinding finding)
    {
        _fixedKeys.TryRemove(GetFindingKey(finding), out _);
    }

    /// <summary>
    /// Triggers all 5 agents to execute one immediate parallel non-blocking sweep.
    /// </summary>
    public async Task<ScanReport> RunParallelFullSweepAsync(CancellationToken ct = default)
    {
        var started = DateTime.Now;
        var tasks = _definitions.Select(d => ExecuteSingleAgentSweepAsync(d, forceAlert: false, ct));
        await Task.WhenAll(tasks).ConfigureAwait(false);

        var snapshot = BuildMergedSnapshot();
        return new ScanReport
        {
            ScanStarted = started,
            ScanCompleted = DateTime.Now,
            Findings = snapshot,
            SecurityScore = SecurityScannerService.CalculateScore(snapshot)
        };
    }

    private async Task RunAgentLoopAsync(AgentDefinition def, int initialDelayMs, CancellationToken ct)
    {
        try
        {
            if (initialDelayMs > 0)
                await Task.Delay(initialDelayMs, ct).ConfigureAwait(false);

            // Initial immediate sweep on startup
            if (!_isPaused)
                await ExecuteSingleAgentSweepAsync(def, forceAlert: false, ct).ConfigureAwait(false);

            using var timer = new PeriodicTimer(def.Interval);
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_isPaused) continue;
                await ExecuteSingleAgentSweepAsync(def, forceAlert: false, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task ExecuteSingleAgentSweepAsync(AgentDefinition def, bool forceAlert, CancellationToken ct)
    {
        var gate = _agentLocks[def.Name];
        if (!await gate.WaitAsync(0, ct).ConfigureAwait(false))
            return; // Already running — never overlap or block!

        try
        {
            PublishUpdate(def.Name, "SCANNING", "#38BDF8", _sweepCounts[def.Name], CountAgentThreats(def.Name), []);

            var results = await Task.Run(def.ScanFunc, ct).ConfigureAwait(false);

            // Preserve any fixed state for findings the user already resolved if still transiently reported
            foreach (var f in results)
            {
                string key = GetFindingKey(f);
                if (_fixedKeys.TryGetValue(key, out var fixMsg))
                {
                    f.IsFixed = true;
                    f.FixResultMessage = fixMsg;
                }
            }

            _agentFindings[def.Name] = results;
            long count = _sweepCounts.AddOrUpdate(def.Name, 1, (_, c) => c + 1);

            // Detect new unfixed breach indicators with cooldown deduplication
            var newBreaches = new List<BreachAlertEvent>();
            var now = DateTime.UtcNow;
            foreach (var f in results.Where(r => r.IsBreachIndicator && !r.IsFixed))
            {
                string key = GetFindingKey(f);
                bool shouldAlert = forceAlert ||
                                   !_breachAlertCooldown.TryGetValue(key, out var lastUtc) ||
                                   (now - lastUtc).TotalMinutes >= 10;
                if (shouldAlert)
                {
                    _breachAlertCooldown[key] = now;
                    newBreaches.Add(new BreachAlertEvent
                    {
                        Title = f.Title,
                        Details = f.ObservedEvidence,
                        Source = $"{def.Name} Continuous Agent",
                        RelatedFinding = f
                    });
                }
            }

            int activeThreats = results.Count(r => !r.IsFixed && r.Severity >= FindingSeverity.Medium);
            bool hasBreach = results.Any(r => r.IsBreachIndicator && !r.IsFixed);

            string state = hasBreach ? "BREACH!" : (activeThreats > 0 ? $"{activeThreats} RISK" : "CLEAN ✓");
            string color = hasBreach ? "#F43F5E" : (activeThreats > 0 ? "#38BDF8" : "#10B981");

            PublishUpdate(def.Name, state, color, count, activeThreats, newBreaches);
        }
        catch (OperationCanceledException) { }
        catch
        {
            PublishUpdate(def.Name, "RETRYING", "#F43F5E", _sweepCounts[def.Name], 0, []);
        }
        finally
        {
            gate.Release();
        }
    }

    private int CountAgentThreats(string agentName) =>
        _agentFindings.TryGetValue(agentName, out var list)
            ? list.Count(r => !r.IsFixed && r.Severity >= FindingSeverity.Medium)
            : 0;

    public List<SecurityFinding> BuildMergedSnapshot()
    {
        var merged = new List<SecurityFinding>();
        foreach (var kv in _agentFindings)
            merged.AddRange(kv.Value);
        return merged;
    }

    private void PublishUpdate(
        string agentName,
        string state,
        string stateColor,
        long sweepCount,
        int activeThreats,
        List<BreachAlertEvent> newBreaches)
    {
        var msg = new AgentUpdateMessage(
            agentName,
            state,
            stateColor,
            sweepCount,
            DateTime.Now,
            activeThreats,
            BuildMergedSnapshot(),
            newBreaches);

        _updateChannel.Writer.TryWrite(msg);
    }

    public void Dispose()
    {
        try
        {
            _cts?.Cancel();
            _updateChannel.Writer.TryComplete();
            foreach (var gate in _agentLocks.Values)
                gate.Dispose();
            _cts?.Dispose();
        }
        catch { }
    }
}
