using System.IO;
using OzzieAI.CyberGuy.Models;

namespace OzzieAI.CyberGuy.Services;

/// <summary>
/// Real-time breach sentinel that watches the deployed Canary tripwire file
/// so any unauthorized modification, rename, or deletion fires an instant Breach Alert.
/// </summary>
public class BreachMonitorService : IDisposable
{
    private FileSystemWatcher? _canaryWatcher;
    private DateTime _lastAlertUtc = DateTime.MinValue;
    private bool _suppressSelfWrite;

    public event Action<BreachAlertEvent>? OnLiveBreachDetected;

    public bool IsCanaryArmed => _canaryWatcher != null && File.Exists(RemediationService.GetCanaryFilePath());

    public void SuppressNextCanaryEvent()
    {
        _suppressSelfWrite = true;
        Task.Delay(1500).ContinueWith(_ => _suppressSelfWrite = false);
    }

    public void ArmCanaryWatcher()
    {
        StopWatcher();
        string canaryPath = RemediationService.GetCanaryFilePath();
        string? dir = Path.GetDirectoryName(canaryPath);
        string fileName = Path.GetFileName(canaryPath);

        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir) || !File.Exists(canaryPath))
            return;

        _canaryWatcher = new FileSystemWatcher(dir, fileName)
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.LastAccess | NotifyFilters.FileName | NotifyFilters.Size,
            EnableRaisingEvents = true
        };

        _canaryWatcher.Changed += (_, e) => TriggerCanaryBreach("Modified", e.FullPath);
        _canaryWatcher.Deleted += (_, e) => TriggerCanaryBreach("Deleted", e.FullPath);
        _canaryWatcher.Renamed += (_, e) => TriggerCanaryBreach($"Renamed to {e.Name}", e.FullPath);
    }

    private void TriggerCanaryBreach(string action, string path)
    {
        if (_suppressSelfWrite) return;
        if ((DateTime.UtcNow - _lastAlertUtc).TotalSeconds < 5) return;
        _lastAlertUtc = DateTime.UtcNow;

        var finding = new SecurityFinding
        {
            Category = "Canary Tripwire Breach",
            Title = $"CANARY TRIPWIRE TRIGGERED ({action})",
            Severity = FindingSeverity.Critical,
            IsBreachIndicator = true,
            ObservedEvidence = $"Decoy credential file '{path}' was {action.ToLowerInvariant()} at {DateTime.Now:HH:mm:ss}. This is a high-confidence indicator of unauthorized access, ransomware, or credential harvesting.",
            RecommendationSummary = "Activate Emergency Lockdown immediately and inspect active processes and network connections.",
            DetailedFixInstructions = "Click 'Emergency Lockdown' to enforce all Firewall profiles and re-arm Windows Defender.",
            AutoFixActionId = "EMERGENCY_LOCKDOWN",
            AutoFixLabel = "Emergency Lockdown",
            RequiresAdmin = true
        };

        OnLiveBreachDetected?.Invoke(new BreachAlertEvent
        {
            Title = finding.Title,
            Details = finding.ObservedEvidence,
            Source = "Real-Time Canary Sentinel",
            RelatedFinding = finding
        });
    }

    public void StopWatcher()
    {
        if (_canaryWatcher != null)
        {
            _canaryWatcher.EnableRaisingEvents = false;
            _canaryWatcher.Dispose();
            _canaryWatcher = null;
        }
    }

    public void Dispose() => StopWatcher();
}
