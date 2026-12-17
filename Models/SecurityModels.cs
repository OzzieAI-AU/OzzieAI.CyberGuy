using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace OzzieAI.CyberGuy.Models;

public enum FindingSeverity { Info, Low, Medium, High, Critical }

public enum LlmProviderType
{
    Ollama,
    LMStudio,
    OpenAI,
    Anthropic,
    Gemini,
    DeepSeek,
    Grok,
    OpenAICompatible
}

public class SecurityFinding : INotifyPropertyChanged
{
    private bool _isFixed;
    private bool _isFixing;
    private string _fixResultMessage = string.Empty;

    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Category { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public FindingSeverity Severity { get; set; }
    public bool IsBreachIndicator { get; set; }
    public string ObservedEvidence { get; set; } = string.Empty;
    public string RecommendationSummary { get; set; } = string.Empty;
    public string DetailedFixInstructions { get; set; } = string.Empty;
    public DateTime DetectedAt { get; set; } = DateTime.Now;

    // One-Click Auto-Fix metadata
    public string AutoFixActionId { get; set; } = string.Empty;
    public string AutoFixTarget { get; set; } = string.Empty;
    public string AutoFixLabel { get; set; } = "Auto-Fix";
    public bool RequiresAdmin { get; set; }

    public bool CanAutoFix => !string.IsNullOrWhiteSpace(AutoFixActionId);
    public bool ShowAutoFixButton => CanAutoFix && !IsFixed;

    public bool IsFixed
    {
        get => _isFixed;
        set
        {
            if (_isFixed == value) return;
            _isFixed = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ShowAutoFixButton));
            OnPropertyChanged(nameof(SeverityColor));
            OnPropertyChanged(nameof(SeverityBadgeText));
            OnPropertyChanged(nameof(CardBorderColor));
        }
    }

    public bool IsFixing
    {
        get => _isFixing;
        set
        {
            if (_isFixing == value) return;
            _isFixing = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(AutoFixButtonText));
            OnPropertyChanged(nameof(CanClickAutoFix));
        }
    }

    public bool CanClickAutoFix => !IsFixing && !IsFixed;

    public string AutoFixButtonText => IsFixing ? "Fixing..." : AutoFixLabel;

    public string FixResultMessage
    {
        get => _fixResultMessage;
        set
        {
            if (_fixResultMessage == value) return;
            _fixResultMessage = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(HasFixResultMessage));
        }
    }

    public bool HasFixResultMessage => !string.IsNullOrWhiteSpace(_fixResultMessage);

    // 3 Signature Bright Neons: Magenta (#F43F5E), Cyan (#38BDF8), Lime (#10B981)
    public string SeverityColor
    {
        get
        {
            if (IsFixed) return "#10B981"; // Volt Acid Lime when fixed!
            return Severity switch
            {
                FindingSeverity.Critical => "#F43F5E", // Hot Neon Magenta
                FindingSeverity.High => "#F43F5E",     // Hot Neon Magenta
                FindingSeverity.Medium => "#38BDF8",   // Electric Cyber Cyan
                FindingSeverity.Low => "#38BDF8",      // Electric Cyber Cyan
                _ => "#10B981"                         // Volt Acid Lime (Info/Secure)
            };
        }
    }

    public string SeverityBadgeText => IsFixed
        ? "FIXED ✓"
        : IsBreachIndicator
            ? $"BREACH • {Severity.ToString().ToUpperInvariant()}"
            : Severity.ToString().ToUpperInvariant();

    public string CardBorderColor => IsFixed
        ? "#10B981"
        : IsBreachIndicator
            ? "#F43F5E"
            : "#272A36";

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class ScanReport
{
    public string MachineName { get; set; } = Environment.MachineName;
    public string OsVersion { get; set; } = Environment.OSVersion.ToString();
    public DateTime ScanStarted { get; set; } = DateTime.Now;
    public DateTime? ScanCompleted { get; set; }
    public int SecurityScore { get; set; } = 100;
    public bool BreachDetected => Findings.Any(f => f.IsBreachIndicator && !f.IsFixed);
    public int BreachCount => Findings.Count(f => f.IsBreachIndicator && !f.IsFixed);
    public List<SecurityFinding> Findings { get; set; } = [];
}

public class BreachAlertEvent
{
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public DateTime DetectedAt { get; set; } = DateTime.Now;
    public SecurityFinding? RelatedFinding { get; set; }
}

public class ToastNotification
{
    public string Title { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string AccentColor { get; set; } = "#38BDF8";
    public bool IsBreach { get; set; }
    public string Timestamp { get; set; } = DateTime.Now.ToString("HH:mm:ss");
}

public class ChatMessage
{
    public string Role { get; set; } = "User"; // "User" or "OzzieAI"
    public string Content { get; set; } = string.Empty;
    public string Timestamp { get; set; } = DateTime.Now.ToString("HH:mm");
    public bool IsUser => Role == "User";
    public string RoleColor => IsUser ? "#10B981" : "#38BDF8";
}

public class AppSettings
{
    public LlmProviderType Provider { get; set; } = LlmProviderType.Ollama;
    public string BaseUrl { get; set; } = "http://localhost:11434";
    public string ModelName { get; set; } = "llama3.1";
    public string ApiKey { get; set; } = string.Empty;
    public double Temperature { get; set; } = 0.2;

    // Auto-Scan & Breach Alert Preferences
    public bool AutoScanEnabled { get; set; } = true;
    public int AutoScanIntervalMinutes { get; set; } = 5;
    public bool EnableBreachPopups { get; set; } = true;
    public bool EnableBreachSound { get; set; } = true;
    public bool EnableTrayNotifications { get; set; } = true;
}
