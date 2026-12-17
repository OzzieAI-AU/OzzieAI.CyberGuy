using System.Collections.ObjectModel;
using System.IO;
using System.Media;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using OzzieAI.CyberGuy.Models;
using OzzieAI.CyberGuy.Services;
using OzzieAI.CyberGuy.Views;

namespace OzzieAI.CyberGuy;

public partial class MainWindow : Window
{
    private readonly SecurityScannerService _scanner = new();
    private readonly RemediationService _remediation = new();
    private readonly BreachMonitorService _breachMonitor = new();
    private readonly SecurityAgentOrchestrator _agentOrchestrator;
    private readonly LlmService _llm = new();

    private readonly ObservableCollection<SecurityFinding> _visibleFindings = [];
    private readonly ObservableCollection<ToastNotification> _notifications = [];
    private readonly ObservableCollection<ChatMessage> _chatHistory = [];
    private readonly ObservableCollection<AgentStatusItem> _agentItems = [];
    private readonly Dictionary<string, AgentStatusItem> _agentLookup = new();

    private readonly DispatcherTimer _autoScanTimer = new();
    private readonly CancellationTokenSource _uiConsumerCts = new();
    private System.Windows.Forms.NotifyIcon? _trayIcon;

    private AppSettings _settings;
    private ScanReport? _latestReport;
    private BreachAlertEvent? _latestBreach;
    private bool _isScanning;
    private bool _breachPopupOpen;

    public MainWindow()
    {
        InitializeComponent();
        _settings = SettingsService.Load();
        _agentOrchestrator = new SecurityAgentOrchestrator(_scanner);

        FindingsList.ItemsSource = _visibleFindings;
        NotificationsList.ItemsSource = _notifications;
        ChatList.ItemsSource = _chatHistory;
        AgentsList.ItemsSource = _agentItems;

        foreach (var (name, intervalLabel) in _agentOrchestrator.AgentMetadata)
        {
            var item = new AgentStatusItem { Name = name, IntervalLabel = intervalLabel };
            _agentItems.Add(item);
            _agentLookup[name] = item;
        }

        SeverityFilterCombo.ItemsSource = new[]
        {
            "All Findings",
            "Breach Indicators",
            "Auto-Fixable",
            "Critical",
            "High",
            "Medium",
            "Low",
            "Info"
        };
        SeverityFilterCombo.SelectedIndex = 0;

        UpdateProviderLabel();
        UpdatePrivilegeBadge();
        InitializeTrayIcon();

        _scanner.OnProgress += (pct, msg) => Dispatcher.Invoke(() =>
        {
            ScanProgress.Value = pct;
            StatusSubtitle.Text = msg;
        });

        _scanner.OnNotification += (title, msg, color) => Dispatcher.Invoke(() =>
        {
            AddNotification(title, msg, color, isBreach: color == "#F43F5E");
        });

        _scanner.OnBreachDetected += breach => Dispatcher.Invoke(() => HandleBreachDetected(breach));
        _breachMonitor.OnLiveBreachDetected += breach => Dispatcher.Invoke(() => HandleBreachDetected(breach, addFindingToReport: true));

        _autoScanTimer.Tick += async (_, _) =>
        {
            if (!_isScanning && _settings.AutoScanEnabled)
                await ExecuteFullAuditAsync(isAutoScan: true);
        };

        ConfigureAutoScanTimer();
        ArmCanaryIfPresent();

        _chatHistory.Add(new ChatMessage
        {
            Role = "OzzieAI",
            Content = "OzzieAI.CyberGuy Superhero Shield is ONLINE! Automatic threat & breach scanning is starting now. Click any Volt-Lime Auto-Fix button to neutralize issues in one click, or ask me about any finding."
        });

        Loaded += (_, _) =>
        {
            // Launch all 5 thread-safe, non-blocking continuous security agents
            _agentOrchestrator.SetPaused(!_settings.AutoScanEnabled);
            _agentOrchestrator.Start();
            _ = ConsumeAgentUpdatesAsync(_uiConsumerCts.Token);
        };

        Closed += (_, _) =>
        {
            _uiConsumerCts.Cancel();
            _autoScanTimer.Stop();
            _agentOrchestrator.Dispose();
            _breachMonitor.Dispose();
            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
        };
    }

    // =========================================================
    // CUSTOM TITLE BAR WINDOW CONTROLS
    // =========================================================
    private void MinimizeBtn_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaximizeBtn_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        MaximizeBtn.Content = WindowState == WindowState.Maximized ? "❐" : "□";
    }

    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();

    // =========================================================
    // TRAY ICON & NATIVE WINDOWS BREACH NOTIFICATIONS
    // =========================================================
    private void InitializeTrayIcon()
    {
        try
        {
            var iconStream = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/cyberguy.ico"))?.Stream;
            _trayIcon = new System.Windows.Forms.NotifyIcon
            {
                Icon = iconStream != null ? new System.Drawing.Icon(iconStream) : System.Drawing.SystemIcons.Shield,
                Visible = true,
                Text = "OzzieAI.CyberGuy — Superhero Security Sentinel"
            };
            _trayIcon.BalloonTipClicked += (_, _) => Dispatcher.Invoke(() =>
            {
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
            });
        }
        catch { /* Non-fatal if tray icon unavailable */ }
    }

    private void SendTrayNotification(string title, string message, bool isError)
    {
        if (!_settings.EnableTrayNotifications || _trayIcon == null) return;
        try
        {
            _trayIcon.ShowBalloonTip(
                isError ? 10000 : 5000,
                title,
                message.Length > 220 ? message[..220] + "..." : message,
                isError ? System.Windows.Forms.ToolTipIcon.Error : System.Windows.Forms.ToolTipIcon.Info);
        }
        catch { }
    }

    private void UpdatePrivilegeBadge()
    {
        bool isAdmin = RemediationService.IsRunningAsAdministrator();
        AdminBadgeText.Text = isAdmin ? "★ ADMIN SHIELD" : "STANDARD MODE";
        AdminBadgeText.Foreground = BrushFromHex(isAdmin ? "#10B981" : "#8E95A9");
        AdminBadge.BorderBrush = BrushFromHex(isAdmin ? "#10B981" : "#3A3F52");
    }

    private void ArmCanaryIfPresent()
    {
        _breachMonitor.ArmCanaryWatcher();
        bool armed = _breachMonitor.IsCanaryArmed;
        CanaryPillText.Text = armed ? "● CANARY: ARMED" : "CANARY: UNARMED";
        CanaryPillText.Foreground = BrushFromHex(armed ? "#10B981" : "#8E95A9");
        CanaryPill.BorderBrush = BrushFromHex(armed ? "#10B981" : "#272A36");
    }

    private void ConfigureAutoScanTimer()
    {
        _autoScanTimer.Stop();
        int mins = Math.Clamp(_settings.AutoScanIntervalMinutes, 1, 120);
        _autoScanTimer.Interval = TimeSpan.FromMinutes(mins);

        if (_settings.AutoScanEnabled)
        {
            _autoScanTimer.Start();
            _agentOrchestrator.SetPaused(false);
            AutoScanPillText.Text = $"● 24/7 AGENTS: ON ({mins}m)";
            AutoScanPillText.Foreground = BrushFromHex("#38BDF8");
            AutoScanPill.BorderBrush = BrushFromHex("#38BDF8");
        }
        else
        {
            _agentOrchestrator.SetPaused(true);
            AutoScanPillText.Text = "○ 24/7 AGENTS: PAUSED";
            AutoScanPillText.Foreground = BrushFromHex("#8E95A9");
            AutoScanPill.BorderBrush = BrushFromHex("#272A36");
        }
    }

    private void AutoScanPill_Click(object sender, MouseButtonEventArgs e)
    {
        _settings.AutoScanEnabled = !_settings.AutoScanEnabled;
        SettingsService.Save(_settings);
        ConfigureAutoScanTimer();
        AddNotification("Auto-Scan Updated",
            _settings.AutoScanEnabled
                ? $"Background threat & breach scanning enabled (every {_settings.AutoScanIntervalMinutes} min)."
                : "Automatic background scanning paused.",
            _settings.AutoScanEnabled ? "#38BDF8" : "#8E95A9");
    }

    private void UpdateProviderLabel() =>
        ActiveProviderLabel.Text = $"Provider: {_settings.Provider} ({_settings.ModelName})";

    // =========================================================
    // SCANNING & BREACH TESTING
    // =========================================================
    private async void RunAuditBtn_Click(object sender, RoutedEventArgs e) =>
        await ExecuteFullAuditAsync(isAutoScan: false);

    private async void BreachTestBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanning) return;
        _isScanning = true;
        SetScanButtonsEnabled(false);

        try
        {
            AddNotification("Breach Test Started", "Running 6-point active breach & compromise forensic test...", "#F43F5E");
            var breachReport = await _scanner.RunBreachTestAsync();
            _latestReport = breachReport;
            RefreshScoreAndBreachUi();
            ApplySeverityFilter();
            LastScanLabel.Text = $"  •  Breach test: {DateTime.Now:HH:mm:ss}";

            if (!breachReport.BreachDetected)
            {
                AddNotification("Breach Test Passed", "Zero active breach indicators detected on this PC.", "#10B981");
                SendTrayNotification("OzzieAI.CyberGuy — Breach Test Passed", "No active breach indicators were detected.", isError: false);
            }
        }
        catch (Exception ex)
        {
            AddNotification("Breach Test Error", ex.Message, "#F43F5E");
        }
        finally
        {
            _isScanning = false;
            SetScanButtonsEnabled(true);
        }
    }

    private async Task ExecuteFullAuditAsync(bool isAutoScan)
    {
        if (_isScanning) return;
        _isScanning = true;
        SetScanButtonsEnabled(false);

        if (isAutoScan)
            AddNotification("Auto-Scan Running", "Automatic full threat & breach scan initiated.", "#38BDF8");

        try
        {
            _latestReport = await _scanner.RunFullAuditAsync();
            RefreshScoreAndBreachUi();
            ApplySeverityFilter();
            ArmCanaryIfPresent();
            LastScanLabel.Text = $"  •  Last scan: {DateTime.Now:HH:mm:ss}";
        }
        catch (Exception ex)
        {
            AddNotification("Audit Error", ex.Message, "#F43F5E");
        }
        finally
        {
            _isScanning = false;
            SetScanButtonsEnabled(true);
        }
    }

    private void SetScanButtonsEnabled(bool enabled)
    {
        RunAuditBtn.IsEnabled = enabled;
        BreachTestBtn.IsEnabled = enabled;
        AutoFixAllBtn.IsEnabled = enabled;
    }

    private void RefreshScoreAndBreachUi()
    {
        if (_latestReport == null) return;
        _latestReport.SecurityScore = SecurityScannerService.CalculateScore(_latestReport.Findings);

        ScoreText.Text = $"{_latestReport.SecurityScore}";
        ScoreText.Foreground = BrushFromHex(
            _latestReport.SecurityScore >= 80 ? "#10B981" :
            _latestReport.SecurityScore >= 50 ? "#38BDF8" : "#F43F5E");

        bool breach = _latestReport.BreachDetected;
        BreachStatusText.Text = breach ? $"{_latestReport.BreachCount} ALERT!" : "CLEAN ✓";
        BreachStatusText.Foreground = BrushFromHex(breach ? "#F43F5E" : "#10B981");
        BreachStatusCard.BorderBrush = BrushFromHex(breach ? "#F43F5E" : "#272A36");
        ScanProgress.Foreground = BrushFromHex(breach ? "#F43F5E" : "#38BDF8");

        if (!breach)
            BreachBanner.Visibility = Visibility.Collapsed;
    }

    // =========================================================
    // BREACH NOTIFICATION PIPELINE (Banner + Sound + Tray + Modal)
    // =========================================================
    private void HandleBreachDetected(BreachAlertEvent breach, bool addFindingToReport = false)
    {
        _latestBreach = breach;

        if (addFindingToReport && breach.RelatedFinding != null)
        {
            _latestReport ??= new ScanReport();
            _latestReport.Findings.Insert(0, breach.RelatedFinding);
            ApplySeverityFilter();
            RefreshScoreAndBreachUi();
        }

        // 1. Pinned Live Notification
        AddNotification($"⚠ BREACH: {breach.Title}", breach.Details, "#F43F5E", isBreach: true);

        // 2. Prominent Neon Magenta Breach Banner
        BreachBannerText.Text = $"{breach.Title} — {breach.Source}";
        BreachBanner.Visibility = Visibility.Visible;

        // 3. Audible System Alert
        if (_settings.EnableBreachSound)
        {
            try { SystemSounds.Exclamation.Play(); } catch { }
        }

        // 4. Native Windows Desktop Tray Notification
        SendTrayNotification($"BREACH ALERT: {breach.Title}", breach.Details, isError: true);

        // 5. High-Priority Topmost Breach Popup Window
        if (_settings.EnableBreachPopups && !_breachPopupOpen)
        {
            _breachPopupOpen = true;
            var alertWin = new BreachAlertWindow(breach, _remediation);
            alertWin.Closed += (_, _) =>
            {
                _breachPopupOpen = false;
                if (alertWin.WasFixed)
                    RefreshScoreAndBreachUi();
            };
            alertWin.Show();
        }
    }

    private async void ContainBreachBtn_Click(object sender, RoutedEventArgs e)
    {
        ContainBreachBtn.IsEnabled = false;
        try
        {
            var target = _latestBreach?.RelatedFinding ?? new SecurityFinding
            {
                AutoFixActionId = "EMERGENCY_LOCKDOWN",
                AutoFixLabel = "Emergency Lockdown"
            };
            await FixSingleFindingAsync(target);
            RefreshScoreAndBreachUi();
        }
        finally
        {
            ContainBreachBtn.IsEnabled = true;
        }
    }

    private void DismissBreachBanner_Click(object sender, RoutedEventArgs e) =>
        BreachBanner.Visibility = Visibility.Collapsed;

    // =========================================================
    // ONE-CLICK AUTO-FIX ENGINE
    // =========================================================
    private async void AutoFixItemBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: SecurityFinding finding }) return;
        await FixSingleFindingAsync(finding);
    }

    private async void AutoFixAllBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_latestReport == null) return;

        // Exclude ELEVATE_AS_ADMIN from bulk auto-fix since it restarts the app
        var fixable = _latestReport.Findings
            .Where(f => f.CanAutoFix && !f.IsFixed && f.AutoFixActionId != "ELEVATE_AS_ADMIN" &&
                        f.AutoFixActionId != "REVIEW_LOCAL_ADMINS" && f.AutoFixActionId != "OPEN_WINDOWS_UPDATE")
            .ToList();

        if (fixable.Count == 0)
        {
            AddNotification("Auto-Fix All", "No remaining automated fixes to apply.", "#10B981");
            return;
        }

        AutoFixAllBtn.IsEnabled = false;
        int fixedCount = 0;

        foreach (var finding in fixable)
        {
            if (await FixSingleFindingAsync(finding))
                fixedCount++;
        }

        AutoFixAllBtn.IsEnabled = true;
        RefreshScoreAndBreachUi();
        AddNotification("Auto-Fix All Complete", $"Successfully fixed {fixedCount} of {fixable.Count} issue(s)!", "#10B981");
    }

    private async Task<bool> FixSingleFindingAsync(SecurityFinding finding)
    {
        if (finding.IsFixing || finding.IsFixed) return false;
        finding.IsFixing = true;

        try
        {
            if (finding.AutoFixActionId == "DEPLOY_CANARY")
                _breachMonitor.SuppressNextCanaryEvent();

            var result = await _remediation.ApplyAutoFixAsync(finding);
            finding.FixResultMessage = result.Success ? $"✓ {result.Message}" : $"✕ {result.Message}";

            if (result.Success)
            {
                finding.IsFixed = true;
                _agentOrchestrator.MarkFindingFixed(finding, result.Message);
                AddNotification("Auto-Fix Applied", $"{finding.Title}: {result.Message}", "#10B981");

                if (finding.AutoFixActionId == "DEPLOY_CANARY")
                    ArmCanaryIfPresent();

                RefreshScoreAndBreachUi();
                return true;
            }
            else
            {
                AddNotification("Auto-Fix Notice", $"{finding.Title}: {result.Message}", "#F43F5E");
                return false;
            }
        }
        finally
        {
            finding.IsFixing = false;
        }
    }

    // =========================================================
    // FILTERING, SETTINGS & AI ANALYST CHAT
    // =========================================================
    private void SeverityFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        ApplySeverityFilter();

    private void ApplySeverityFilter()
    {
        if (_latestReport == null) return;
        string selected = SeverityFilterCombo.SelectedItem?.ToString() ?? "All Findings";

        _visibleFindings.Clear();
        IEnumerable<SecurityFinding> filtered = selected switch
        {
            "Breach Indicators" => _latestReport.Findings.Where(f => f.IsBreachIndicator),
            "Auto-Fixable" => _latestReport.Findings.Where(f => f.CanAutoFix && !f.IsFixed),
            "All Findings" => _latestReport.Findings
                .OrderByDescending(f => f.IsBreachIndicator && !f.IsFixed)
                .ThenBy(f => f.IsFixed)
                .ThenByDescending(f => f.Severity),
            _ => _latestReport.Findings.Where(f => f.Severity.ToString() == selected)
        };

        foreach (var item in filtered)
            _visibleFindings.Add(item);

        FindingsCountText.Text = $"{_visibleFindings.Count} item(s)";
    }

    private void SettingsBtn_Click(object sender, RoutedEventArgs e)
    {
        var modal = new SettingsWindow(_settings) { Owner = this };
        if (modal.ShowDialog() == true)
        {
            _settings = modal.Settings;
            UpdateProviderLabel();
            ConfigureAutoScanTimer();
            AddNotification("Settings Saved",
                $"Active LLM: {_settings.Provider} ({_settings.ModelName}) | Auto-Scan: {(_settings.AutoScanEnabled ? $"Every {_settings.AutoScanIntervalMinutes}m" : "OFF")}",
                "#10B981");
        }
    }

    private void ClearNotificationsBtn_Click(object sender, RoutedEventArgs e) => _notifications.Clear();

    private void AddNotification(string title, string message, string accentHex, bool isBreach = false)
    {
        _notifications.Insert(0, new ToastNotification
        {
            Title = title,
            Message = message,
            AccentColor = accentHex,
            IsBreach = isBreach
        });

        while (_notifications.Count > 80)
            _notifications.RemoveAt(_notifications.Count - 1);
    }

    private async void SendChatBtn_Click(object sender, RoutedEventArgs e) => await SendChatAsync();

    private async void ChatInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) await SendChatAsync();
    }

    private async Task SendChatAsync()
    {
        string question = ChatInput.Text.Trim();
        if (string.IsNullOrEmpty(question)) return;

        ChatInput.Clear();
        SendChatBtn.IsEnabled = false;
        _chatHistory.Add(new ChatMessage { Role = "User", Content = question });
        ChatScroll.ScrollToEnd();

        try
        {
            string reply = await _llm.AskAboutScanAsync(_settings, _latestReport, question);
            _chatHistory.Add(new ChatMessage { Role = "OzzieAI", Content = reply });
        }
        catch (Exception ex)
        {
            _chatHistory.Add(new ChatMessage
            {
                Role = "OzzieAI",
                Content = $"Could not reach {_settings.Provider} at {_settings.BaseUrl}: {ex.Message}"
            });
        }
        finally
        {
            SendChatBtn.IsEnabled = true;
            ChatScroll.ScrollToEnd();
        }
    }

    private async Task ConsumeAgentUpdatesAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var update in _agentOrchestrator.Updates.ReadAllAsync(ct))
            {
                if (_agentLookup.TryGetValue(update.AgentName, out var item))
                {
                    item.State = update.State;
                    item.StateColor = update.StateColor;
                    item.SweepCount = update.SweepCount;
                    item.LastRunText = update.Timestamp.ToString("HH:mm:ss");
                    item.ThreatCount = update.ActiveThreats;
                }

                // Update live dashboard snapshot without blocking any background agent
                if (!_isScanning && update.AllFindingsSnapshot.Count > 0)
                {
                    _latestReport = new ScanReport
                    {
                        ScanStarted = update.Timestamp,
                        ScanCompleted = update.Timestamp,
                        Findings = update.AllFindingsSnapshot,
                        SecurityScore = SecurityScannerService.CalculateScore(update.AllFindingsSnapshot)
                    };
                    RefreshScoreAndBreachUi();
                    ApplySeverityFilter();
                    LastScanLabel.Text = $"  •  Live agent sweep ({update.AgentName}): {update.Timestamp:HH:mm:ss}";
                    ScanProgress.Value = 100;
                    StatusSubtitle.Text = $"5 thread-safe security agents monitoring continuously (last: {update.AgentName}).";
                }

                foreach (var breach in update.NewBreaches)
                {
                    HandleBreachDetected(breach, addFindingToReport: false);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private static SolidColorBrush BrushFromHex(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}
