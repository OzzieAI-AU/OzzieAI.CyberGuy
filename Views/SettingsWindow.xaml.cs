using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using OzzieAI.CyberGuy.Models;
using OzzieAI.CyberGuy.Services;

namespace OzzieAI.CyberGuy.Views;

public partial class SettingsWindow : Window
{
    public AppSettings Settings { get; private set; }

    private readonly LlmService _llmService = new();
    private readonly DispatcherTimer _apiKeyDebounceTimer;
    private CancellationTokenSource? _fetchCts;
    private bool _isInitializing = true;
    private bool _showingPlainKey;
    private bool _syncingKeyBoxes;
    private string _lastFetchedSignature = string.Empty;

    private static readonly int[] IntervalOptions = [1, 3, 5, 10, 15, 30, 60];

    public SettingsWindow(AppSettings current)
    {
        InitializeComponent();

        Settings = new AppSettings
        {
            Provider = current.Provider,
            BaseUrl = current.BaseUrl,
            ModelName = current.ModelName,
            ApiKey = current.ApiKey,
            Temperature = current.Temperature,
            AutoScanEnabled = current.AutoScanEnabled,
            AutoScanIntervalMinutes = current.AutoScanIntervalMinutes,
            EnableBreachPopups = current.EnableBreachPopups,
            EnableBreachSound = current.EnableBreachSound,
            EnableTrayNotifications = current.EnableTrayNotifications
        };

        _apiKeyDebounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(550) };
        _apiKeyDebounceTimer.Tick += async (_, _) =>
        {
            _apiKeyDebounceTimer.Stop();
            await LoadModelsAsync(force: false);
        };

        ProviderCombo.ItemsSource = Enum.GetValues<LlmProviderType>();
        ProviderCombo.SelectedItem = Settings.Provider;
        BaseUrlBox.Text = Settings.BaseUrl;
        ApiKeyBox.Password = Settings.ApiKey;
        ApiKeyPlainBox.Text = Settings.ApiKey;
        ModelCombo.Text = Settings.ModelName;

        AutoScanCheck.IsChecked = Settings.AutoScanEnabled;
        ScanIntervalCombo.ItemsSource = IntervalOptions.Select(m => $"Every {m} min").ToList();
        int idx = Array.IndexOf(IntervalOptions, Settings.AutoScanIntervalMinutes);
        ScanIntervalCombo.SelectedIndex = idx >= 0 ? idx : 2; // default 5 min

        BreachPopupsCheck.IsChecked = Settings.EnableBreachPopups;
        BreachSoundCheck.IsChecked = Settings.EnableBreachSound;
        TrayNotifyCheck.IsChecked = Settings.EnableTrayNotifications;

        UpdateApiKeyHint();
        _isInitializing = false;

        Loaded += async (_, _) =>
        {
            // Automatically fetch models on open if local provider or API key is already saved
            if (!LlmService.RequiresApiKey(GetSelectedProvider()) || GetApiKey().Length >= 8)
                await LoadModelsAsync(force: true);
        };

        Closed += (_, _) =>
        {
            _apiKeyDebounceTimer.Stop();
            _fetchCts?.Cancel();
        };
    }

    private LlmProviderType GetSelectedProvider() =>
        ProviderCombo.SelectedItem is LlmProviderType p ? p : LlmProviderType.Ollama;

    private string GetApiKey() =>
        (_showingPlainKey ? ApiKeyPlainBox.Text : ApiKeyBox.Password).Trim();

    private void UpdateApiKeyHint()
    {
        var p = GetSelectedProvider();
        ApiKeyHint.Text = LlmService.RequiresApiKey(p)
            ? "Models auto-load as soon as you enter your key"
            : "Optional for local AI — models auto-load from endpoint";
    }

    private async void ProviderCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing || ProviderCombo.SelectedItem is not LlmProviderType p) return;

        BaseUrlBox.Text = LlmService.GetDefaultBaseUrl(p);
        ModelCombo.ItemsSource = null;
        ModelCombo.Text = LlmService.GetDefaultModel(p);
        _lastFetchedSignature = string.Empty;
        UpdateApiKeyHint();

        if (!LlmService.RequiresApiKey(p) || GetApiKey().Length >= 8)
        {
            await LoadModelsAsync(force: true);
        }
        else
        {
            SetModelStatus("Enter API key to auto-load models", "#8E95A9");
        }
    }

    private void ApiKeyBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing || _syncingKeyBoxes) return;
        _syncingKeyBoxes = true;
        ApiKeyPlainBox.Text = ApiKeyBox.Password;
        _syncingKeyBoxes = false;
        ScheduleModelAutoLoad();
    }

    private void ApiKeyPlainBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_isInitializing || _syncingKeyBoxes) return;
        _syncingKeyBoxes = true;
        ApiKeyBox.Password = ApiKeyPlainBox.Text;
        _syncingKeyBoxes = false;
        ScheduleModelAutoLoad();
    }

    private void ScheduleModelAutoLoad()
    {
        _apiKeyDebounceTimer.Stop();
        var key = GetApiKey();
        if (key.Length >= 8 || !LlmService.RequiresApiKey(GetSelectedProvider()))
        {
            SetModelStatus("Key detected — loading models...", "#38BDF8");
            _apiKeyDebounceTimer.Start();
        }
        else if (key.Length == 0 && LlmService.RequiresApiKey(GetSelectedProvider()))
        {
            SetModelStatus("Enter API key to auto-load models", "#8E95A9");
        }
    }

    private async void ApiKeyBox_LostFocus(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;
        _apiKeyDebounceTimer.Stop();
        if (GetApiKey().Length >= 8)
            await LoadModelsAsync(force: false);
    }

    private async void BaseUrlBox_LostFocus(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;
        if (!LlmService.RequiresApiKey(GetSelectedProvider()) || GetApiKey().Length >= 8)
            await LoadModelsAsync(force: false);
    }

    private async void RefreshModelsBtn_Click(object sender, RoutedEventArgs e) =>
        await LoadModelsAsync(force: true);

    private void ToggleKeyBtn_Click(object sender, RoutedEventArgs e)
    {
        _showingPlainKey = !_showingPlainKey;
        if (_showingPlainKey)
        {
            ApiKeyPlainBox.Text = ApiKeyBox.Password;
            ApiKeyBox.Visibility = Visibility.Collapsed;
            ApiKeyPlainBox.Visibility = Visibility.Visible;
            ToggleKeyBtn.Content = "Hide";
        }
        else
        {
            ApiKeyBox.Password = ApiKeyPlainBox.Text;
            ApiKeyPlainBox.Visibility = Visibility.Collapsed;
            ApiKeyBox.Visibility = Visibility.Visible;
            ToggleKeyBtn.Content = "Show";
        }
    }

    private async Task LoadModelsAsync(bool force)
    {
        var provider = GetSelectedProvider();
        var baseUrl = BaseUrlBox.Text.Trim();
        var apiKey = GetApiKey();

        if (LlmService.RequiresApiKey(provider) && string.IsNullOrWhiteSpace(apiKey))
        {
            SetModelStatus("Enter API key to load models", "#8E95A9");
            return;
        }

        string signature = $"{provider}|{baseUrl}|{apiKey}";
        if (!force && signature == _lastFetchedSignature)
            return;

        _fetchCts?.Cancel();
        _fetchCts = new CancellationTokenSource();
        var ct = _fetchCts.Token;

        RefreshModelsBtn.IsEnabled = false;
        SetModelStatus($"Fetching {provider} models...", "#38BDF8");

        try
        {
            var models = await _llmService.FetchModelsAsync(provider, baseUrl, apiKey, ct);
            if (ct.IsCancellationRequested) return;

            _lastFetchedSignature = signature;

            string currentModel = ModelCombo.Text.Trim();
            ModelCombo.ItemsSource = models;

            if (models.Count > 0)
            {
                if (!string.IsNullOrEmpty(currentModel) &&
                    models.Any(m => m.Equals(currentModel, StringComparison.OrdinalIgnoreCase)))
                {
                    ModelCombo.SelectedItem = models.First(m => m.Equals(currentModel, StringComparison.OrdinalIgnoreCase));
                }
                else
                {
                    // Prefer provider default if present in the fetched list, otherwise first model
                    string def = LlmService.GetDefaultModel(provider);
                    var preferred = models.FirstOrDefault(m => m.Equals(def, StringComparison.OrdinalIgnoreCase))
                                    ?? models.FirstOrDefault(m => m.Contains("flash", StringComparison.OrdinalIgnoreCase) ||
                                                                  m.Contains("sonnet", StringComparison.OrdinalIgnoreCase) ||
                                                                  m.Contains("gpt-4o", StringComparison.OrdinalIgnoreCase))
                                    ?? models[0];
                    ModelCombo.SelectedItem = preferred;
                    ModelCombo.Text = preferred;
                }

                SetModelStatus($"Loaded {models.Count} model(s) ✓", "#10B981");
            }
            else
            {
                SetModelStatus("Connected, but 0 models returned", "#F43F5E");
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            string shortMsg = ex.Message.Length > 62 ? ex.Message[..62] + "..." : ex.Message;
            SetModelStatus($"Load failed: {shortMsg}", "#F43F5E");
        }
        finally
        {
            RefreshModelsBtn.IsEnabled = true;
        }
    }

    private void SetModelStatus(string text, string hexColor)
    {
        ModelStatusText.Text = text;
        ModelStatusText.Foreground = (SolidColorBrush)new BrushConverter().ConvertFromString(hexColor)!;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        Settings.Provider = GetSelectedProvider();
        Settings.BaseUrl = BaseUrlBox.Text.Trim();
        Settings.ModelName = string.IsNullOrWhiteSpace(ModelCombo.Text)
            ? LlmService.GetDefaultModel(Settings.Provider)
            : ModelCombo.Text.Trim();
        Settings.ApiKey = GetApiKey();

        Settings.AutoScanEnabled = AutoScanCheck.IsChecked == true;
        int idx = ScanIntervalCombo.SelectedIndex;
        Settings.AutoScanIntervalMinutes = idx >= 0 && idx < IntervalOptions.Length ? IntervalOptions[idx] : 5;
        Settings.EnableBreachPopups = BreachPopupsCheck.IsChecked == true;
        Settings.EnableBreachSound = BreachSoundCheck.IsChecked == true;
        Settings.EnableTrayNotifications = TrayNotifyCheck.IsChecked == true;

        SettingsService.Save(Settings);
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
