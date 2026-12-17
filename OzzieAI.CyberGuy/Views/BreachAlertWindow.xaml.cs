using System.Windows;
using System.Windows.Media;
using OzzieAI.CyberGuy.Models;
using OzzieAI.CyberGuy.Services;

namespace OzzieAI.CyberGuy.Views;

public partial class BreachAlertWindow : Window
{
    private readonly BreachAlertEvent _breach;
    private readonly RemediationService _remediation;
    public bool WasFixed { get; private set; }

    public BreachAlertWindow(BreachAlertEvent breach, RemediationService remediation)
    {
        InitializeComponent();
        _breach = breach;
        _remediation = remediation;

        SourceSubtitle.Text = $"Source: {breach.Source}";
        BreachTitleText.Text = breach.Title;
        TimestampText.Text = $"Detected at {breach.DetectedAt:yyyy-MM-dd HH:mm:ss}";
        BreachDetailsText.Text = breach.Details;

        if (breach.RelatedFinding?.CanAutoFix == true)
        {
            ContainBtn.Content = $"⚡ {breach.RelatedFinding.AutoFixLabel.ToUpperInvariant()}";
        }
    }

    private async void ContainBtn_Click(object sender, RoutedEventArgs e)
    {
        ContainBtn.IsEnabled = false;
        ContainBtn.Content = "CONTAINING...";

        var targetFinding = _breach.RelatedFinding ?? new SecurityFinding
        {
            AutoFixActionId = "EMERGENCY_LOCKDOWN",
            AutoFixLabel = "Emergency Lockdown"
        };

        var result = await _remediation.ApplyAutoFixAsync(targetFinding);
        FixStatusText.Visibility = Visibility.Visible;
        FixStatusText.Text = result.Success ? $"✓ {result.Message}" : $"✕ {result.Message}";
        FixStatusText.Foreground = (SolidColorBrush)new BrushConverter()
            .ConvertFromString(result.Success ? "#10B981" : "#F43F5E")!;

        if (result.Success)
        {
            WasFixed = true;
            if (_breach.RelatedFinding != null)
            {
                _breach.RelatedFinding.IsFixed = true;
                _breach.RelatedFinding.FixResultMessage = result.Message;
            }
            ContainBtn.Content = "✓ THREAT CONTAINED";
        }
        else
        {
            ContainBtn.IsEnabled = true;
            ContainBtn.Content = "⚡ RETRY CONTAINMENT";
        }
    }

    private void DismissBtn_Click(object sender, RoutedEventArgs e) => Close();
}
