using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using OzzieAI.CyberGuy.Models;

namespace OzzieAI.CyberGuy.Services;

public record FixResult(bool Success, string Message);

public class RemediationService
{
    public static bool IsRunningAsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public async Task<FixResult> ApplyAutoFixAsync(SecurityFinding finding)
    {
        if (string.IsNullOrWhiteSpace(finding.AutoFixActionId))
            return new FixResult(false, "No automated fix is registered for this finding.");

        try
        {
            return finding.AutoFixActionId switch
            {
                "ENABLE_FIREWALL" => await RunPowerShellAsync(
                    "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
                    elevated: true,
                    successMsg: "All Windows Defender Firewall profiles (Domain, Private, Public) are now ENABLED."),

                "ENABLE_DEFENDER_RTP" => await RunPowerShellAsync(
                    "Set-MpPreference -DisableRealtimeMonitoring $false",
                    elevated: true,
                    successMsg: "Windows Defender Real-Time Protection has been re-enabled."),

                "CLEAR_DEFENDER_EXCLUSIONS" => await RunPowerShellAsync(
                    BuildClearExclusionsScript(finding.AutoFixTarget),
                    elevated: true,
                    successMsg: "Suspicious Windows Defender exclusion paths have been removed."),

                "DISABLE_RDP" => await RunPowerShellAsync(
                    "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1; " +
                    "Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue",
                    elevated: true,
                    successMsg: "Remote Desktop (RDP) disabled and inbound port 3389 firewall rules closed."),

                "HARDEN_SMB" => await RunPowerShellAsync(
                    "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue; " +
                    "New-NetFirewallRule -DisplayName 'OzzieAI Block SMB Public' -Direction Inbound -LocalPort 445 -Protocol TCP -Profile Public -Action Block -ErrorAction SilentlyContinue",
                    elevated: true,
                    successMsg: "SMBv1 disabled and inbound SMB (Port 445) blocked on Public networks."),

                "DISABLE_WINRM" => await RunPowerShellAsync(
                    "Disable-PSRemoting -Force -ErrorAction SilentlyContinue; Stop-Service WinRM -Force -ErrorAction SilentlyContinue; Set-Service WinRM -StartupType Disabled",
                    elevated: true,
                    successMsg: "WinRM service stopped and disabled."),

                "DISABLE_TELNET" => await RunPowerShellAsync(
                    "Disable-WindowsOptionalFeature -Online -FeatureName TelnetServer -NoRestart -ErrorAction SilentlyContinue; " +
                    "New-NetFirewallRule -DisplayName 'OzzieAI Block Telnet' -Direction Inbound -LocalPort 23 -Protocol TCP -Action Block -ErrorAction SilentlyContinue",
                    elevated: true,
                    successMsg: "Telnet Server disabled and TCP port 23 blocked."),

                "BLOCK_INBOUND_PORT" => await RunPowerShellAsync(
                    $"New-NetFirewallRule -DisplayName 'OzzieAI Block Inbound Port {SanitizePort(finding.AutoFixTarget)}' -Direction Inbound -LocalPort {SanitizePort(finding.AutoFixTarget)} -Protocol TCP -Profile Public -Action Block",
                    elevated: true,
                    successMsg: $"Inbound TCP Port {SanitizePort(finding.AutoFixTarget)} blocked on Public firewall profile."),

                "BLOCK_OUTBOUND_IP" => await RunPowerShellAsync(
                    $"$ip = '{SanitizeIp(finding.AutoFixTarget)}'; " +
                    "New-NetFirewallRule -DisplayName \"OzzieAI Block C2 Out $ip\" -Direction Outbound -RemoteAddress $ip -Action Block; " +
                    "New-NetFirewallRule -DisplayName \"OzzieAI Block C2 In $ip\" -Direction Inbound -RemoteAddress $ip -Action Block",
                    elevated: true,
                    successMsg: $"Suspicious remote IP {SanitizeIp(finding.AutoFixTarget)} has been blocked (Inbound & Outbound)."),

                "ENABLE_ACCOUNT_LOCKOUT" => await RunPowerShellAsync(
                    "net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30",
                    elevated: true,
                    successMsg: "Account Lockout Policy enforced (5 failed attempts -> 30 min lockout)."),

                "ELEVATE_AS_ADMIN" => RelaunchAsAdmin(),

                "REVIEW_LOCAL_ADMINS" => LaunchTool("lusrmgr.msc", "Opened Local Users & Groups so you can safely review Administrators."),

                "OPEN_WINDOWS_UPDATE" => LaunchUri("ms-settings:windowsupdate", "Opened Windows Update settings to finalize pending security patches."),

                "DISABLE_IIS" => await RunPowerShellAsync(
                    "Stop-Service W3SVC -Force; Set-Service W3SVC -StartupType Disabled",
                    elevated: true,
                    successMsg: "IIS Web Server (W3SVC) stopped and disabled."),

                "QUARANTINE_SECRETS" => await Task.Run(() => QuarantineSecretFiles(finding.AutoFixTarget)),

                "DEPLOY_CANARY" => await Task.Run(DeployCanaryDecoy),

                "ENABLE_UAC" => await RunPowerShellAsync(
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1; " +
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'ConsentPromptBehaviorAdmin' -Value 5",
                    elevated: true,
                    successMsg: "User Account Control (UAC) hardened and re-enabled (reboot recommended)."),

                "DISABLE_GUEST" => await RunPowerShellAsync(
                    "net user Guest /active:no",
                    elevated: true,
                    successMsg: "Built-in Guest account has been disabled."),

                "HARDEN_PS_POLICY" => await RunPowerShellAsync(
                    "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force",
                    elevated: false,
                    successMsg: "PowerShell ExecutionPolicy hardened to RemoteSigned for current user."),

                "RESTORE_HOSTS_FILE" => await RunPowerShellAsync(
                    "$hosts = \"$env:SystemRoot\\System32\\drivers\\etc\\hosts\"; " +
                    "Copy-Item $hosts \"$hosts.ozzieai.bak\" -Force; " +
                    "Set-Content -Path $hosts -Value \"# Restored by OzzieAI.CyberGuy`r`n127.0.0.1 localhost`r`n::1 localhost\"",
                    elevated: true,
                    successMsg: "Tampered hosts file backed up and restored to clean Windows defaults."),

                "TERMINATE_SUSPICIOUS_PROC" => await TerminateProcessAsync(finding.AutoFixTarget),

                "DISABLE_SUSPICIOUS_RUNKEY" => await RemoveSuspiciousRunKeyAsync(finding.AutoFixTarget),

                "EMERGENCY_LOCKDOWN" => await RunEmergencyLockdownAsync(finding.AutoFixTarget),

                _ => new FixResult(false, $"Unknown auto-fix action: {finding.AutoFixActionId}")
            };
        }
        catch (Exception ex)
        {
            return new FixResult(false, $"Auto-fix failed: {ex.Message}");
        }
    }

    private static string SanitizePort(string raw) =>
        int.TryParse(raw.Trim(), out int p) && p > 0 && p <= 65535 ? p.ToString() : "0";

    private static string SanitizeIp(string raw) =>
        System.Net.IPAddress.TryParse(raw.Trim(), out var ip) ? ip.ToString() : "0.0.0.0";

    private static string BuildClearExclusionsScript(string pathsPipeSeparated)
    {
        var paths = pathsPipeSeparated.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var cmds = paths.Select(p => $"Remove-MpPreference -ExclusionPath '{p.Replace("'", "''")}' -ErrorAction SilentlyContinue");
        return string.Join("; ", cmds);
    }

    private static async Task<FixResult> RunPowerShellAsync(string script, bool elevated, string successMsg)
    {
        return await Task.Run(() =>
        {
            bool needsElevation = elevated && !IsRunningAsAdministrator();
            var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
                UseShellExecute = needsElevation,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            if (needsElevation)
            {
                psi.Verb = "runas";
            }
            else
            {
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
            }

            try
            {
                using var proc = Process.Start(psi);
                if (proc == null)
                    return new FixResult(false, "Could not start PowerShell remediation process.");

                string stderr = "";
                if (!needsElevation)
                    stderr = proc.StandardError.ReadToEnd();

                proc.WaitForExit(30_000);
                if (proc.ExitCode == 0)
                    return new FixResult(true, successMsg);

                string detail = string.IsNullOrWhiteSpace(stderr) ? $"Exit code {proc.ExitCode}" : stderr.Trim();
                return new FixResult(false, $"Command returned error: {detail}");
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                return new FixResult(false, "Administrator UAC prompt was cancelled by user.");
            }
        });
    }

    private static FixResult RelaunchAsAdmin()
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
            return new FixResult(false, "Unable to determine executable path.");

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            });
            System.Windows.Application.Current.Dispatcher.Invoke(() => System.Windows.Application.Current.Shutdown());
            return new FixResult(true, "Relaunching OzzieAI.CyberGuy with Administrator privileges...");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new FixResult(false, "UAC elevation was cancelled.");
        }
    }

    private static FixResult LaunchTool(string fileName, string msg)
    {
        Process.Start(new ProcessStartInfo { FileName = fileName, UseShellExecute = true });
        return new FixResult(true, msg);
    }

    private static FixResult LaunchUri(string uri, string msg)
    {
        Process.Start(new ProcessStartInfo { FileName = uri, UseShellExecute = true });
        return new FixResult(true, msg);
    }

    private static FixResult QuarantineSecretFiles(string filesPipeSeparated)
    {
        var files = filesPipeSeparated.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (files.Length == 0)
            return new FixResult(false, "No exposed files specified to quarantine.");

        var vaultDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "OzzieAI.CyberGuy", "SecretVault");
        Directory.CreateDirectory(vaultDir);

        // Lock folder NTFS permissions to current user only
        try
        {
            var dirInfo = new DirectoryInfo(vaultDir);
            var security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(true, false);
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser != null)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                dirInfo.SetAccessControl(security);
            }
        }
        catch { /* Best-effort NTFS hardening */ }

        int moved = 0;
        foreach (var file in files)
        {
            if (!File.Exists(file)) continue;
            var destName = $"{DateTime.Now:yyyyMMdd_HHmmss}_{Path.GetFileName(file)}";
            File.Move(file, Path.Combine(vaultDir, destName));
            moved++;
        }

        return moved > 0
            ? new FixResult(true, $"Quarantined {moved} secret file(s) into locked vault: {vaultDir}")
            : new FixResult(true, "Exposed secret files were already removed or moved.");
    }

    public static string GetCanaryFilePath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        "Canary_Decoy_Credentials.txt");

    public static FixResult DeployCanaryDecoy()
    {
        var canaryPath = GetCanaryFilePath();
        var content =
            "# INTERNAL ADMIN VAULT BACKUP (DECOY CANARY)\n" +
            $"# Deployed by OzzieAI.CyberGuy at {DateTime.Now:yyyy-MM-dd HH:mm:ss}\n" +
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7OZZIECANARY\n" +
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYOZZIEDECOY\n" +
            "VPN_MASTER_TOKEN=ozzie-tripwire-9981-decoy\n" +
            "# WARNING: Unauthorized access to this file triggers an instant OzzieAI Breach Alert.\n";

        File.WriteAllText(canaryPath, content);
        return new FixResult(true, $"Canary tripwire deployed & armed at {canaryPath}");
    }

    private static async Task<FixResult> TerminateProcessAsync(string pidStr)
    {
        if (!int.TryParse(pidStr.Trim(), out int pid))
            return new FixResult(false, "Invalid process ID.");

        return await RunPowerShellAsync(
            $"Stop-Process -Id {pid} -Force",
            elevated: true,
            successMsg: $"Terminated suspicious process (PID {pid}).");
    }

    private static async Task<FixResult> RemoveSuspiciousRunKeyAsync(string target)
    {
        // Format: "HKCU|ValueName" or "HKLM|ValueName"
        var parts = target.Split('|', 2);
        if (parts.Length != 2)
            return new FixResult(false, "Invalid startup key target.");

        string hive = parts[0];
        string valueName = parts[1];

        if (hive == "HKCU")
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
            return new FixResult(true, $"Removed suspicious HKCU Run entry '{valueName}'.");
        }

        string safeName = valueName.Replace("'", "''");
        return await RunPowerShellAsync(
            $"Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '{safeName}' -ErrorAction SilentlyContinue",
            elevated: true,
            successMsg: $"Removed suspicious HKLM Run entry '{valueName}'.");
    }

    private static async Task<FixResult> RunEmergencyLockdownAsync(string optionalIp)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; ");
        sb.Append("Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue; ");
        if (!string.IsNullOrWhiteSpace(optionalIp) && System.Net.IPAddress.TryParse(optionalIp.Trim(), out var ip))
        {
            sb.Append($"New-NetFirewallRule -DisplayName 'OzzieAI Emergency Block {ip}' -Direction Outbound -RemoteAddress {ip} -Action Block -ErrorAction SilentlyContinue; ");
            sb.Append($"New-NetFirewallRule -DisplayName 'OzzieAI Emergency Block In {ip}' -Direction Inbound -RemoteAddress {ip} -Action Block -ErrorAction SilentlyContinue; ");
        }

        var result = await RunPowerShellAsync(
            sb.ToString(),
            elevated: true,
            successMsg: "Emergency Lockdown applied: Firewall enforced, Defender armed, and threat contained.");
        return result;
    }
}
