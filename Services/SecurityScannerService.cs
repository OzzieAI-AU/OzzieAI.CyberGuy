using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Management;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using Microsoft.Win32;
using OzzieAI.CyberGuy.Models;

namespace OzzieAI.CyberGuy.Services;

public class SecurityScannerService
{
    public event Action<string, string, string>? OnNotification; // title, message, hexColor
    public event Action<int, string>? OnProgress;
    public event Action<BreachAlertEvent>? OnBreachDetected;

    public async Task<ScanReport> RunFullAuditAsync(CancellationToken ct = default)
    {
        var report = new ScanReport { ScanStarted = DateTime.Now };
        var steps = new (string Name, Func<List<SecurityFinding>> Check)[]
        {
            ("Scanning Active Processes for Breach & Malware Indicators", CheckSuspiciousProcesses),
            ("Inspecting Outbound Connections for C2 / Exfiltration", CheckSuspiciousOutboundConnections),
            ("Auditing Registry Startup & Persistence Hijacks", CheckSuspiciousStartupEntries),
            ("Verifying Hosts File Integrity & DNS Hijacking", CheckHostsFileIntegrity),
            ("Scanning Listening Ports & Exposed Side Doors", CheckListeningPorts),
            ("Auditing Windows Firewall Profiles", CheckFirewallStatus),
            ("Inspecting Windows Defender & Malicious Exclusions", CheckDefenderStatus),
            ("Testing Security Logs for Brute-Force & Active Breach Events", CheckSecurityLogBreachEvents),
            ("Auditing UAC & Privilege Escalation Hardening", CheckUacStatus),
            ("Auditing Local Administrators & Guest Account", CheckLocalAdminsAndGuest),
            ("Checking PowerShell Execution Policy", CheckPowerShellPolicy),
            ("Checking Pending Updates & Exposed IIS Services", CheckPatchAndWebServices),
            ("Scanning User Directories for Exposed Plaintext Secrets", CheckExposedSecretFiles),
            ("Checking Canary / Honey-Token Tripwire Readiness", CheckCanaryReadiness)
        };

        for (int i = 0; i < steps.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            var (name, check) = steps[i];
            int pct = (int)((i / (double)steps.Length) * 100);

            OnProgress?.Invoke(pct, name);
            OnNotification?.Invoke("Threat Scan", name, "#38BDF8");

            var results = await Task.Run(check, ct);
            report.Findings.AddRange(results);

            foreach (var f in results)
            {
                if (f.IsBreachIndicator)
                {
                    OnNotification?.Invoke("BREACH INDICATOR DETECTED", f.Title, "#F43F5E");
                    OnBreachDetected?.Invoke(new BreachAlertEvent
                    {
                        Title = f.Title,
                        Details = f.ObservedEvidence,
                        Source = f.Category,
                        RelatedFinding = f
                    });
                }
                else if (f.Severity >= FindingSeverity.High)
                {
                    OnNotification?.Invoke($"{f.Severity} Threat Found", f.Title, f.SeverityColor);
                }
            }

            await Task.Delay(140, ct);
        }

        report.ScanCompleted = DateTime.Now;
        report.SecurityScore = CalculateScore(report.Findings);

        OnProgress?.Invoke(100, report.BreachDetected
            ? $"BREACH ALERT: {report.BreachCount} breach indicator(s) found!"
            : "Full Threat & Breach Audit Complete");

        OnNotification?.Invoke(
            report.BreachDetected ? "BREACH DETECTED" : "Scan Complete",
            report.BreachDetected
                ? $"CRITICAL: {report.BreachCount} active breach indicator(s) detected! Security Score: {report.SecurityScore}/100"
                : $"Checked {steps.Length} threat vectors. Found {report.Findings.Count} item(s). Score: {report.SecurityScore}/100",
            report.BreachDetected ? "#F43F5E" : (report.SecurityScore >= 80 ? "#10B981" : "#38BDF8"));

        return report;
    }

    /// <summary>
    /// Fast, focused forensic test that checks specifically whether a breach has occurred.
    /// </summary>
    public async Task<ScanReport> RunBreachTestAsync(CancellationToken ct = default)
    {
        var report = new ScanReport { ScanStarted = DateTime.Now };
        var breachSteps = new (string Name, Func<List<SecurityFinding>> Check)[]
        {
            ("Breach Test 1/6: Active Process & Encoded Payload Inspection", CheckSuspiciousProcesses),
            ("Breach Test 2/6: C2 & Backdoor Outbound Network Connections", CheckSuspiciousOutboundConnections),
            ("Breach Test 3/6: Persistence & Startup Hijack Scan", CheckSuspiciousStartupEntries),
            ("Breach Test 4/6: Hosts File DNS Hijack Verification", CheckHostsFileIntegrity),
            ("Breach Test 5/6: Defender Tampering & Malicious Exclusions", CheckDefenderStatus),
            ("Breach Test 6/6: Security Log Compromise (Log Wipe / New Admin / Brute-Force)", CheckSecurityLogBreachEvents)
        };

        for (int i = 0; i < breachSteps.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            var (name, check) = breachSteps[i];
            int pct = (int)((i / (double)breachSteps.Length) * 100);
            OnProgress?.Invoke(pct, name);

            var results = await Task.Run(check, ct);
            report.Findings.AddRange(results);

            foreach (var f in results.Where(r => r.IsBreachIndicator))
            {
                OnBreachDetected?.Invoke(new BreachAlertEvent
                {
                    Title = f.Title,
                    Details = f.ObservedEvidence,
                    Source = f.Category,
                    RelatedFinding = f
                });
            }
            await Task.Delay(120, ct);
        }

        if (!report.BreachDetected)
        {
            report.Findings.Add(new SecurityFinding
            {
                Category = "Breach Verification",
                Title = "No Active Breach Indicators Detected",
                Severity = FindingSeverity.Info,
                ObservedEvidence = "Verified running processes, outbound C2 ports, registry persistence, hosts file, Defender integrity, and Windows Security logs. Zero active breach markers found.",
                RecommendationSummary = "Keep Auto-Scan and Canary Tripwire armed for 24/7 protection.",
                DetailedFixInstructions = "System passed all 6 active breach forensic checks."
            });
        }

        report.ScanCompleted = DateTime.Now;
        report.SecurityScore = CalculateScore(report.Findings);
        OnProgress?.Invoke(100, report.BreachDetected
            ? $"BREACH DETECTED ({report.BreachCount} indicator(s))!"
            : "Breach Test Passed — System Clean");

        return report;
    }

    public static int CalculateScore(List<SecurityFinding> findings)
    {
        int score = 100;
        foreach (var f in findings.Where(x => !x.IsFixed))
        {
            score -= f.Severity switch
            {
                FindingSeverity.Critical => 25,
                FindingSeverity.High => 15,
                FindingSeverity.Medium => 8,
                FindingSeverity.Low => 3,
                _ => 0
            };
        }
        return Math.Clamp(score, 0, 100);
    }

    internal List<SecurityFinding> CheckSuspiciousProcesses()
    {
        var findings = new List<SecurityFinding>();
        string[] offensiveNames = ["mimikatz", "rubeus", "lazagne", "ncat", "netcat", "chisel", "bloodhound", "sharphound", "cobaltstrike"];
        string[] suspiciousArgs = ["-enc ", "-encodedcommand", "downloadstring(", "invoke-expression", "frombase64string", "hidden -nop"];

        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId, Name, CommandLine, ExecutablePath FROM Win32_Process");
            foreach (var obj in searcher.Get())
            {
                int pid = Convert.ToInt32(obj["ProcessId"] ?? 0);
                if (pid == Environment.ProcessId || pid <= 4) continue;

                string name = obj["Name"]?.ToString() ?? "";
                string cmd = obj["CommandLine"]?.ToString() ?? "";
                string path = obj["ExecutablePath"]?.ToString() ?? "";

                string nameLower = name.ToLowerInvariant();
                string cmdLower = cmd.ToLowerInvariant();
                string pathLower = path.ToLowerInvariant();

                bool isOffensiveTool = offensiveNames.Any(t => nameLower.Contains(t));
                bool isEncodedPayload = (nameLower.Contains("powershell") || nameLower.Contains("pwsh") || nameLower.Contains("cmd")) &&
                                        suspiciousArgs.Any(a => cmdLower.Contains(a));
                bool isPublicDropper = pathLower.Contains(@"\users\public\") && nameLower.EndsWith(".exe");

                if (isOffensiveTool || isEncodedPayload || isPublicDropper)
                {
                    string reason = isOffensiveTool ? "Known offensive/post-exploitation tool name"
                        : isEncodedPayload ? "Encoded or download-and-execute shell payload"
                        : "Executable running directly from C:\\Users\\Public";

                    findings.Add(new SecurityFinding
                    {
                        Category = "Active Breach Detection",
                        Title = $"Suspicious Process Detected: {name} (PID {pid})",
                        Severity = FindingSeverity.Critical,
                        IsBreachIndicator = true,
                        ObservedEvidence = $"Reason: {reason}\nPath: {(string.IsNullOrEmpty(path) ? "Unknown" : path)}\nCommand: {(string.IsNullOrEmpty(cmd) ? "N/A" : cmd[..Math.Min(cmd.Length, 240)])}",
                        RecommendationSummary = "Terminate the suspicious process immediately and investigate how it was launched.",
                        DetailedFixInstructions = $"Elevated PowerShell:\nStop-Process -Id {pid} -Force",
                        AutoFixActionId = "TERMINATE_SUSPICIOUS_PROC",
                        AutoFixTarget = pid.ToString(),
                        AutoFixLabel = "Kill Process",
                        RequiresAdmin = true
                    });
                }
            }
        }
        catch { }

        return findings;
    }

    internal List<SecurityFinding> CheckSuspiciousOutboundConnections()
    {
        var findings = new List<SecurityFinding>();
        int[] c2Ports = [4444, 5555, 1337, 31337, 6667, 6666, 9001, 9050, 12345];

        try
        {
            var conns = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            var flagged = conns
                .Where(c => c.State == TcpState.Established &&
                            !c.RemoteEndPoint.Address.ToString().StartsWith("127.") &&
                            c.RemoteEndPoint.Address.ToString() != "::1" &&
                            c2Ports.Contains(c.RemoteEndPoint.Port))
                .ToList();

            foreach (var c in flagged)
            {
                string ip = c.RemoteEndPoint.Address.ToString();
                findings.Add(new SecurityFinding
                {
                    Category = "Network Breach Detection",
                    Title = $"Suspicious C2 / Backdoor Connection to {ip}:{c.RemoteEndPoint.Port}",
                    Severity = FindingSeverity.Critical,
                    IsBreachIndicator = true,
                    ObservedEvidence = $"Active ESTABLISHED TCP connection from {c.LocalEndPoint} to high-risk remote port {c.RemoteEndPoint}.",
                    RecommendationSummary = "Block this remote IP immediately at Windows Firewall and inspect the owning process.",
                    DetailedFixInstructions =
                        $"New-NetFirewallRule -DisplayName 'Block C2 {ip}' -Direction Outbound -RemoteAddress {ip} -Action Block\n" +
                        $"netstat -ano | findstr {ip}",
                    AutoFixActionId = "BLOCK_OUTBOUND_IP",
                    AutoFixTarget = ip,
                    AutoFixLabel = "Block Remote IP",
                    RequiresAdmin = true
                });
            }
        }
        catch { }

        return findings;
    }

    internal List<SecurityFinding> CheckSuspiciousStartupEntries()
    {
        var findings = new List<SecurityFinding>();
        string[] suspiciousPatterns = ["powershell", "mshta", "wscript", "cscript", "regsvr32", @"\temp\", @"\users\public\", "-enc", "frombase64"];

        void InspectRunKey(RegistryKey root, string hiveLabel)
        {
            try
            {
                using var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
                if (key == null) return;
                foreach (var valName in key.GetValueNames())
                {
                    var val = key.GetValue(valName)?.ToString() ?? "";
                    var valLower = val.ToLowerInvariant();
                    if (suspiciousPatterns.Any(p => valLower.Contains(p)))
                    {
                        findings.Add(new SecurityFinding
                        {
                            Category = "Persistence & Hijack Detection",
                            Title = $"Suspicious Startup Persistence Entry: {valName}",
                            Severity = FindingSeverity.High,
                            IsBreachIndicator = valLower.Contains("-enc") || valLower.Contains("mshta") || valLower.Contains(@"\users\public\"),
                            ObservedEvidence = $"Hive: {hiveLabel}\\...\\Run\nName: {valName}\nCommand: {val}",
                            RecommendationSummary = "Remove unauthorized script or Temp-directory persistence entries from Windows startup.",
                            DetailedFixInstructions = $"Remove-ItemProperty -Path '{hiveLabel}:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '{valName}'",
                            AutoFixActionId = "DISABLE_SUSPICIOUS_RUNKEY",
                            AutoFixTarget = $"{hiveLabel}|{valName}",
                            AutoFixLabel = "Remove Startup Entry",
                            RequiresAdmin = hiveLabel == "HKLM"
                        });
                    }
                }
            }
            catch { }
        }

        InspectRunKey(Registry.CurrentUser, "HKCU");
        InspectRunKey(Registry.LocalMachine, "HKLM");
        return findings;
    }

    internal List<SecurityFinding> CheckHostsFileIntegrity()
    {
        var findings = new List<SecurityFinding>();
        string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        string[] protectedDomains = ["microsoft.com", "windowsupdate.com", "defender", "virustotal.com", "malwarebytes.com", "kaspersky.com", "norton.com", "google.com"];

        try
        {
            if (!File.Exists(hostsPath)) return findings;
            var suspiciousLines = File.ReadAllLines(hostsPath)
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith('#'))
                .Where(l => protectedDomains.Any(d => l.Contains(d, StringComparison.OrdinalIgnoreCase)))
                .ToList();

            if (suspiciousLines.Count > 0)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "DNS / Hosts Integrity",
                    Title = $"Hosts File Hijack Detected ({suspiciousLines.Count} Suspicious Redirect(s))",
                    Severity = FindingSeverity.Critical,
                    IsBreachIndicator = true,
                    ObservedEvidence = $"Unauthorized security/update domain redirection found in {hostsPath}:\n" + string.Join("\n", suspiciousLines.Take(6)),
                    RecommendationSummary = "Malware commonly edits the hosts file to block antivirus updates. Restore a clean hosts file immediately.",
                    DetailedFixInstructions = $"Backup and reset {hostsPath} to default localhost mappings.",
                    AutoFixActionId = "RESTORE_HOSTS_FILE",
                    AutoFixLabel = "Restore Clean Hosts",
                    RequiresAdmin = true
                });
            }
        }
        catch { }

        return findings;
    }

    internal List<SecurityFinding> CheckListeningPorts()
    {
        var findings = new List<SecurityFinding>();
        var riskyPorts = new Dictionary<int, (string Service, FindingSeverity Sev, string Fix, string ActionId, string BtnLabel)>
        {
            [3389] = ("Remote Desktop (RDP)", FindingSeverity.High,
                "Disable Remote Desktop if unused or restrict port 3389 to a trusted VPN IP in Windows Defender Firewall.",
                "DISABLE_RDP", "Disable RDP"),
            [445] = ("SMB File Sharing", FindingSeverity.Medium,
                "Disable SMBv1 and block inbound port 445 on Public networks via Windows Defender Firewall.",
                "HARDEN_SMB", "Harden SMB"),
            [5985] = ("WinRM (HTTP)", FindingSeverity.Medium,
                "Disable WinRM if remote PowerShell administration is unnecessary:\nDisable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled",
                "DISABLE_WINRM", "Disable WinRM"),
            [23] = ("Telnet (Unencrypted)", FindingSeverity.Critical,
                "Immediately disable Telnet Server:\nDisable-WindowsOptionalFeature -Online -FeatureName TelnetServer -NoRestart",
                "DISABLE_TELNET", "Disable Telnet"),
            [21] = ("FTP (Unencrypted)", FindingSeverity.High,
                "Block unencrypted FTP inbound on Public networks or switch to SFTP.",
                "BLOCK_INBOUND_PORT", "Block Port 21"),
            [80] = ("Local Web Server (HTTP)", FindingSeverity.Medium,
                "Verify whether this HTTP listener is a forgotten dev server. Block inbound port 80 on Public networks.",
                "BLOCK_INBOUND_PORT", "Block Port 80"),
            [1433] = ("SQL Server", FindingSeverity.High,
                "Block external inbound access to SQL Server (TCP 1433) on Public profiles.",
                "BLOCK_INBOUND_PORT", "Block Port 1433"),
            [3306] = ("MySQL / MariaDB", FindingSeverity.High,
                "Block external inbound access to MySQL (TCP 3306) on Public profiles.",
                "BLOCK_INBOUND_PORT", "Block Port 3306")
        };

        var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
        var openExposed = listeners
            .Where(ep => !ep.Address.ToString().StartsWith("127.") && ep.Address.ToString() != "::1")
            .Select(ep => ep.Port)
            .Distinct()
            .ToList();

        foreach (var port in openExposed)
        {
            if (riskyPorts.TryGetValue(port, out var info))
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Network Exposure",
                    Title = $"Exposed Port {port} ({info.Service})",
                    Severity = info.Sev,
                    ObservedEvidence = $"TCP Port {port} is actively listening on a non-loopback interface.",
                    RecommendationSummary = $"Close or restrict {info.Service} to prevent automated 'side-door' discovery.",
                    DetailedFixInstructions = info.Fix,
                    AutoFixActionId = info.ActionId,
                    AutoFixTarget = port.ToString(),
                    AutoFixLabel = info.BtnLabel,
                    RequiresAdmin = true
                });
            }
        }

        if (findings.Count == 0)
        {
            findings.Add(new SecurityFinding
            {
                Category = "Network Exposure",
                Title = "No High-Risk Exposed Listeners Detected",
                Severity = FindingSeverity.Info,
                ObservedEvidence = $"Checked {openExposed.Count} external-facing TCP listening ports.",
                RecommendationSummary = "Keep minimizing listening services on non-loopback interfaces.",
                DetailedFixInstructions = "Periodically review listeners with: netstat -ano | findstr LISTENING"
            });
        }

        return findings;
    }

    internal List<SecurityFinding> CheckFirewallStatus()
    {
        var findings = new List<SecurityFinding>();
        string[] profiles = ["DomainProfile", "StandardProfile", "PublicProfile"];
        var disabled = new List<string>();

        foreach (var profile in profiles)
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}");
            var enabled = key?.GetValue("EnableFirewall");
            if (enabled is int val && val == 0)
                disabled.Add(profile);
        }

        if (disabled.Count > 0)
        {
            findings.Add(new SecurityFinding
            {
                Category = "Endpoint Defense",
                Title = $"Windows Firewall Disabled ({string.Join(", ", disabled)})",
                Severity = FindingSeverity.Critical,
                IsBreachIndicator = true,
                ObservedEvidence = $"Disabled firewall profile(s): {string.Join(", ", disabled)}.",
                RecommendationSummary = "Re-enable Windows Defender Firewall across all network profiles immediately.",
                DetailedFixInstructions = "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
                AutoFixActionId = "ENABLE_FIREWALL",
                AutoFixLabel = "Enable Firewall Now",
                RequiresAdmin = true
            });
        }
        return findings;
    }

    internal List<SecurityFinding> CheckDefenderStatus()
    {
        var findings = new List<SecurityFinding>();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            var disabled = key?.GetValue("DisableRealtimeMonitoring");
            if (disabled is int val && val == 1)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Endpoint Defense",
                    Title = "Windows Defender Real-Time Protection Is Disabled",
                    Severity = FindingSeverity.Critical,
                    IsBreachIndicator = true,
                    ObservedEvidence = "Registry key DisableRealtimeMonitoring is set to 1.",
                    RecommendationSummary = "Enable Real-Time Protection and Tamper Protection immediately.",
                    DetailedFixInstructions = "Set-MpPreference -DisableRealtimeMonitoring $false",
                    AutoFixActionId = "ENABLE_DEFENDER_RTP",
                    AutoFixLabel = "Enable Defender RTP",
                    RequiresAdmin = true
                });
            }

            // Check for overly broad/malicious Defender exclusions (common breach persistence)
            using var exclKey = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
            if (exclKey != null)
            {
                string[] dangerousRoots = [@"c:\", @"c:\users", @"c:\windows", @"\appdata\", @"\temp", @"c:\programdata"];
                var riskyExcl = exclKey.GetValueNames()
                    .Where(p => dangerousRoots.Any(r => p.Trim().Equals(r, StringComparison.OrdinalIgnoreCase) ||
                                                        p.Contains(@"\temp", StringComparison.OrdinalIgnoreCase)))
                    .ToList();

                if (riskyExcl.Count > 0)
                {
                    findings.Add(new SecurityFinding
                    {
                        Category = "Active Breach Detection",
                        Title = $"Suspicious Broad Windows Defender Exclusions ({riskyExcl.Count})",
                        Severity = FindingSeverity.Critical,
                        IsBreachIndicator = true,
                        ObservedEvidence = "Broad exclusion paths detected (attackers use these to hide malware):\n" + string.Join("\n", riskyExcl),
                        RecommendationSummary = "Remove broad root/Temp Defender exclusions immediately.",
                        DetailedFixInstructions = "Remove-MpPreference -ExclusionPath '<Path>'",
                        AutoFixActionId = "CLEAR_DEFENDER_EXCLUSIONS",
                        AutoFixTarget = string.Join("|", riskyExcl),
                        AutoFixLabel = "Purge Risky Exclusions",
                        RequiresAdmin = true
                    });
                }
            }
        }
        catch { }
        return findings;
    }

    internal List<SecurityFinding> CheckSecurityLogBreachEvents()
    {
        var findings = new List<SecurityFinding>();
        try
        {
            // 1. Brute-force failed logons (Event ID 4625 in last 24h)
            int failedCount = CountSecurityEvents(4625, 86400000, 500);
            if (failedCount >= 20)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Behavioral Threat Detection",
                    Title = $"High Failed Login Volume ({failedCount}+ in 24h)",
                    Severity = failedCount >= 100 ? FindingSeverity.Critical : FindingSeverity.High,
                    IsBreachIndicator = failedCount >= 100,
                    ObservedEvidence = $"Detected {failedCount}+ Windows Security Event ID 4625 (Failed Logon) entries in the last 24 hours.",
                    RecommendationSummary = "Enforce Account Lockout Policy and investigate brute-force source IPs.",
                    DetailedFixInstructions = "net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30",
                    AutoFixActionId = "ENABLE_ACCOUNT_LOCKOUT",
                    AutoFixLabel = "Enforce Lockout Policy",
                    RequiresAdmin = true
                });
            }

            // 2. Audit Log Cleared (Event ID 1102 in last 72h) -> Classic Breach Indicator
            int clearedCount = CountSecurityEvents(1102, 259200000, 10);
            if (clearedCount > 0)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Active Breach Detection",
                    Title = $"Windows Security Audit Log Was Cleared ({clearedCount}x in 72h)",
                    Severity = FindingSeverity.Critical,
                    IsBreachIndicator = true,
                    ObservedEvidence = $"Event ID 1102 detected {clearedCount} time(s) in the last 72 hours. Attackers clear logs to erase breach tracks.",
                    RecommendationSummary = "Activate Emergency Lockdown, rotate credentials, and inspect active accounts/processes.",
                    DetailedFixInstructions = "Inspect Event Viewer -> Security -> Event ID 1102 to see which account cleared the log.",
                    AutoFixActionId = "EMERGENCY_LOCKDOWN",
                    AutoFixLabel = "Emergency Lockdown",
                    RequiresAdmin = true
                });
            }

            // 3. New Local User Created or Added to Administrators (4720 / 4732 in last 24h)
            int newAdminEvents = CountSecurityEvents(4732, 86400000, 20);
            if (newAdminEvents > 0)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Active Breach Detection",
                    Title = $"Account Added to Local Security Group ({newAdminEvents}x in 24h)",
                    Severity = FindingSeverity.High,
                    IsBreachIndicator = true,
                    ObservedEvidence = $"Detected {newAdminEvents} Event ID 4732 event(s) in the last 24 hours (member added to security-enabled local group).",
                    RecommendationSummary = "Verify that no unauthorized rogue admin account was created on this PC.",
                    DetailedFixInstructions = "Open Local Users and Groups (lusrmgr.msc) -> Groups -> Administrators and verify all members.",
                    AutoFixActionId = "REVIEW_LOCAL_ADMINS",
                    AutoFixLabel = "Inspect Local Admins"
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            findings.Add(new SecurityFinding
            {
                Category = "Behavioral Threat Detection",
                Title = "Security Event Log Access Restricted (Not Admin)",
                Severity = FindingSeverity.Low,
                ObservedEvidence = "OzzieAI.CyberGuy is not running with Administrator privileges, so Security Event Logs (Brute-Force / Log Wipe / Rogue Admin) cannot be read.",
                RecommendationSummary = "Relaunch OzzieAI.CyberGuy as Administrator for full breach-detection superpowers.",
                DetailedFixInstructions = "Click 'Elevate to Admin' to restart OzzieAI.CyberGuy with full forensic log access.",
                AutoFixActionId = "ELEVATE_AS_ADMIN",
                AutoFixLabel = "Elevate to Admin"
            });
        }
        catch { }

        return findings;
    }

    private static int CountSecurityEvents(int eventId, long windowMs, int cap)
    {
        string query = $"*[System[(EventID={eventId}) and TimeCreated[timediff(@SystemTime) <= {windowMs}]]]";
        var logQuery = new EventLogQuery("Security", PathType.LogName, query);
        using var reader = new EventLogReader(logQuery);
        int count = 0;
        while (reader.ReadEvent() is EventRecord ev)
        {
            count++;
            ev.Dispose();
            if (count >= cap) break;
        }
        return count;
    }

    internal List<SecurityFinding> CheckUacStatus()
    {
        var findings = new List<SecurityFinding>();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            var enableLua = key?.GetValue("EnableLUA");
            if (enableLua is int val && val == 0)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Privilege Protection",
                    Title = "User Account Control (UAC) Is Disabled",
                    Severity = FindingSeverity.High,
                    ObservedEvidence = "Registry EnableLUA is set to 0, allowing silent privilege escalation.",
                    RecommendationSummary = "Re-enable UAC to prevent malware from silently elevating to Administrator.",
                    DetailedFixInstructions = "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1",
                    AutoFixActionId = "ENABLE_UAC",
                    AutoFixLabel = "Enable UAC",
                    RequiresAdmin = true
                });
            }
        }
        catch { }
        return findings;
    }

    internal List<SecurityFinding> CheckLocalAdminsAndGuest()
    {
        var findings = new List<SecurityFinding>();
        try
        {
            var admins = new List<string>();
            using var searcher = new ManagementObjectSearcher(
                "SELECT * FROM Win32_GroupUser WHERE GroupComponent=\"Win32_Group.Domain='" +
                Environment.MachineName + "',Name='Administrators'\"");

            foreach (var obj in searcher.Get())
            {
                var part = obj["PartComponent"]?.ToString() ?? "";
                int idx = part.IndexOf("Name=\"", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                    admins.Add(part[(idx + 6)..].TrimEnd('"'));
            }

            if (admins.Count > 2)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Access Control",
                    Title = $"Excessive Local Administrators ({admins.Count} Accounts)",
                    Severity = FindingSeverity.Medium,
                    ObservedEvidence = $"Local Administrators group members: {string.Join(", ", admins)}.",
                    RecommendationSummary = "Enforce Least Privilege so a single stolen account cannot take over the PC.",
                    DetailedFixInstructions = "Remove-LocalGroupMember -Group 'Administrators' -Member '<Username>'",
                    AutoFixActionId = "REVIEW_LOCAL_ADMINS",
                    AutoFixLabel = "Manage Admins"
                });
            }

            // Check if built-in Guest account is enabled
            using var userSearcher = new ManagementObjectSearcher("SELECT Name, Disabled FROM Win32_UserAccount WHERE LocalAccount=True AND Name='Guest'");
            foreach (var u in userSearcher.Get())
            {
                if (u["Disabled"] is bool disabled && !disabled)
                {
                    findings.Add(new SecurityFinding
                    {
                        Category = "Access Control",
                        Title = "Built-in Guest Account Is Enabled",
                        Severity = FindingSeverity.High,
                        ObservedEvidence = "The local Windows 'Guest' account is currently active.",
                        RecommendationSummary = "Disable the Guest account immediately to prevent unauthenticated local/network access.",
                        DetailedFixInstructions = "net user Guest /active:no",
                        AutoFixActionId = "DISABLE_GUEST",
                        AutoFixLabel = "Disable Guest",
                        RequiresAdmin = true
                    });
                }
            }
        }
        catch { }
        return findings;
    }

    internal List<SecurityFinding> CheckPowerShellPolicy()
    {
        var findings = new List<SecurityFinding>();
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell");
            var policy = key?.GetValue("ExecutionPolicy")?.ToString();
            if (string.Equals(policy, "Unrestricted", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(policy, "Bypass", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Script Hardening",
                    Title = $"Weak PowerShell Execution Policy ({policy})",
                    Severity = FindingSeverity.Medium,
                    ObservedEvidence = $"CurrentUser PowerShell ExecutionPolicy is set to '{policy}'.",
                    RecommendationSummary = "Set ExecutionPolicy to RemoteSigned to block unsigned downloaded scripts.",
                    DetailedFixInstructions = "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force",
                    AutoFixActionId = "HARDEN_PS_POLICY",
                    AutoFixLabel = "Set RemoteSigned"
                });
            }
        }
        catch { }
        return findings;
    }

    internal List<SecurityFinding> CheckPatchAndWebServices()
    {
        var findings = new List<SecurityFinding>();

        using var rebootKey = Registry.LocalMachine.OpenSubKey(
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        if (rebootKey != null)
        {
            findings.Add(new SecurityFinding
            {
                Category = "Patch Management",
                Title = "Pending Security Updates Require Reboot",
                Severity = FindingSeverity.High,
                ObservedEvidence = "Windows Update RebootRequired registry key is present.",
                RecommendationSummary = "Restart soon to finalize security patches before flaws can be exploited.",
                DetailedFixInstructions = "Open Windows Update -> Update and restart to finalize pending security patches.",
                AutoFixActionId = "OPEN_WINDOWS_UPDATE",
                AutoFixLabel = "Open Windows Update"
            });
        }

        try
        {
            using var sc = new ServiceController("W3SVC");
            if (sc.Status == ServiceControllerStatus.Running)
            {
                findings.Add(new SecurityFinding
                {
                    Category = "Attack Surface",
                    Title = "IIS Web Server (W3SVC) Is Running Locally",
                    Severity = FindingSeverity.High,
                    ObservedEvidence = "World Wide Web Publishing Service (W3SVC) is actively running.",
                    RecommendationSummary = "Disable IIS if unused, or ensure the latest Windows IIS security patches are applied.",
                    DetailedFixInstructions = "Stop-Service W3SVC; Set-Service W3SVC -StartupType Disabled",
                    AutoFixActionId = "DISABLE_IIS",
                    AutoFixLabel = "Stop & Disable IIS",
                    RequiresAdmin = true
                });
            }
        }
        catch { }

        return findings;
    }

    internal List<SecurityFinding> CheckExposedSecretFiles()
    {
        var findings = new List<SecurityFinding>();
        string[] targetDirs =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
        ];
        string[] riskyPatterns = ["*.env", "*password*.txt", "*secret*.txt", "*.pem", "*.pfx"];
        var foundFiles = new List<string>();

        foreach (var dir in targetDirs.Where(Directory.Exists))
        {
            foreach (var pattern in riskyPatterns)
            {
                try
                {
                    foundFiles.AddRange(Directory.GetFiles(dir, pattern, SearchOption.TopDirectoryOnly));
                }
                catch { }
            }
        }

        foundFiles = foundFiles.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        if (foundFiles.Count > 0)
        {
            findings.Add(new SecurityFinding
            {
                Category = "Credential Hygiene",
                Title = $"Potential Plaintext Secret Files Found ({foundFiles.Count})",
                Severity = FindingSeverity.High,
                ObservedEvidence = string.Join("\n", foundFiles.Take(8)),
                RecommendationSummary = "Quarantine plaintext keys/passwords off Desktop/Documents into a locked user-only vault and rotate exposed credentials.",
                DetailedFixInstructions =
                    "Click 'Quarantine to Vault' to move these files into a locked NTFS-restricted folder (%LOCALAPPDATA%\\OzzieAI.CyberGuy\\SecretVault), then rotate exposed keys.",
                AutoFixActionId = "QUARANTINE_SECRETS",
                AutoFixTarget = string.Join("|", foundFiles),
                AutoFixLabel = "Quarantine to Vault"
            });
        }

        return findings;
    }

    internal List<SecurityFinding> CheckCanaryReadiness()
    {
        var canaryPath = RemediationService.GetCanaryFilePath();
        if (!File.Exists(canaryPath))
        {
            return
            [
                new SecurityFinding
                {
                    Category = "Active Defense (Deception)",
                    Title = "No Local Decoy / Canary Tripwire Armed",
                    Severity = FindingSeverity.Low,
                    ObservedEvidence = "No monitored decoy credential file was found in Documents.",
                    RecommendationSummary = "Deploy a local OzzieAI Canary Tripwire so any intruder or ransomware opening it triggers an instant BREACH ALERT.",
                    DetailedFixInstructions = "Click 'Deploy Canary' to create and arm Canary_Decoy_Credentials.txt with real-time FileSystemWatcher breach alerting.",
                    AutoFixActionId = "DEPLOY_CANARY",
                    AutoFixLabel = "Deploy Canary"
                }
            ];
        }
        return [];
    }
}
