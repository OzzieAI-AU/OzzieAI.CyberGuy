# 🤝 Contributing to OzzieAI.CyberGuy
### Building Open, Automated Windows Defense

First off, thank you for considering contributing to **OzzieAI.CyberGuy**! It is people like you who make open-source defensive security and the .NET ecosystem thrive. Whether you are adding a new read-only Windows security check, integrating a new LLM provider, or refining our WPF dark theme, we value your expertise.

![OzzieAI.CyberGuy Community](Images/community.png)

---

## 🌐 Project Hub
For documentation, guides, and community showcases, visit our official site:
**[www.ozzieai.com](https://www.ozzieai.com/)**

---

## 🛡️ Our Defensive Focus
OzzieAI.CyberGuy is strictly a **defensive auditing and educational tool**. We are specifically looking for contributions that strengthen:
* **Read-Only Telemetry & Auditing:** New Windows checks (e.g., Scheduled Tasks, Startup Persistence, BitLocker status, SMB signing) that inspect the host safely without mutating system state.
* **Actionable Remediation:** Clear, verified PowerShell commands and step-by-step Windows UI instructions for every finding.
* **AI Analyst Capabilities:** Improved telemetry summarization, local LLM auto-discovery (Ollama / LM Studio), and structured prompt engineering.
* **WPF UI/UX Polish:** Smooth animations, accessible dark-mode styling, custom controls, and clear user notifications.

> **Strict Policy:** Pull requests containing offensive exploitation code, credential harvesting, destructive payloads, or unauthorized network scanning against remote hosts will be rejected immediately.

---

## 🛠️ Development Workflow

To maintain the stability and safety of OzzieAI.CyberGuy, please follow these steps:

1. **Fork the Repo:** Create your feature branch (`git checkout -b feature/your-check-name`).
2. **Keep Checks Non-Destructive:** All checks inside `Services/SecurityScannerService.cs` must be strictly read-only. Never automatically modify registry keys, firewall rules, or user files without explicit user action.
3. **Handle Permissions Gracefully:** Not every user will run the app as Administrator. Always catch `UnauthorizedAccessException` and return a clear `FindingSeverity.Low` or `Info` finding explaining why elevated privileges are needed.
4. **Test Locally:** Verify your changes on Windows 10/11 under both Standard User and Administrator contexts.

```bash
# Clone your fork
git clone https://github.com/OzzieAI-AU/OzzieAI.CyberGuy.git
cd OzzieAI.CyberGuy

# Build and verify
dotnet build
```

---

## 📜 Coding Standards

We follow clean, modern **.NET 10 / C#** conventions:
* **Async UI Safety:** Run all WMI, Registry, Event Log, and File I/O checks off the UI thread (`Task.Run`) and marshal UI updates through `Dispatcher.Invoke`.
* **Actionable Findings:** Every `SecurityFinding` must populate `ObservedEvidence`, `RecommendationSummary`, and `DetailedFixInstructions`.

```csharp
// The Right Way (Clear evidence + concrete remediation)
findings.Add(new SecurityFinding
{
    Category = "Endpoint Defense",
    Title = "Windows Firewall Disabled",
    Severity = FindingSeverity.Critical,
    ObservedEvidence = "PublicProfile EnableFirewall registry value is 0.",
    RecommendationSummary = "Re-enable Windows Defender Firewall immediately.",
    DetailedFixInstructions = "Run in elevated PowerShell:\nSet-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"
});

// The Wrong Way (Vague warning with no fix)
findings.Add(new SecurityFinding { Title = "Firewall issue detected" });
```

---

## ⚖️ Responsible Security & Liability

All contributors agree that **OzzieAI.CyberGuy** is provided **"as is"** for defensive auditing and educational purposes. Contributors must never make claims that any check guarantees immunity from hacking or penetration. Any security documentation or remediation text added to the app should encourage users who suspect an active breach to contact a qualified cybersecurity professional.

---

## 📬 Communication
* **Issues:** Use GitHub Issues for bug reports, false-positive reports, and feature requests.
* **Discussions:** Join our community at **[ozzieai.com](https://www.ozzieai.com/)** for architecture and security discussions.

---

> "Clear visibility is the first step to a stronger defense."  
> **The [www.ozzieai.com](https://www.ozzieai.com/) Collective**