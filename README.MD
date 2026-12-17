# 🛡️ OzzieAI.CyberGuy
### Autonomous Windows Security Auditor & AI-Powered Defensive Analyst

![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4?style=flat-square&logo=dotnet)
![Platform](https://img.shields.io/badge/platform-Windows%20WPF-0078D6?style=flat-square&logo=windows)
![Status](https://img.shields.io/badge/status-active-brightgreen?style=flat-square)

**OzzieAI.CyberGuy** is a fully automated, defensive **.NET 10 WPF** desktop application engineered to audit local Windows PCs for exposure, misconfigurations, and indicators of compromise. Modeled against modern autonomous AI-driven attack patterns, CyberGuy inspects your machine in seconds, surfaces clear real-time notifications, and delivers step-by-step remediation instructions—paired with a built-in multi-provider AI analyst so you can interrogate your own security telemetry.

> ### 💡 The OzzieAI.CyberGuy Advantage
> Traditional security scanners dump cryptic logs and leave you guessing. **OzzieAI.CyberGuy** combines automated local Windows auditing with **Local AI (Ollama / LM Studio)** and cloud LLMs, turning raw system telemetry into plain-English risk analysis and actionable PowerShell fixes.

![OzzieAI.CyberGuy Dashboard](Images/img1.jpg)

---

## ⚠️ IMPORTANT DISCLAIMER & LIABILITY NOTICE

> **PLEASE READ CAREFULLY BEFORE USING THIS SOFTWARE:**
>
> **OzzieAI.CyberGuy** is a **read-only defensive auditing and educational tool** designed to help users identify common Windows misconfigurations and exposure risks. It is **NOT** a substitute for professional cybersecurity services, enterprise Endpoint Detection & Response (EDR), or formal incident response.
>
> * **If you suspect your PC or network has been hacked, breached, or actively compromised:** Disconnect the affected machine from the internet immediately and **hire a qualified cybersecurity professional or certified Incident Response (IR) team.**
> * **No Warranty or Liability:** OzzieAI, its contributors, and [www.ozzieai.com](https://www.ozzieai.com/) **do not take any responsibility or liability for any penetrations, unauthorized access, data loss, system damage, or security breaches** that occur before, during, or after using this software. A high security score in OzzieAI.CyberGuy does **not** guarantee that a system is free from malware, zero-day exploits, or advanced persistent threats.

---

## ✨ Why OzzieAI.CyberGuy?

Most endpoint utilities are either bloated enterprise suites or barebones command-line scripts. **OzzieAI.CyberGuy** delivers a sleek, modern cyber-defense cockpit right on your desktop.

- **⚡ Fully Automated Auditing:** One-click asynchronous scanning across network ports, firewall profiles, Defender policies, event logs, user accounts, and credential hygiene.
- **🔔 Clear Live Notifications:** Real-time activity feed and progress tracking that tells you exactly what is being checked and alerts you the moment a High or Critical issue is detected.
- **🛠️ Detailed Fix Instructions:** Every finding includes concrete, copy-pasteable PowerShell commands and Windows configuration steps to stop or mitigate the issue.
- **🤖 Built-In AI Security Analyst:** Ask natural-language questions directly against your collected scan data using **Ollama (Local AI)**, **LM Studio**, **OpenAI**, **Anthropic**, **Google Gemini**, **DeepSeek**, **Grok**, or any OpenAI-compatible endpoint.
- **🎨 Modern Dark Cyber UI:** Custom-styled pill scrollbars, sleek dark dropdowns, severity filtering, and a clean Settings modal.

---

## 🔍 What OzzieAI.CyberGuy Audits

CyberGuy executes an automated 8-stage defensive baseline modeled on how autonomous AI agents and human attackers discover and exploit Windows hosts:

1. **Exposed "Side Doors" & Listening Ports:** Scans active non-loopback TCP listeners for high-risk services including RDP (`3389`), SMB (`445`), WinRM (`5985`), Telnet (`23`), and forgotten local HTTP servers (`80`).
2. **Windows Firewall Profiles:** Verifies that Domain, Private, and Public firewall profiles are actively enforced via the Windows Registry.
3. **Windows Defender & Real-Time Protection:** Checks whether Defender's Real-Time Monitoring has been tampered with or disabled.
4. **Brute-Force & AI-Agent Logon Detection:** Queries the Windows Security Event Log (Event ID `4625`) over the last 24 hours to detect high-volume failed login bursts characteristic of automated credential-stuffing agents.
5. **Local Administrators & Least Privilege:** Audits `Win32_GroupUser` membership for the local `Administrators` group to flag excessive privileged accounts.
6. **Patch Management & IIS Attack Surface:** Detects pending Windows Update security reboots (`RebootRequired`) and flags active local IIS (`W3SVC`) web services on workstations.
7. **Exposed Plaintext Secrets Hygiene:** Scans common user directories (`Desktop`, `Documents`) for unencrypted credential files (`*.env`, `*password*.txt`, `*secret*.txt`, `*.pem`, `*.pfx`) that automated agents actively hunt.
8. **Active Defense (Canary / Honey-Token) Readiness:** Checks for local decoy credential files and guides you on deploying Canary tokens for early breach detection.

---

## 🧠 Multi-Provider LLM Integration

Click **Settings** in the top bar to connect your preferred AI engine. Once a scan completes, **OzzieAI.CyberGuy** injects your structured JSON telemetry into the AI context so you can ask questions like:
* *"Which finding should I fix first and why?"*
* *"Explain what Event ID 4625 means on my machine."*
* *"Give me a single PowerShell script to harden my firewall and disable unused services."*

| Provider | Default Endpoint | Local / Cloud | API Key Required |
| :--- | :--- | :---: | :---: |
| **Ollama** | `http://localhost:11434` | Local AI | ❌ |
| **LM Studio** | `http://localhost:1234/v1` | Local AI | ❌ |
| **OpenAI** | `https://api.openai.com/v1` | Cloud | ✅ |
| **Anthropic** | `https://api.anthropic.com/v1` | Cloud | ✅ |
| **Google Gemini** | `https://generativelanguage.googleapis.com/v1beta` | Cloud | ✅ |
| **DeepSeek** | `https://api.deepseek.com/v1` | Cloud | ✅ |
| **Grok (xAI)** | `https://api.x.ai/v1` | Cloud | ✅ |
| **OpenAI-Compatible** | Custom URL | Local / Cloud | Optional |

![Settings Modal & AI Analyst](Images/settings.png)

---

## 🚀 Getting Started

### Prerequisites
* **Windows 10 / Windows 11**
* **[.NET 10 SDK](https://dotnet.microsoft.com/)**
* **Administrator Privileges** *(Recommended: required by Windows to read the `Security` Event Log for Event ID `4625` brute-force detection)*
* *(Optional)* **[Ollama](https://ollama.com/)** running locally with a model such as `llama3.1` for 100% private, offline AI analysis.

### Build & Run

```bash
# Clone the repository
git clone https://github.com/OzzieAI-AU/OzzieAI.CyberGuy.git
cd OzzieAI.CyberGuy

# Restore dependencies and build
dotnet restore
dotnet build

# Run the application
dotnet run
```

> **Tip:** To enable full Security Event Log auditing, launch your terminal or Visual Studio as **Administrator** before running `OzzieAI.CyberGuy`.

---

## 📦 Core Dependencies

OzzieAI.CyberGuy is built cleanly on native .NET 10 Windows APIs:

```xml
<ItemGroup>
  <PackageReference Include="System.Diagnostics.EventLog" Version="10.0.0" />
  <PackageReference Include="System.Management" Version="10.0.0" />
  <PackageReference Include="System.ServiceProcess.ServiceController" Version="10.0.0" />
</ItemGroup>
```

---

## 🗺️ Future Technical Roadmap

To continue strengthening local Windows defense, our planned roadmap includes:

1. **Report Exporting:** One-click export of scan telemetry and remediation guides to formatted HTML, Markdown, and JSON reports.
2. **Ollama Model Auto-Discovery:** Automatic querying of `GET /api/tags` in the Settings modal to populate installed local models in a styled dropdown.
3. **Scheduled Background Audits:** Optional system-tray monitoring with desktop toast alerts when new listening ports or brute-force bursts appear.
4. **Expanded Telemetry:** Startup persistence auditing (Registry Run keys, Scheduled Tasks) and BitLocker encryption status verification.

---

## 🤝 Contributing

We welcome security engineers, .NET developers, and UI designers who want to make Windows defense accessible to everyone. Check out our **[`CONTRIBUTING.md`](CONTRIBUTING.md)** to get started.

---

> "Defense should be clear, automated, and in your hands."  
> **Built with ❤️ by the [www.ozzieai.com](https://www.ozzieai.com/) Collective.**