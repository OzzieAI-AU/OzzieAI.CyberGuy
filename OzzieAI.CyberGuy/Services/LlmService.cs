using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using OzzieAI.CyberGuy.Models;

namespace OzzieAI.CyberGuy.Services;

public class LlmService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };

    public static bool RequiresApiKey(LlmProviderType provider) => provider switch
    {
        LlmProviderType.Ollama => false,
        LlmProviderType.LMStudio => false,
        LlmProviderType.OpenAICompatible => false,
        _ => true
    };

    public static string GetDefaultBaseUrl(LlmProviderType provider) => provider switch
    {
        LlmProviderType.Ollama => "http://localhost:11434",
        LlmProviderType.LMStudio => "http://localhost:1234/v1",
        LlmProviderType.OpenAI => "https://api.openai.com/v1",
        LlmProviderType.Anthropic => "https://api.anthropic.com/v1",
        LlmProviderType.Gemini => "https://generativelanguage.googleapis.com/v1beta",
        LlmProviderType.DeepSeek => "https://api.deepseek.com/v1",
        LlmProviderType.Grok => "https://api.x.ai/v1",
        _ => "http://localhost:8000/v1"
    };

    public static string GetDefaultModel(LlmProviderType provider) => provider switch
    {
        LlmProviderType.Ollama => "llama3.1",
        LlmProviderType.LMStudio => "local-model",
        LlmProviderType.OpenAI => "gpt-4o",
        LlmProviderType.Anthropic => "claude-sonnet-4-20250514",
        LlmProviderType.Gemini => "gemini-2.5-flash",
        LlmProviderType.DeepSeek => "deepseek-chat",
        LlmProviderType.Grok => "grok-3",
        _ => "local-model"
    };

    public async Task<List<string>> FetchModelsAsync(
        LlmProviderType provider,
        string baseUrl,
        string apiKey,
        CancellationToken ct = default)
    {
        string cleanBase = (string.IsNullOrWhiteSpace(baseUrl) ? GetDefaultBaseUrl(provider) : baseUrl).Trim().TrimEnd('/');
        string cleanKey = apiKey.Trim();

        return provider switch
        {
            LlmProviderType.Ollama => await FetchOllamaModelsAsync(cleanBase, ct),
            LlmProviderType.Gemini => await FetchGeminiModelsAsync(cleanBase, cleanKey, ct),
            LlmProviderType.Anthropic => await FetchAnthropicModelsAsync(cleanBase, cleanKey, ct),
            _ => await FetchOpenAiCompatibleModelsAsync(cleanBase, cleanKey, ct)
        };
    }

    private static async Task<List<string>> FetchOllamaModelsAsync(string baseUrl, CancellationToken ct)
    {
        using var resp = await Http.GetAsync($"{baseUrl}/api/tags", ct);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));

        var list = new List<string>();
        if (doc.RootElement.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in models.EnumerateArray())
            {
                if (m.TryGetProperty("name", out var nameProp) && nameProp.GetString() is { Length: > 0 } name)
                    list.Add(name);
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
    }

    private static async Task<List<string>> FetchGeminiModelsAsync(string baseUrl, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new InvalidOperationException("Enter your Gemini API key to load models.");

        var url = $"{baseUrl}/models?key={Uri.EscapeDataString(apiKey)}&pageSize=100";
        using var resp = await Http.GetAsync(url, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var list = new List<string>();

        if (doc.RootElement.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in models.EnumerateArray())
            {
                bool supportsGenerate = true;
                if (m.TryGetProperty("supportedGenerationMethods", out var methods) && methods.ValueKind == JsonValueKind.Array)
                {
                    supportsGenerate = methods.EnumerateArray()
                        .Any(x => string.Equals(x.GetString(), "generateContent", StringComparison.OrdinalIgnoreCase));
                }

                if (!supportsGenerate) continue;

                if (m.TryGetProperty("name", out var nameProp) && nameProp.GetString() is { Length: > 0 } rawName)
                {
                    string id = rawName.StartsWith("models/", StringComparison.OrdinalIgnoreCase)
                        ? rawName["models/".Length..]
                        : rawName;
                    list.Add(id);
                }
            }
        }

        return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderByDescending(x => x).ToList();
    }

    private static async Task<List<string>> FetchAnthropicModelsAsync(string baseUrl, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new InvalidOperationException("Enter your Anthropic API key to load models.");

        using var req = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl}/models");
        req.Headers.Add("x-api-key", apiKey);
        req.Headers.Add("anthropic-version", "2023-06-01");

        using var resp = await Http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var list = new List<string>();
        if (doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in data.EnumerateArray())
            {
                if (m.TryGetProperty("id", out var idProp) && idProp.GetString() is { Length: > 0 } id)
                    list.Add(id);
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static async Task<List<string>> FetchOpenAiCompatibleModelsAsync(string baseUrl, string apiKey, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl}/models");
        if (!string.IsNullOrWhiteSpace(apiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);

        using var resp = await Http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var list = new List<string>();
        if (doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in data.EnumerateArray())
            {
                if (m.TryGetProperty("id", out var idProp) && idProp.GetString() is { Length: > 0 } id)
                    list.Add(id);
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
    }

    private static async Task EnsureSuccessWithDetailAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        if (resp.IsSuccessStatusCode) return;
        string body = await resp.Content.ReadAsStringAsync(ct);
        string snippet = body.Length > 180 ? body[..180] + "..." : body;
        throw new HttpRequestException($"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}): {snippet}");
    }

    public async Task<string> AskAboutScanAsync(AppSettings settings, ScanReport? report, string userQuestion)
    {
        string scanJson = report == null
            ? "No scan has been executed yet."
            : JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });

        string systemPrompt =
            "You are OzzieAI.CyberGuy, an elite defensive Windows cybersecurity superhero and incident responder. " +
            "Answer the user's question strictly using the collected scan & breach telemetry below. " +
            "Be crisp, decisive, and prioritize any active breach indicators first, referencing available 1-click Auto-Fix actions or PowerShell remediation.\n\n" +
            $"COLLECTED SYSTEM TELEMETRY:\n{scanJson}";

        return settings.Provider switch
        {
            LlmProviderType.Ollama => await CallOllamaAsync(settings, systemPrompt, userQuestion),
            LlmProviderType.Anthropic => await CallAnthropicAsync(settings, systemPrompt, userQuestion),
            LlmProviderType.Gemini => await CallGeminiAsync(settings, systemPrompt, userQuestion),
            _ => await CallOpenAiCompatibleAsync(settings, systemPrompt, userQuestion)
        };
    }

    private async Task<string> CallOllamaAsync(AppSettings s, string system, string user)
    {
        var url = $"{s.BaseUrl.TrimEnd('/')}/api/chat";
        var payload = new
        {
            model = s.ModelName,
            stream = false,
            messages = new[]
            {
                new { role = "system", content = system },
                new { role = "user", content = user }
            }
        };

        using var resp = await Http.PostAsync(url, JsonBody(payload));
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("message").GetProperty("content").GetString() ?? "No response.";
    }

    private async Task<string> CallOpenAiCompatibleAsync(AppSettings s, string system, string user)
    {
        var url = $"{s.BaseUrl.TrimEnd('/')}/chat/completions";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        if (!string.IsNullOrWhiteSpace(s.ApiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", s.ApiKey);

        var payload = new
        {
            model = s.ModelName,
            temperature = s.Temperature,
            messages = new[]
            {
                new { role = "system", content = system },
                new { role = "user", content = user }
            }
        };
        req.Content = JsonBody(payload);

        using var resp = await Http.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("choices")[0]
            .GetProperty("message").GetProperty("content").GetString() ?? "No response.";
    }

    private async Task<string> CallAnthropicAsync(AppSettings s, string system, string user)
    {
        var url = $"{s.BaseUrl.TrimEnd('/')}/messages";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Add("x-api-key", s.ApiKey);
        req.Headers.Add("anthropic-version", "2023-06-01");

        var payload = new
        {
            model = s.ModelName,
            max_tokens = 1500,
            system,
            messages = new[] { new { role = "user", content = user } }
        };
        req.Content = JsonBody(payload);

        using var resp = await Http.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("content")[0].GetProperty("text").GetString() ?? "No response.";
    }

    private async Task<string> CallGeminiAsync(AppSettings s, string system, string user)
    {
        var url = $"{s.BaseUrl.TrimEnd('/')}/models/{s.ModelName}:generateContent?key={Uri.EscapeDataString(s.ApiKey)}";
        var payload = new
        {
            system_instruction = new { parts = new[] { new { text = system } } },
            contents = new[] { new { parts = new[] { new { text = user } } } }
        };

        using var resp = await Http.PostAsync(url, JsonBody(payload));
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("candidates")[0]
            .GetProperty("content").GetProperty("parts")[0].GetProperty("text").GetString() ?? "No response.";
    }

    private static StringContent JsonBody(object obj) =>
        new(JsonSerializer.Serialize(obj), Encoding.UTF8, "application/json");
}
