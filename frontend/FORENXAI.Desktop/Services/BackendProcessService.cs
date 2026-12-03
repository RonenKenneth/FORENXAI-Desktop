using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

namespace FORENXAI.Desktop.Services;

public sealed class BackendProcessService : IDisposable
{
    private const string BackendUrl = "http://127.0.0.1:8000";
    private static readonly TimeSpan HealthTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HealthPollInterval = TimeSpan.FromMilliseconds(500);
    private readonly HttpClient httpClient = new() { Timeout = TimeSpan.FromSeconds(2) };
    private readonly Queue<string> startupErrors = new();
    private Process? backendProcess;
    private bool ownsBackendProcess;

    public async Task EnsureBackendRunningAsync()
    {
        if (await IsBackendHealthyAsync())
        {
            // The application did not start this process and must not stop it.
            return;
        }

        ProcessStartInfo startInfo = FindBackendStartInfo();
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardError = true;

        backendProcess = new Process { StartInfo = startInfo };
        backendProcess.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                lock (startupErrors)
                {
                    if (startupErrors.Count == 15) startupErrors.Dequeue();
                    startupErrors.Enqueue(e.Data);
                }
            }
        };

        try
        {
            if (!backendProcess.Start())
                throw new InvalidOperationException("The backend process could not be started.");

            ownsBackendProcess = true;
            backendProcess.BeginErrorReadLine();
            await WaitForBackendHealthAsync();
        }
        catch
        {
            StopBackendIfOwned();
            throw;
        }
    }

    private async Task<bool> IsBackendHealthyAsync()
    {
        try
        {
            using HttpResponseMessage health = await httpClient.GetAsync(BackendUrl + "/health");
            if (!health.IsSuccessStatusCode) return false;

            // Do not mistake an unrelated service responding on port 8000 for FORENXAI.
            using HttpResponseMessage root = await httpClient.GetAsync(BackendUrl + "/");
            if (!root.IsSuccessStatusCode) return false;
            using JsonDocument body = JsonDocument.Parse(await root.Content.ReadAsStringAsync());
            if (body.RootElement.ValueKind != JsonValueKind.Object
                || !body.RootElement.TryGetProperty("application", out JsonElement application)
                || application.ValueKind != JsonValueKind.String
                || application.GetString() != "FORENXAI Backend") return false;

            if (!body.RootElement.TryGetProperty("model_id", out JsonElement modelId)
                || modelId.ValueKind != JsonValueKind.String
                || modelId.GetString() != "exploratory-five-class-xgboost-adaptive")
                throw new InvalidOperationException(
                    "An older FORENXAI backend is already running. Close it, then reopen the app to use the five-class model.");
            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return false;
        }
    }

    private async Task WaitForBackendHealthAsync()
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < HealthTimeout)
        {
            if (backendProcess?.HasExited == true)
            {
                // Wait for the redirected error stream to finish before displaying it.
                backendProcess.WaitForExit();
                throw new InvalidOperationException(
                    $"The FORENXAI backend exited with code {backendProcess.ExitCode} before becoming ready."
                    + GetStartupErrors());
            }

            if (await IsBackendHealthyAsync()) return;
            await Task.Delay(HealthPollInterval);
        }

        throw new TimeoutException(
            $"The FORENXAI backend did not become ready within {HealthTimeout.TotalSeconds:0} seconds."
            + GetStartupErrors());
    }

    private string GetStartupErrors()
    {
        lock (startupErrors)
        {
            return startupErrors.Count == 0 ? "" : "\n\nBackend output:\n" + string.Join("\n", startupErrors);
        }
    }

    private static ProcessStartInfo FindBackendStartInfo()
    {
        string? configuredPath = Environment.GetEnvironmentVariable("FORENXAI_BACKEND_EXE");
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            string path = Path.GetFullPath(configuredPath);
            if (!File.Exists(path))
                throw new FileNotFoundException("FORENXAI_BACKEND_EXE points to a missing backend executable.", path);
            return ExecutableStartInfo(path);
        }

        var executableCandidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "backend", "FORENXAI.Backend.exe"),
            Path.Combine(AppContext.BaseDirectory, "FORENXAI.Backend.exe")
        };
        var backendDirectories = new List<string>();
        DirectoryInfo? current = new(AppContext.BaseDirectory);
        for (int level = 0; level < 8 && current != null; level++, current = current.Parent)
        {
            string backendDirectory = Path.Combine(current.FullName, "backend");
            backendDirectories.Add(backendDirectory);
            executableCandidates.Add(Path.Combine(backendDirectory, "dist", "FORENXAI.Backend.exe"));
        }

        foreach (string candidate in executableCandidates)
            if (File.Exists(candidate)) return ExecutableStartInfo(candidate);

        // A source checkout can start directly from its installed Windows virtual environment.
        foreach (string directory in backendDirectories)
        {
            string python = Path.Combine(directory, ".venv", "Scripts", "python.exe");
            string script = Path.Combine(directory, "run_backend.py");
            if (!File.Exists(python) || !File.Exists(script)) continue;

            var startInfo = new ProcessStartInfo { FileName = python, WorkingDirectory = directory };
            startInfo.ArgumentList.Add(script);
            return startInfo;
        }

        throw new FileNotFoundException(
            "The FORENXAI backend was not found. Set up backend\\.venv with the project dependencies, " +
            "start the Python backend manually, or set FORENXAI_BACKEND_EXE to a packaged backend. " +
            "See README_FORENXAI.md for setup instructions.");
    }

    private static ProcessStartInfo ExecutableStartInfo(string executable) => new()
    {
        FileName = executable,
        WorkingDirectory = Path.GetDirectoryName(executable) ?? AppContext.BaseDirectory
    };

    public void StopBackendIfOwned()
    {
        if (!ownsBackendProcess || backendProcess == null) return;
        try
        {
            if (!backendProcess.HasExited)
            {
                backendProcess.Kill(entireProcessTree: true);
                backendProcess.WaitForExit(5000);
            }
        }
        catch
        {
            // Shutdown should continue if the process has already exited.
        }
        finally
        {
            ownsBackendProcess = false;
            backendProcess.Dispose();
            backendProcess = null;
        }
    }

    public void Dispose()
    {
        StopBackendIfOwned();
        backendProcess?.Dispose();
        httpClient.Dispose();
    }
}
