using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using FORENXAI.Desktop.Services;

namespace FORENXAI.Desktop.Views;

public partial class AnalysisProgressWindow : Window
{
    private readonly string caseId;
    private readonly string fileName;
    private readonly BackendApiService backendApi;
    private readonly Stopwatch stopwatch = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private bool running;
    private bool started;

    public AnalysisResponse? Response { get; private set; }
    public bool IsRunning => running;

    public AnalysisProgressWindow(string caseId, string fileName, BackendApiService backendApi)
    {
        InitializeComponent();
        this.caseId = caseId;
        this.fileName = fileName;
        this.backendApi = backendApi;
        timer.Tick += (_, _) => UpdateElapsed();
    }

    // Called on the UI thread when the backend reports a verified processing stage.
    public void UpdateStage(string stage)
    {
        if (running && !string.IsNullOrWhiteSpace(stage))
            ProgressStatusText.Text = stage;
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        if (started) return;
        started = true;
        running = true;
        stopwatch.Start();
        timer.Start();
        using var pollingCancellation = new CancellationTokenSource();
        Task? pollingTask = null;
        try
        {
            UpdateStage("Analyzing the selected evidence...");
            (bool hasBaseline, string? baselineId) = await GetBaselineAsync();
            Task<AnalysisResponse?> analysisTask = backendApi.StartAnalysisAsync(caseId, fileName);
            if (hasBaseline)
                pollingTask = PollProgressAsync(baselineId, pollingCancellation.Token);

            AnalysisResponse? response = await analysisTask;
            if (response is null || response.Status != "analysis_complete" || response.CaseId != caseId)
                throw new InvalidOperationException("The backend did not return a completed result for this case.");

            Response = response;
            ProgressStatusText.Text = "Analysis complete";
            ProgressStatusText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#4ADE80"));
            AnalysisProgressBar.IsIndeterminate = false;
            AnalysisProgressBar.Value = 100;
            ActionButton.Content = "View Results";
            ActionButton.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#16A34A"));
            ActionButton.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            ProgressStatusText.Text = "Analysis did not complete";
            AnalysisProgressBar.IsIndeterminate = false;
            AnalysisProgressBar.Value = 0;
            string details = ex is HttpRequestException || ex is TaskCanceledException
                ? "Connection interrupted. The backend may still be running; check the case before retrying.\n\n" + ex.Message
                : ex.Message;
            ErrorText.Text = details;
            ErrorText.Visibility = Visibility.Visible;
            ActionButton.Content = "Close";
            ActionButton.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#475569"));
            ActionButton.Visibility = Visibility.Visible;
        }
        finally
        {
            running = false;
            pollingCancellation.Cancel();
            if (pollingTask != null) await pollingTask;
            stopwatch.Stop();
            timer.Stop();
            UpdateElapsed();
        }
    }

    private async Task<(bool, string?)> GetBaselineAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            AnalysisProgress? baseline = await backendApi.GetAnalysisProgressAsync(caseId, timeout.Token);
            // An unreadable record cannot safely identify the previous attempt.
            if (baseline == null || baseline.Status == "unknown") return (false, null);
            if (baseline.Status != "not_started" && string.IsNullOrWhiteSpace(baseline.Id))
                return (false, null);
            return (true, baseline.Id);
        }
        catch
        {
            // Progress is optional; always attempt the actual analysis.
            return (false, null);
        }
    }

    private async Task PollProgressAsync(string? baselineId, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(2));
                AnalysisProgress? progress = await backendApi.GetAnalysisProgressAsync(caseId, timeout.Token);
                if (progress?.Status == "running" && !string.IsNullOrWhiteSpace(progress.Id) &&
                    progress.Id != baselineId && !string.IsNullOrWhiteSpace(progress.Stage))
                    UpdateStage(progress.Stage);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch
            {
                // A polling error does not affect the in-flight analysis request.
            }

            try { await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    private void UpdateElapsed()
    {
        TimeSpan elapsed = stopwatch.Elapsed;
        string time = elapsed.TotalHours >= 1
            ? $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}"
            : $"{elapsed.Minutes:00}:{elapsed.Seconds:00}";
        ElapsedText.Text = $"{(Response == null ? "Elapsed time" : "Completed in")}: {time}";
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        // Closing the dialog cannot cancel the server-side request.
        if (running) e.Cancel = true;
    }

    private void ActionButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = Response != null;
    }
}
