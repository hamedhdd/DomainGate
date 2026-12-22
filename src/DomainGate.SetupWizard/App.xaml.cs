using System.IO;
using System.Windows;
using DomainGate.Setup.Core;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;

namespace DomainGate.SetupWizard;

public partial class App : Application
{
    private async void Application_Startup(object sender, StartupEventArgs e)
    {
        string? screenshotPath = null;
        string? answersPath = null;
        string? haKeyFilePath = null;
        bool silentMode = false;
        bool demoDcMode = false;
        int startStep = 0;

        for (int i = 0; i < e.Args.Length; i++)
        {
            if (e.Args[i].Equals("--capture-screenshot", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
                screenshotPath = e.Args[++i];
            else if (e.Args[i].Equals("--answers", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
                answersPath = e.Args[++i];
            else if (e.Args[i].Equals("--ha-key-file", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
                haKeyFilePath = e.Args[++i];
            else if (e.Args[i].Equals("--silent", StringComparison.OrdinalIgnoreCase))
                silentMode = true;
            else if (e.Args[i].Equals("--demo-dc", StringComparison.OrdinalIgnoreCase))
                demoDcMode = true;
            else if (e.Args[i].Equals("--step", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length && int.TryParse(e.Args[++i], out int s))
                startStep = s;
        }

        // D6: Unattended headless execution mode for 2nd+ HA servers
        if (silentMode || !string.IsNullOrWhiteSpace(answersPath))
        {
            int exitCode = await RunHeadlessAsync(answersPath, haKeyFilePath);
            Shutdown(exitCode);
            return;
        }

        var win = new MainWindow(demoDcMode, startStep, screenshotPath);
        MainWindow = win;
        win.Show();
    }

    private static async Task<int> RunHeadlessAsync(string? answersPath, string? haKeyFilePath)
    {
        if (string.IsNullOrWhiteSpace(answersPath) || !File.Exists(answersPath))
        {
            Console.Error.WriteLine("ERROR: --answers <path-to-answers.json> is required in --silent mode.");
            return 2;
        }

        string logDir = SetupWizardHelpers.GetSetupLogDirectory();
        Directory.CreateDirectory(logDir);
        string logPath = Path.Combine(logDir, $"setup-silent-{DateTime.UtcNow:yyyyMMdd-HHmmss}.log");

        try
        {
            var opt = SetupWizardHelpers.LoadAnswerFile(answersPath, haKeyFilePath);
            var validationErrors = new List<string>();
            for (int step = 1; step <= 3; step++)
                validationErrors.AddRange(SetupWizardHelpers.ValidateStep(step, opt));

            if (validationErrors.Count > 0)
            {
                foreach (var err in validationErrors)
                {
                    Console.Error.WriteLine($"VALIDATION ERROR: {err}");
                    await File.AppendAllTextAsync(logPath, $"[VALIDATION ERROR] {err}{Environment.NewLine}");
                }
                return 2;
            }

            var orchestrator = SetupOrchestrator.CreateDefault(new CertificateInspector());
            var progress = new Progress<SetupProgressEvent>(ev =>
            {
                string line = $"[{DateTime.Now:HH:mm:ss}] [{ev.Status.ToUpperInvariant()}] ({ev.StepIndex}/{ev.TotalSteps}) {ev.StepName}: {SetupWizardHelpers.MaskSecrets(ev.Message, opt.HaMasterKeyBase64)}";
                Console.WriteLine(line);
                try { File.AppendAllText(logPath, line + Environment.NewLine); } catch { }
            });

            var summary = await orchestrator.ExecuteAsync(opt, progress);
            Console.WriteLine(summary.AllSucceeded
                ? $"DomainGate setup completed successfully. Log: {logPath}"
                : $"DomainGate setup failed. Log: {logPath}");
            return summary.AllSucceeded ? 0 : 1;
        }
        catch (Exception ex)
        {
            string msg = SetupWizardHelpers.MaskSecrets(ex.ToString());
            Console.Error.WriteLine($"FATAL: {msg}");
            try { await File.AppendAllTextAsync(logPath, $"[FATAL] {msg}{Environment.NewLine}"); } catch { }
            return 1;
        }
    }
}
