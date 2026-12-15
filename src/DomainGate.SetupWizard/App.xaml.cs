using System.Windows;

namespace DomainGate.SetupWizard;

public partial class App : Application
{
    private void Application_Startup(object sender, StartupEventArgs e)
    {
        string? screenshotPath = null;
        bool demoDcMode = false;
        int startStep = 0;

        for (int i = 0; i < e.Args.Length; i++)
        {
            if (e.Args[i].Equals("--capture-screenshot", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
                screenshotPath = e.Args[++i];
            else if (e.Args[i].Equals("--demo-dc", StringComparison.OrdinalIgnoreCase))
                demoDcMode = true;
            else if (e.Args[i].Equals("--step", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length && int.TryParse(e.Args[++i], out int s))
                startStep = s;
        }

        var win = new MainWindow(demoDcMode, startStep, screenshotPath);
        MainWindow = win;
        win.Show();
    }
}
