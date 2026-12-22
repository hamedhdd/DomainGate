using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DomainGate.Setup.Core;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;

namespace DomainGate.SetupWizard;

public partial class MainWindow : Window
{
    private readonly ICertificateInspector _certInspector = new CertificateInspector();
    private readonly IEnvironmentDetector _envDetector;
    private readonly ILdapsPreflightTester _ldapsTester = new LdapsPreflightTester();
    private readonly bool _demoDcMode;
    private readonly string? _capturePath;

    private EnvironmentDiscoveryResult _discovery = null!;
    private int _currentStep;
    private SetupExecutionSummary? _lastSummary;
    private CancellationTokenSource? _installCts;
    private string? _currentLogPath;
    private string? _oneTimeBootstrapPassword;

    public MainWindow(bool demoDcMode = false, int startStep = 0, string? captureScreenshotPath = null)
    {
        InitializeComponent();
        var ver = System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version;
        WizardVersionText.Text = ver is not null ? $"AD setup wizard v{ver.Major}.{ver.Minor}.{ver.Build}" : "AD setup wizard";
        _demoDcMode = demoDcMode;
        _capturePath = captureScreenshotPath;
        _envDetector = new WindowsEnvironmentDetector(_certInspector);

        LoadEnvironment();
        NavigateToStep(Math.Clamp(startStep, 0, 5));

        if (!string.IsNullOrWhiteSpace(_capturePath))
        {
            Loaded += (_, _) => Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.ApplicationIdle, CaptureAndClose);
        }
    }

    private void CaptureAndClose()
    {
        try
        {
            UpdateLayout();
            double dpi = 192.0; // crisp 2x capture
            int width = (int)Math.Ceiling(ActualWidth * dpi / 96.0);
            int height = (int)Math.Ceiling(ActualHeight * dpi / 96.0);
            var rtb = new RenderTargetBitmap(width, height, dpi, dpi, PixelFormats.Pbgra32);
            rtb.Render(this);

            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_capturePath!))!);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(rtb));
            using var fs = File.Create(_capturePath!);
            encoder.Save(fs);
        }
        finally
        {
            Close();
        }
    }

    private void LoadEnvironment()
    {
        if (_demoDcMode)
        {
            var demoCert = new TlsCertificateCandidate(
                "A4C91F80E3B2771D9C04E6B152A8F4D01E7C9A21",
                "CN=dc01.corp.local",
                "CN=CORP-Enterprise-CA, DC=corp, DC=local",
                DateTimeOffset.UtcNow.AddDays(-30),
                DateTimeOffset.UtcNow.AddDays(335),
                "RSA", 2048, "sha256RSA",
                ["dc01.corp.local", "mfa.corp.local"],
                HasPrivateKey: true, IsSelfSigned: false, IsExpired: false, IsNotYetValid: false, HasWeakKey: false, HasWeakSignature: false,
                ValidationIssues: []);

            _discovery = new EnvironmentDiscoveryResult(
                IsElevatedAdmin: true,
                IsDomainJoined: true,
                IsDomainController: true,
                DomainRole: 5,
                ComputerName: "DC01",
                DnsHostName: "dc01.corp.local",
                NetBiosDomain: "CORP",
                DnsDomainName: "corp.local",
                DefaultBaseDn: "DC=corp,DC=local",
                SysvolPolicyDefinitionsPath: @"\\corp.local\SYSVOL\corp.local\Policies\PolicyDefinitions",
                SysvolReachable: true,
                HasActiveDirectoryModule: true,
                HasGroupPolicyModule: true,
                LocalMachineCertificates: [demoCert]);
        }
        else
        {
            _discovery = _envDetector.Detect();
        }

        // Populate Environment & Rail
        RailHostText.Text = _discovery.DnsHostName;
        RailElevationText.Text = _discovery.IsElevatedAdmin ? "Elevated Administrator" : "Standard user (Dry-Run only)";
        RestartAdminBtn.Visibility = _discovery.IsElevatedAdmin ? Visibility.Collapsed : Visibility.Visible;
        DcAdvisoryBanner.Visibility = _discovery.IsDomainController ? Visibility.Visible : Visibility.Collapsed;

        EnvHostFqdn.Text = _discovery.DnsHostName;
        EnvRole.Text = _discovery.IsDomainController
            ? "Active Directory Domain Controller (Tier-0)"
            : (_discovery.IsDomainJoined ? "Domain-joined Server / Workstation" : "Workgroup host (non-domain)");
        EnvDomain.Text = _discovery.IsDomainJoined
            ? $"{_discovery.NetBiosDomain} ({_discovery.DnsDomainName}) — {_discovery.DefaultBaseDn}"
            : "Not domain-joined";
        EnvElevation.Text = _discovery.IsElevatedAdmin ? "Elevated (Ready)" : "Not elevated (Dry-Run available)";
        EnvElevation.Foreground = (Brush)FindResource(_discovery.IsElevatedAdmin ? "OkText" : "WarnText");
        EnvSysvol.Text = _discovery.SysvolReachable
            ? $"{_discovery.SysvolPolicyDefinitionsPath} (Reachable)"
            : (string.IsNullOrWhiteSpace(_discovery.SysvolPolicyDefinitionsPath) ? "Not detected" : $"{_discovery.SysvolPolicyDefinitionsPath} (Not reachable)");
        EnvRsat.Text = $"ActiveDirectory: {(_discovery.HasActiveDirectoryModule ? "Installed" : "Missing")} | GroupPolicy: {(_discovery.HasGroupPolicyModule ? "Installed" : "Missing")}";

        // Auto-populate defaults (sanitized path when rendering --demo-dc screenshot)
        string baseDir = AppContext.BaseDirectory;
        ServerSourceBox.Text = _demoDcMode
            ? @"C:\Deploy\DomainGate\server"
            : DiscoverSiblingFolder(baseDir, ["server", @"out\publish\server-1.3.0", @"out\publish\server-1.2.2", @"src\DomainGate.Server\bin\Release\net9.0"]);
        NetBiosDomainBox.Text = !string.IsNullOrWhiteSpace(_discovery.NetBiosDomain)
            ? _discovery.NetBiosDomain
            : SetupWizardHelpers.TryDeriveNetBiosFromDns(_discovery.DnsDomainName);
        DnsDomainBox.Text = string.IsNullOrWhiteSpace(_discovery.DnsDomainName) ? "corp.local" : _discovery.DnsDomainName;
        BaseDnBox.Text = !string.IsNullOrWhiteSpace(_discovery.DefaultBaseDn)
            ? _discovery.DefaultBaseDn
            : SetupWizardHelpers.TryDeriveBaseDnFromDns(DnsDomainBox.Text);
        DcFqdnBox.Text = _discovery.DnsHostName;
        ListenFqdnBox.Text = _discovery.DnsHostName;
        AdModeCombo.SelectedIndex = _discovery.IsDomainJoined ? 0 : 2;

        CertCombo.ItemsSource = _discovery.LocalMachineCertificates;
        if (_discovery.LocalMachineCertificates.Count > 0)
            CertCombo.SelectedIndex = 0;
        else
            CreateLabCertCheck.IsChecked = true;

        SysvolTargetBox.Text = _discovery.SysvolPolicyDefinitionsPath;
        DeploySysvolCheck.IsChecked = _discovery.SysvolReachable;
        CreateGpoCheck.IsChecked = _discovery.HasGroupPolicyModule;
        CreateAdGroupsCheck.IsChecked = _discovery.HasActiveDirectoryModule;
        ServiceAccountBox.Text = _discovery.IsDomainController
            ? $@"{_discovery.NetBiosDomain}\gmsa-domaingate$"
            : @"NT SERVICE\DomainGateAuthServer";
        ProvisionGmsaCheck.IsChecked = _discovery.IsDomainController && _discovery.HasActiveDirectoryModule;
        DryRunCheck.IsChecked = !_discovery.IsElevatedAdmin;
    }

    private static string DiscoverSiblingFolder(string startDir, IReadOnlyList<string> candidates)
    {
        var dir = new DirectoryInfo(startDir);
        for (int depth = 0; depth < 6 && dir is not null; depth++, dir = dir.Parent)
        {
            foreach (var rel in candidates)
            {
                string full = Path.Combine(dir.FullName, rel);
                if (Directory.Exists(full)) return full;
            }
        }
        return Path.Combine(startDir, "server");
    }

    private static string DiscoverMsiSource(string startDir)
    {
        var dir = new DirectoryInfo(startDir);
        for (int depth = 0; depth < 6 && dir is not null; depth++, dir = dir.Parent)
        {
            string dist = Path.Combine(dir.FullName, "dist");
            if (Directory.Exists(dist))
            {
                var msi = Directory.GetFiles(dist, "DomainGateEndpoint-*.msi").OrderByDescending(f => f).FirstOrDefault();
                if (msi is not null) return msi;
            }
        }
        return string.Empty;
    }

    private void NavigateToStep(int step)
    {
        _currentStep = Math.Clamp(step, 0, 5);
        StackPanel[] pages = [Page0, Page1, Page2, Page3, Page4, Page5];
        Border[] navs = [StepNav0, StepNav1, StepNav2, StepNav3, StepNav4, StepNav5];
        TextBlock[] navTexts = [StepNavText0, StepNavText1, StepNavText2, StepNavText3, StepNavText4, StepNavText5];

        for (int i = 0; i < pages.Length; i++)
        {
            pages[i].Visibility = (i == _currentStep) ? Visibility.Visible : Visibility.Collapsed;
            if (i == _currentStep)
            {
                navs[i].Background = (Brush)FindResource("BgSurface");
                navs[i].BorderBrush = (Brush)FindResource("BorderHairline");
                navTexts[i].FontWeight = FontWeights.SemiBold;
                navTexts[i].Foreground = (Brush)FindResource("AccentBrush");
            }
            else if (i < _currentStep)
            {
                navs[i].Background = Brushes.Transparent;
                navs[i].BorderBrush = Brushes.Transparent;
                navTexts[i].FontWeight = FontWeights.Normal;
                navTexts[i].Foreground = (Brush)FindResource("TextPrimary");
            }
            else
            {
                navs[i].Background = Brushes.Transparent;
                navs[i].BorderBrush = Brushes.Transparent;
                navTexts[i].FontWeight = FontWeights.Normal;
                navTexts[i].Foreground = (Brush)FindResource("TextMuted");
            }
        }

        BackBtn.IsEnabled = _currentStep > 0 && _currentStep < 5;
        NextBtn.Content = _currentStep == 5 ? "Close" : "Next";
        NextBtn.Visibility = _currentStep == 4 ? Visibility.Collapsed : Visibility.Visible;

        if (_currentStep == 4)
        {
            PopulateReviewSummary();
        }
    }

    private WizardInstallOptions BuildOptions()
    {
        var selectedCert = CertCombo.SelectedItem as TlsCertificateCandidate;
        bool generateLabCert = CreateLabCertCheck.IsChecked == true;
        string admxDir = DiscoverSiblingFolder(AppContext.BaseDirectory, [@"deploy\gpo", "gpo"]);
        string haKey = (RevealHaKeyCheck.IsChecked == true ? HaKeyPlainBox.Text : HaKeyPasswordBox.Password).Trim();

        return new WizardInstallOptions
        {
            InstallDirectory = InstallDirBox.Text.Trim(),
            ServerSourceDirectory = ServerSourceBox.Text.Trim(),
            AdmxSourceDirectory = admxDir,
            MsiSourcePath = DiscoverMsiSource(AppContext.BaseDirectory),
            ListenFqdn = ListenFqdnBox.Text.Trim(),
            Port = int.TryParse(HttpsPortBox.Text.Trim(), out int port) ? port : 8443,
            TlsCertThumbprint = generateLabCert ? string.Empty : (selectedCert?.Thumbprint ?? string.Empty),
            CreateLabSelfSignedCert = generateLabCert,
            AdminAllowedCidrs = AdminAllowedCidrsBox.Text.Trim(),
            DatabaseProvider = (DbProviderCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Sqlite",
            DatabaseConnectionString = DbConnStrBox.Text.Trim(),
            HaMasterKeyBase64 = haKey,
            ForceOverwriteMasterKey = ForceOverwriteMasterKeyCheck.IsChecked == true,
            AdMode = (AdModeCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Ldaps",
            DomainControllerFqdn = DcFqdnBox.Text.Trim(),
            LdapsPort = int.TryParse(LdapsPortBox.Text.Trim(), out int lp) ? lp : 636,
            BaseDn = BaseDnBox.Text.Trim(),
            NetBiosDomain = NetBiosDomainBox.Text.Trim(),
            DnsDomainName = DnsDomainBox.Text.Trim(),
            ExtraPrivilegedGroups = ExtraPrivilegedGroupsBox.Text.Trim(),
            BootstrapAdminUser = BootstrapAdminBox.Text.Trim(),
            InstallWindowsService = InstallServiceCheck.IsChecked == true,
            ServiceAccount = ServiceAccountBox.Text.Trim(),
            ProvisionGmsa = ProvisionGmsaCheck.IsChecked == true,
            AllowLabKdsRootKeyInit = AllowLabKdsInitCheck.IsChecked == true,
            ConfigureFirewall = ConfigureFirewallCheck.IsChecked == true,
            DeploySysvolAdmx = DeploySysvolCheck.IsChecked == true,
            SysvolPolicyDefinitionsPath = SysvolTargetBox.Text.Trim(),
            CreateDomainGpo = CreateGpoCheck.IsChecked == true,
            GpoName = GpoNameBox.Text.Trim(),
            CreateAdSecurityGroups = CreateAdGroupsCheck.IsChecked == true,
            StageEndpointMsi = StageMsiCheck.IsChecked == true,
            MsiStagingDirectory = MsiStagingDirBox.Text.Trim(),
            DryRun = DryRunCheck.IsChecked == true
        };
    }

    private void PopulateReviewSummary()
    {
        var opt = BuildOptions();
        var sb = new StringBuilder();
        sb.AppendLine($"Auth Server URL   : https://{opt.ListenFqdn}:{opt.Port}");
        sb.AppendLine($"Install Directory : {opt.InstallDirectory}");
        sb.AppendLine($"AD Integration    : {opt.AdMode} ({opt.DomainControllerFqdn}:{opt.LdapsPort}, {opt.NetBiosDomain} / {opt.BaseDn})");
        if (!string.IsNullOrWhiteSpace(opt.ExtraPrivilegedGroups))
            sb.AppendLine($"Extra Tier-0 Grps : {opt.ExtraPrivilegedGroups}");
        sb.AppendLine($"TLS Certificate   : {(string.IsNullOrWhiteSpace(opt.TlsCertThumbprint) ? (opt.CreateLabSelfSignedCert ? "Generate Lab ECDSA P-256" : "MISSING") : opt.TlsCertThumbprint)}");
        sb.AppendLine($"Admin Allowlist   : {(string.IsNullOrWhiteSpace(opt.AdminAllowedCidrs) ? "Unrestricted (set DomainGate:AdminAllowedCidrs for production)" : opt.AdminAllowedCidrs)}");
        sb.AppendLine($"Database          : {opt.DatabaseProvider}{(string.IsNullOrWhiteSpace(opt.DatabaseConnectionString) ? "" : " (" + SetupWizardHelpers.MaskSecrets(opt.DatabaseConnectionString) + ")")}");
        sb.AppendLine($"HA Cluster Key    : {(string.IsNullOrWhiteSpace(opt.HaMasterKeyBase64) ? "Single-node auto-generated DPAPI (data\\master.key.dpapi)" : "Supplied 32-byte key -> DPAPI sealed in data\\master.key.dpapi")}");
        sb.AppendLine($"Windows Service   : {(opt.InstallWindowsService ? $"{opt.ServiceName} ({opt.ServiceAccount})" : "Skipped")}");
        sb.AppendLine($"Firewall (Domain) : {(opt.ConfigureFirewall ? $"Allow TCP {opt.Port} (Domain profile only)" : "Skipped")}");
        sb.AppendLine($"SYSVOL ADMX/ADML  : {(opt.DeploySysvolAdmx ? opt.SysvolPolicyDefinitionsPath : "Skipped")}");
        sb.AppendLine($"Unlinked GPO      : {(opt.CreateDomainGpo ? opt.GpoName : "Skipped")}");
        sb.AppendLine($"AD Security Groups: {(opt.CreateAdSecurityGroups ? $"{opt.MfaUsersGroupName}, {opt.BreakGlassGroupName}" : "Skipped")}");
        ReviewSummaryText.Text = sb.ToString().TrimEnd();
    }

    private void BackBtn_Click(object sender, RoutedEventArgs e) => NavigateToStep(_currentStep - 1);

    private void NextBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_currentStep == 5)
        {
            Close();
            return;
        }
        var errors = SetupWizardHelpers.ValidateStep(_currentStep, BuildOptions());
        if (errors.Count > 0)
        {
            MessageBox.Show(this, string.Join(Environment.NewLine + "• ", new[] { "Please fix the following before continuing:" }.Concat(errors)),
                "Validation error", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        NavigateToStep(_currentStep + 1);
    }

    private void RescanBtn_Click(object sender, RoutedEventArgs e) => LoadEnvironment();

    private void RestartAdminBtn_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exe))
            {
                Process.Start(new ProcessStartInfo { FileName = exe, UseShellExecute = true, Verb = "runas" });
                Close();
            }
        }
        catch { }
    }

    private void AdModeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (LdapsPortBox is null) return;
        string mode = (AdModeCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Ldaps";
        if (mode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase))
            LdapsPortBox.Text = "389";
        else if (mode.Equals("Ldaps", StringComparison.OrdinalIgnoreCase))
            LdapsPortBox.Text = "636";
    }

    private async void TestLdapsBtn_Click(object sender, RoutedEventArgs e)
    {
        string adMode = (AdModeCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Ldaps";
        if (adMode.Equals("Local", StringComparison.OrdinalIgnoreCase))
        {
            LdapsStatusText.Text = "Local mode selected (non-domain dev/test only; no AD connection needed).";
            LdapsStatusText.Foreground = (Brush)FindResource("TextSecondary");
            return;
        }

        TestLdapsBtn.IsEnabled = false;
        LdapsStatusText.Text = adMode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase)
            ? "Testing encrypted LDAP Kerberos (Signing+Sealing) connection..."
            : "Testing LDAPS TLS connection...";
        LdapsStatusText.Foreground = (Brush)FindResource("TextSecondary");

        int defaultPort = adMode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase) ? 389 : 636;
        int port = int.TryParse(LdapsPortBox.Text.Trim(), out int p) ? p : defaultPort;
        var res = await _ldapsTester.TestConnectionAsync(DcFqdnBox.Text.Trim(), port, BaseDnBox.Text.Trim(), adMode);

        LdapsStatusText.Text = res.Message;
        LdapsStatusText.Foreground = (Brush)FindResource(res.Succeeded ? "OkText" : "ErrText");
        TestLdapsBtn.IsEnabled = true;
    }

    private void DbProviderCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DbConnStrBox is null) return;
        string provider = (DbProviderCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Sqlite";
        bool isSqlite = provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase);
        DbConnStrBox.IsEnabled = !isSqlite;
        if (provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(DbConnStrBox.Text))
        {
            DbConnStrBox.Text = SetupWizardHelpers.DefaultSqlServerConnectionString(ListenFqdnBox?.Text ?? "localhost");
        }
        UpdateDbPasswordWarning();
    }

    private void DbConnStrBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateDbPasswordWarning();

    private void UpdateDbPasswordWarning()
    {
        if (DbPasswordWarnText is null || DbConnStrBox is null) return;
        DbPasswordWarnText.Visibility = SetupWizardHelpers.HasPlaintextDbPassword(DbConnStrBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void GenHaKeyBtn_Click(object sender, RoutedEventArgs e)
    {
        string generated = SetupOrchestrator.GenerateHaMasterKeyBase64();
        HaKeyPasswordBox.Password = generated;
        HaKeyPlainBox.Text = generated;
    }

    private void CopyHaKeyBtn_Click(object sender, RoutedEventArgs e)
    {
        string key = (RevealHaKeyCheck.IsChecked == true ? HaKeyPlainBox.Text : HaKeyPasswordBox.Password).Trim();
        if (!string.IsNullOrWhiteSpace(key))
        {
            Clipboard.SetText(key);
        }
    }

    private void RevealHaKeyCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (HaKeyPasswordBox is null || HaKeyPlainBox is null) return;
        bool reveal = RevealHaKeyCheck.IsChecked == true;
        if (reveal)
        {
            HaKeyPlainBox.Text = HaKeyPasswordBox.Password;
            HaKeyPasswordBox.Visibility = Visibility.Collapsed;
            HaKeyPlainBox.Visibility = Visibility.Visible;
        }
        else
        {
            HaKeyPasswordBox.Password = HaKeyPlainBox.Text;
            HaKeyPlainBox.Clear();
            HaKeyPlainBox.Visibility = Visibility.Collapsed;
            HaKeyPasswordBox.Visibility = Visibility.Visible;
        }
    }

    private void ExportAnswerFileBtn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export sanitized DomainGate answer file (no secrets)",
            Filter = "JSON files (*.json)|*.json",
            FileName = "domaingate-answers.json"
        };
        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, SetupWizardHelpers.ExportSanitizedAnswerFileJson(BuildOptions()));
            MessageBox.Show(this, $"Exported sanitized answer file to:\n{dlg.FileName}\n\nSecrets (HA master key, DB passwords) were excluded. Run headless on peer nodes with:\nDomainGate.SetupWizard.exe --answers \"{dlg.FileName}\" --silent --ha-key-file <path>",
                "Answer file exported", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void CopyLogBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ExecutionLogBox.Text))
            Clipboard.SetText(ExecutionLogBox.Text);
    }

    private void OpenLogFolderBtn_Click(object sender, RoutedEventArgs e)
    {
        string dir = SetupWizardHelpers.GetSetupLogDirectory();
        Directory.CreateDirectory(dir);
        Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
    }

    private void CancelInstallBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_installCts is not null && !_installCts.IsCancellationRequested)
        {
            CancelInstallBtn.IsEnabled = false;
            ExecutionLogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] [CANCEL] Cancellation requested — rolling back...{Environment.NewLine}");
            _installCts.Cancel();
        }
    }

    private void CopyBootstrapPwBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(_oneTimeBootstrapPassword))
            Clipboard.SetText(_oneTimeBootstrapPassword);
    }

    private async void RunInstallBtn_Click(object sender, RoutedEventArgs e)
    {
        var opt = BuildOptions();
        if (!opt.DryRun && !_discovery.IsElevatedAdmin)
        {
            MessageBox.Show(this, "Live installation requires Administrator privileges. Enable Dry-Run mode to preview or click Restart as Administrator.", "Elevation required", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string? aclWarning = null;
        string logDir = SetupWizardHelpers.EnsureHardenedSetupLogDirectory(w => aclWarning = w);
        _currentLogPath = Path.Combine(logDir, $"setup-{DateTime.UtcNow:yyyyMMdd-HHmmss}.log");
        if (!string.IsNullOrWhiteSpace(aclWarning))
        {
            string warnLine = $"[{DateTime.Now:HH:mm:ss}] [WARN] {aclWarning}";
            ExecutionLogBox.AppendText(warnLine + Environment.NewLine);
            try { File.AppendAllText(_currentLogPath, warnLine + Environment.NewLine); } catch { }
        }

        RunInstallBtn.IsEnabled = false;
        CancelInstallBtn.IsEnabled = true;
        BackBtn.IsEnabled = false;
        ExecutionLogBox.Clear();
        InstallProgress.Value = 0;

        _installCts?.Dispose();
        _installCts = new CancellationTokenSource();

        try
        {
            var orchestrator = SetupOrchestrator.CreateDefault(_certInspector);
            var progress = new Progress<SetupProgressEvent>(ev =>
            {
                InstallProgress.Maximum = ev.TotalSteps;
                InstallProgress.Value = ev.StepIndex;
                string safeMsg = SetupWizardHelpers.MaskSecrets(ev.Message, opt.HaMasterKeyBase64);
                string line = $"[{DateTime.Now:HH:mm:ss}] [{ev.Status.ToUpperInvariant()}] ({ev.StepIndex}/{ev.TotalSteps}) {ev.StepName}: {safeMsg}";
                ExecutionLogBox.AppendText(line + Environment.NewLine);
                ExecutionLogBox.ScrollToEnd();
                try { File.AppendAllText(_currentLogPath, line + Environment.NewLine); } catch { }
            });

            _lastSummary = await orchestrator.ExecuteAsync(opt, progress, _installCts.Token);

            if (_lastSummary.AllSucceeded)
            {
                CompleteTitle.Text = _lastSummary.WasDryRun ? "Dry-Run preview complete" : "Installation complete";
                CompleteSubtitle.Text = _lastSummary.WasDryRun
                    ? "No changes were written to this host. Uncheck Dry-Run mode on Step 5 to execute live deployment."
                    : "DomainGate Auth Server and Active Directory artifacts were provisioned successfully.";
                CompleteConsoleUrl.Text = _lastSummary.AdminConsoleUrl;

                // D1: If a plaintext initial-admin-password.txt was generated during a live install,
                // display it ONCE with a Copy button and remove the plaintext file from disk.
                _oneTimeBootstrapPassword = null;
                CopyBootstrapPwBtn.Visibility = Visibility.Collapsed;
                if (!_lastSummary.WasDryRun && !string.IsNullOrWhiteSpace(_lastSummary.InitialPasswordFilePath) && File.Exists(_lastSummary.InitialPasswordFilePath))
                {
                    try
                    {
                        string content = File.ReadAllText(_lastSummary.InitialPasswordFilePath);
                        var pwLine = content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                            .FirstOrDefault(l => l.StartsWith("InitialPassword:", StringComparison.OrdinalIgnoreCase));
                        if (pwLine is not null)
                        {
                            _oneTimeBootstrapPassword = pwLine["InitialPassword:".Length..].Trim();
                            File.Delete(_lastSummary.InitialPasswordFilePath);
                            CompletePasswordPath.Text = $"Shown once (file deleted from disk): {_oneTimeBootstrapPassword} — You will be required to change it after first MFA login.";
                            CopyBootstrapPwBtn.Visibility = Visibility.Visible;
                        }
                        else
                        {
                            CompletePasswordPath.Text = _lastSummary.InitialPasswordFilePath;
                        }
                    }
                    catch
                    {
                        CompletePasswordPath.Text = _lastSummary.InitialPasswordFilePath;
                    }
                }
                else
                {
                    CompletePasswordPath.Text = _lastSummary.InitialPasswordFilePath;
                }

                NavigateToStep(5);
            }
            else
            {
                var failedStep = _lastSummary.StepResults.FirstOrDefault(s => !s.Succeeded && !s.Skipped);
                string stepDesc = failedStep is not null
                    ? $"{failedStep.StepName}: {SetupWizardHelpers.MaskSecrets(failedStep.Message, opt.HaMasterKeyBase64)}"
                    : "One or more installation steps failed.";
                bool rollbackRan = _lastSummary.StepResults.Any(s => s.Warnings.Any(w => w.Contains("Rollback", StringComparison.OrdinalIgnoreCase)));
                string rollbackInfo = rollbackRan
                    ? "Rollback was executed (review warnings in the execution log)."
                    : "Check the execution log for rollback and recovery details.";
                MessageBox.Show(
                    this,
                    $"Installation did not complete.\n\nFailed step:\n{stepDesc}\n\n{rollbackInfo}\n\nSaved log:\n{_currentLogPath}",
                    "Installation failed",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            string line = $"[{DateTime.Now:HH:mm:ss}] [CANCELLED] Installation cancelled by operator.";
            ExecutionLogBox.AppendText(line + Environment.NewLine);
            try { File.AppendAllText(_currentLogPath, line + Environment.NewLine); } catch { }
        }
        catch (Exception ex)
        {
            string safeErr = SetupWizardHelpers.MaskSecrets(ex.Message, opt.HaMasterKeyBase64);
            string line = $"[{DateTime.Now:HH:mm:ss}] [ERROR] Unexpected failure: {safeErr}";
            ExecutionLogBox.AppendText(line + Environment.NewLine);
            try { File.AppendAllText(_currentLogPath, line + Environment.NewLine); } catch { }
            MessageBox.Show(this, $"Installation encountered an unexpected error:\n{safeErr}\n\nLog saved to:\n{_currentLogPath}",
                "Installation failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            RunInstallBtn.IsEnabled = true;
            CancelInstallBtn.IsEnabled = false;
            BackBtn.IsEnabled = true;
            _installCts?.Dispose();
            _installCts = null;
        }
    }

    private void OpenConsoleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_lastSummary is null) return;
        if (Uri.TryCreate(_lastSummary.AdminConsoleUrl, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps)
        {
            Process.Start(new ProcessStartInfo { FileName = uri.AbsoluteUri, UseShellExecute = true });
        }
    }
}
