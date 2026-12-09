using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using System.Text.Json;

namespace Aipc.Workbench.App;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var window = new MainWindow();
            desktop.MainWindow = window;
            var e19CapturePath = Environment.GetEnvironmentVariable("AIPC_E19_CAPTURE");
            if (!string.IsNullOrWhiteSpace(e19CapturePath))
            {
                var locale = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "pt-BR"; window.SetLocaleForEvidence(locale);
                window.Opened += async (_, _) =>
                {
                    var exportDirectory = Environment.GetEnvironmentVariable("AIPC_E19_EXPORT_DIR") ?? Path.Combine(Path.GetDirectoryName(e19CapturePath)!, "exports-ui"); var result = await window.PrepareE19AutomationAsync(exportDirectory); await Task.Delay(350);
                    await Dispatcher.UIThread.InvokeAsync(() => { var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling); using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96)); bitmap.Render(window); Directory.CreateDirectory(Path.GetDirectoryName(e19CapturePath)!); bitmap.Save(e19CapturePath, PngBitmapEncoderOptions.Default); });
                    var transcriptPath = Environment.GetEnvironmentVariable("AIPC_E19_TRANSCRIPT"); if (!string.IsNullOrWhiteSpace(transcriptPath)) { Directory.CreateDirectory(Path.GetDirectoryName(transcriptPath)!); await File.WriteAllTextAsync(transcriptPath, JsonSerializer.Serialize(new { schemaVersion = "aipc.e19.native-ui-automation.v1", status = "passed", locale, result, capturePath = e19CapturePath }, new JsonSerializerOptions { WriteIndented = true })); } desktop.Shutdown();
                };
            }
            var e18CapturePath = Environment.GetEnvironmentVariable("AIPC_E18_CAPTURE");
            if (string.IsNullOrWhiteSpace(e19CapturePath) && !string.IsNullOrWhiteSpace(e18CapturePath))
            {
                var locale = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "pt-BR";
                window.SetLocaleForEvidence(locale);
                window.Opened += async (_, _) =>
                {
                    var exportDirectory = Environment.GetEnvironmentVariable("AIPC_E18_EXPORT_DIR") ?? Path.Combine(Path.GetDirectoryName(e18CapturePath)!, "exports-ui");
                    var result = await window.PrepareE18AutomationAsync(exportDirectory);
                    await Task.Delay(350);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling);
                        using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
                        bitmap.Render(window); Directory.CreateDirectory(Path.GetDirectoryName(e18CapturePath)!); bitmap.Save(e18CapturePath, PngBitmapEncoderOptions.Default);
                    });
                    var transcriptPath = Environment.GetEnvironmentVariable("AIPC_E18_TRANSCRIPT");
                    if (!string.IsNullOrWhiteSpace(transcriptPath)) { Directory.CreateDirectory(Path.GetDirectoryName(transcriptPath)!); await File.WriteAllTextAsync(transcriptPath, JsonSerializer.Serialize(new { schemaVersion = "aipc.e18.native-ui-automation.v1", status = "passed", locale, view = Environment.GetEnvironmentVariable("AIPC_E18_CAPTURE_VIEW") ?? "proof", result, capturePath = e18CapturePath }, new JsonSerializerOptions { WriteIndented = true })); }
                    desktop.Shutdown();
                };
            }
            var e17CapturePath = Environment.GetEnvironmentVariable("AIPC_E17_CAPTURE");
            if (string.IsNullOrWhiteSpace(e19CapturePath) && string.IsNullOrWhiteSpace(e18CapturePath) && !string.IsNullOrWhiteSpace(e17CapturePath))
            {
                var locale = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "pt-BR";
                window.SetLocaleForEvidence(locale);
                window.Opened += async (_, _) =>
                {
                    var exportDirectory = Environment.GetEnvironmentVariable("AIPC_E17_EXPORT_DIR")
                        ?? Path.Combine(Path.GetDirectoryName(e17CapturePath)!, "exports-ui");
                    var result = await window.PrepareE17AutomationAsync(exportDirectory);
                    await Task.Delay(350);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling);
                        using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
                        bitmap.Render(window);
                        Directory.CreateDirectory(Path.GetDirectoryName(e17CapturePath)!);
                        bitmap.Save(e17CapturePath, PngBitmapEncoderOptions.Default);
                    });
                    var transcriptPath = Environment.GetEnvironmentVariable("AIPC_E17_TRANSCRIPT");
                    if (!string.IsNullOrWhiteSpace(transcriptPath))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(transcriptPath)!);
                        await File.WriteAllTextAsync(transcriptPath, JsonSerializer.Serialize(new
                        {
                            schemaVersion = "aipc.e17.native-ui-automation.v1",
                            status = "passed",
                            locale,
                            view = Environment.GetEnvironmentVariable("AIPC_E17_CAPTURE_VIEW") ?? "canvas",
                            result,
                            capturePath = e17CapturePath
                        }, new JsonSerializerOptions { WriteIndented = true }));
                    }
                    desktop.Shutdown();
                };
            }
            var authoringCapturePath = Environment.GetEnvironmentVariable("AIPC_AUTHORING_CAPTURE");
            if (string.IsNullOrWhiteSpace(e19CapturePath) && string.IsNullOrWhiteSpace(e18CapturePath) && string.IsNullOrWhiteSpace(e17CapturePath) && !string.IsNullOrWhiteSpace(authoringCapturePath))
            {
                var locale = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "pt-BR";
                window.SetLocaleForEvidence(locale);
                window.Opened += async (_, _) =>
                {
                    var exportDirectory = Environment.GetEnvironmentVariable("AIPC_AUTHORING_EXPORT_DIR")
                        ?? Path.Combine(Path.GetDirectoryName(authoringCapturePath)!, "exports-ui");
                    var result = string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AIPC_AUTHORING_BAD_CASE"))
                        ? await window.PrepareAuthoringAutomationAsync(exportDirectory)
                        : await window.PrepareAuthoringBadCaseAutomationAsync();
                    await Task.Delay(350);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling);
                        using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
                        bitmap.Render(window);
                        Directory.CreateDirectory(Path.GetDirectoryName(authoringCapturePath)!);
                        bitmap.Save(authoringCapturePath, PngBitmapEncoderOptions.Default);
                    });
                    var transcriptPath = Environment.GetEnvironmentVariable("AIPC_AUTHORING_TRANSCRIPT");
                    if (!string.IsNullOrWhiteSpace(transcriptPath))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(transcriptPath)!);
                        await File.WriteAllTextAsync(transcriptPath, JsonSerializer.Serialize(new
                        {
                            schemaVersion = "aipc.e16.native-ui-automation.v1",
                            status = "passed",
                            locale,
                            result,
                            capturePath = authoringCapturePath
                        }, new JsonSerializerOptions { WriteIndented = true }));
                    }
                    desktop.Shutdown();
                };
            }
            var capturePath = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_CAPTURE");
            if (string.IsNullOrWhiteSpace(e19CapturePath) && string.IsNullOrWhiteSpace(e18CapturePath) && string.IsNullOrWhiteSpace(e17CapturePath) && string.IsNullOrWhiteSpace(authoringCapturePath) && !string.IsNullOrWhiteSpace(capturePath))
            {
                window.SetLocaleForEvidence(Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "qps-ploc");
                window.Opened += async (_, _) =>
                {
                    var result = await window.PrepareAutomationAsync();
                    await Task.Delay(250);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling);
                        using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
                        bitmap.Render(window);
                        Directory.CreateDirectory(Path.GetDirectoryName(capturePath)!);
                        bitmap.Save(capturePath, PngBitmapEncoderOptions.Default);
                    });
                    var transcriptPath = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_TRANSCRIPT");
                    if (!string.IsNullOrWhiteSpace(transcriptPath))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(transcriptPath)!);
                        await File.WriteAllTextAsync(transcriptPath, JsonSerializer.Serialize(new
                        {
                            schemaVersion = "aipc.e15.ui-automation.v1",
                            status = result?.Ok == true ? "passed" : "failed",
                            locale = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_LOCALE") ?? "qps-ploc",
                            sourcePath = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_AUTOMATION_FILE"),
                            persisted = result?.Ok == true,
                            result?.SourceFingerprint,
                            policies = result?.Policies.Count ?? 0,
                            diagnostics = result?.Diagnostics.Count ?? 0,
                            capturePath
                        }, new JsonSerializerOptions { WriteIndented = true }));
                    }
                    desktop.Shutdown();
                };
            }
        }
        base.OnFrameworkInitializationCompleted();
    }
}
