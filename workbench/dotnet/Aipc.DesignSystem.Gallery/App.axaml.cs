using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media.Imaging;
using Avalonia.Threading;

namespace Aipc.DesignSystem.Gallery;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var window = new GalleryWindow();
            desktop.MainWindow = window;
            var capturePath = Environment.GetEnvironmentVariable("AIPC_GALLERY_CAPTURE");
            if (!string.IsNullOrWhiteSpace(capturePath))
            {
                window.Opened += async (_, _) =>
                {
                    await Task.Delay(500);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pixelSize = PixelSize.FromSize(window.ClientSize, window.RenderScaling);
                        using var bitmap = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
                        bitmap.Render(window);
                        Directory.CreateDirectory(Path.GetDirectoryName(capturePath)!);
                        bitmap.Save(capturePath, PngBitmapEncoderOptions.Default);
                    });
                    desktop.Shutdown();
                };
            }
        }
        base.OnFrameworkInitializationCompleted();
    }
}
