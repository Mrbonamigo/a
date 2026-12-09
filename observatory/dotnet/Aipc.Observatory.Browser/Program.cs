using Avalonia;
using Avalonia.Browser;
using Aipc.Observatory.Browser;
await AppBuilder.Configure<App>().UseBrowser().StartBrowserAppAsync("out");
