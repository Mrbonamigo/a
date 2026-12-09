using Aipc.Localization;

namespace Aipc.Workbench.App;

public sealed class LocalizationService
{
    private readonly LocalizationCatalog _catalog = new();

    public string Locale => _catalog.Locale;

    public void SetLocale(string locale) => _catalog.SetLocale(locale);

    public string this[string key] => _catalog.Get("workbench", key);
}
