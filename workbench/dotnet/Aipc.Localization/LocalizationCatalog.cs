using System.Globalization;
using System.Text.RegularExpressions;

namespace Aipc.Localization;

public sealed partial class LocalizationCatalog
{
    public const string DefaultLocale = "en-US";
    public string Locale { get; private set; } = "pt-BR";

    public void SetLocale(string locale) =>
        Locale = GeneratedResources.Catalog.ContainsKey(locale) ? locale : DefaultLocale;

    public string Get(string product, string key, IReadOnlyDictionary<string, object?>? arguments = null)
    {
        var fullKey = $"{product}.{key}";
        var resources = GeneratedResources.Catalog[Locale];
        if (!resources.TryGetValue(fullKey, out var value) &&
            !GeneratedResources.Catalog[DefaultLocale].TryGetValue(fullKey, out value))
        {
            return fullKey;
        }

        if (arguments is null)
        {
            return value;
        }

        if (arguments.TryGetValue("count", out var countValue) && Convert.ToInt32(countValue, CultureInfo.InvariantCulture) is var count)
        {
            value = IcuPlural().Replace(value, match =>
            {
                var selected = count == 1 ? match.Groups[1].Value : match.Groups[2].Value;
                return selected.Replace("#", count.ToString(CultureInfoFor(Locale)), StringComparison.Ordinal);
            });
        }
        foreach (var (name, replacement) in arguments)
        {
            value = value.Replace($"{{{name}}}", Convert.ToString(replacement, CultureInfoFor(Locale)), StringComparison.Ordinal);
        }
        return value;
    }

    public string FormatDate(DateTime value) => value.ToString("d", CultureInfoFor(Locale));
    public string FormatCurrency(decimal value, string currency = "USD") =>
        string.Equals(currency, "BRL", StringComparison.OrdinalIgnoreCase)
            ? value.ToString("C", CultureInfo.GetCultureInfo("pt-BR"))
            : value.ToString("C", CultureInfo.GetCultureInfo("en-US"));
    public string FormatList(IEnumerable<string> values) => string.Join(Locale == "pt-BR" ? "; " : ", ", values);

    private static CultureInfo CultureInfoFor(string locale) =>
        locale == "pt-BR" ? CultureInfo.GetCultureInfo("pt-BR") : CultureInfo.GetCultureInfo("en-US");

    [GeneratedRegex(@"\{count,\s*plural,\s*one\s*\{([^{}]*)\}\s*other\s*\{([^{}]*)\}\}")]
    private static partial Regex IcuPlural();
}
