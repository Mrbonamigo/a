use std::collections::HashMap;
use std::sync::OnceLock;

const PT_COMPILER: &str = include_str!("../../../../localization/resources/pt-BR/compiler.json");
const EN_COMPILER: &str = include_str!("../../../../localization/resources/en-US/compiler.json");
const PT_CLI: &str = include_str!("../../../../localization/resources/pt-BR/cli.json");
const EN_CLI: &str = include_str!("../../../../localization/resources/en-US/cli.json");

fn catalog(locale: &str, product: &str) -> &'static HashMap<String, String> {
    static PT_COMPILER_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    static EN_COMPILER_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    static PT_CLI_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    static EN_CLI_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    let is_pt = locale == "pt-BR";
    match (is_pt, product) {
        (true, "compiler") => PT_COMPILER_MAP.get_or_init(|| parse(PT_COMPILER)),
        (true, "cli") => PT_CLI_MAP.get_or_init(|| parse(PT_CLI)),
        (false, "cli") => EN_CLI_MAP.get_or_init(|| parse(EN_CLI)),
        _ => EN_COMPILER_MAP.get_or_init(|| parse(EN_COMPILER)),
    }
}

fn parse(json: &str) -> HashMap<String, String> {
    serde_json::from_str(json).expect("embedded localization resource must be valid JSON")
}

pub fn message(locale: &str, product: &str, key: &str, arguments: &[(&str, &str)]) -> String {
    let template = catalog(locale, product)
        .get(key)
        .or_else(|| catalog("en-US", product).get(key))
        .cloned()
        .unwrap_or_else(|| key.to_owned());
    arguments
        .iter()
        .fold(template, |value, (name, replacement)| {
            value.replace(&format!("{{{name}}}"), replacement)
        })
}

pub fn plural(locale: &str, product: &str, key: &str, count: usize) -> String {
    let template = message(locale, product, key, &[]);
    let marker = if count == 1 { "one {" } else { "other {" };
    if let Some(start) = template.find(marker) {
        let body = &template[start + marker.len()..];
        if let Some(end) = body.find('}') {
            return body[..end].replace('#', &count.to_string());
        }
    }
    template.replace("{count}", &count.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_pt_en_and_fallback_messages() {
        assert!(message("pt-BR", "compiler", "AIPL-E1004", &[]).contains("exige effect"));
        assert!(message("en-US", "compiler", "AIPL-E1004", &[]).contains("requires effect"));
        assert!(message("fr-FR", "compiler", "AIPL-E1004", &[]).contains("requires effect"));
    }

    #[test]
    fn formats_arguments_and_plurals() {
        assert_eq!(
            message("en-US", "compiler", "AIPL-E1005", &[("value", "allow")]),
            "Unsupported effect: allow."
        );
        assert_eq!(
            plural("pt-BR", "compiler", "policy.count", 1),
            "1 policy compilada"
        );
        assert_eq!(
            plural("en-US", "compiler", "policy.count", 2),
            "2 policies compiled"
        );
    }
}
