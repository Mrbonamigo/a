//! Canonical JSON (RFC 8785, JSON Canonicalization Scheme).
//!
//! Every hash or signature over JSON in AIPC goes through this function, so the bytes do not
//! depend on serde_json features (`preserve_order` would silently reorder keys), on the field
//! order of a Rust struct, or on the language that computes them. The TypeScript client
//! reproduces it in `packages/node-client/src/canonical.ts`; both run the same vectors.
//!
//! Rules: object keys sorted by UTF-16 code units, no whitespace, strings escaped as
//! ECMAScript `JSON.stringify` does, numbers written as ECMAScript writes a double. Integers
//! beyond 2^53 therefore lose precision exactly as they do in a JavaScript verifier.

use serde_json::Value;

/// Canonical text of `value`.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

/// `sha256:<hex>` over the canonical text of `value`.
pub fn canonical_sha256(value: &Value) -> String {
    format!(
        "sha256:{}",
        crate::sha256_digest(canonical_json(value).as_bytes())
    )
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            // serde_json without `arbitrary_precision` always yields an f64 view.
            write_number(number.as_f64().unwrap_or(f64::NAN), out)
        }
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(Vec<u16>, &String, &Value)> = map
                .iter()
                .map(|(key, value)| (key.encode_utf16().collect(), key, value))
                .collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            out.push('{');
            for (index, (_, key, value)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(value, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript Number::toString for a finite double (ECMA-262, 6.1.6.1.20).
fn write_number(value: f64, out: &mut String) {
    if !value.is_finite() {
        // JSON cannot carry these; serde_json never produces them from parsed input.
        out.push_str("null");
        return;
    }
    if value == 0.0 {
        out.push('0');
        return;
    }
    if value < 0.0 {
        out.push('-');
    }
    // `{:e}` is the shortest representation that round-trips, as ECMAScript requires.
    let formatted = format!("{:e}", value.abs());
    let (mantissa, exponent) = formatted.split_once('e').expect("LowerExp has an exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;
    // value = 0.d1d2..dk × 10^n
    let n = exponent.parse::<i32>().expect("LowerExp exponent") + 1;
    if k <= n && n <= 21 {
        out.push_str(digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if n - 1 >= 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Shared with `tests/canonical-vectors.json`, which the TypeScript side also runs.
    #[test]
    fn matches_the_shared_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../../tests/canonical-vectors.json")).unwrap();
        for vector in vectors["vectors"].as_array().unwrap() {
            let input: Value = serde_json::from_str(vector["input"].as_str().unwrap()).unwrap();
            assert_eq!(
                canonical_json(&input),
                vector["canonical"].as_str().unwrap(),
                "vector {}",
                vector["name"]
            );
        }
    }

    #[test]
    fn numbers_follow_ecmascript() {
        let cases = [
            (json!(0), "0"),
            (json!(-0.0), "0"),
            (json!(1.0), "1"),
            (json!(12.5), "12.5"),
            (json!(1e21), "1e+21"),
            (json!(1e20), "100000000000000000000"),
            (json!(1e-7), "1e-7"),
            (json!(0.000001), "0.000001"),
            (json!(0.1 + 0.2), "0.30000000000000004"),
            (json!(-1.5e-10), "-1.5e-10"),
            (json!(123456789012345678u64), "123456789012345680"),
            (json!(9007199254740993u64), "9007199254740992"),
        ];
        for (value, expected) in cases {
            assert_eq!(canonical_json(&value), expected);
        }
    }

    #[test]
    fn keys_sort_by_utf16_code_units() {
        // U+FF61 sorts before U+1F600 in UTF-8 byte order but after it in UTF-16.
        let value = json!({"\u{ff61}": 1, "\u{1f600}": 2, "a": 3});
        assert_eq!(
            canonical_json(&value),
            "{\"a\":3,\"\u{1f600}\":2,\"\u{ff61}\":1}"
        );
    }
}
