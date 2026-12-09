use serde::{Deserialize, Serialize};

pub const COMPILE_PROTOCOL_VERSION: &str = "aipc.compile.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompileRequest {
    pub schema_version: String,
    pub request_id: String,
    pub locale: String,
    pub source_name: String,
    pub source: String,
}

impl CompileRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != COMPILE_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(
                self.schema_version.clone(),
            ));
        }
        if self.request_id.trim().is_empty() {
            return Err(ProtocolError::MissingField("requestId"));
        }
        if !matches!(self.locale.as_str(), "pt-BR" | "en-US") {
            return Err(ProtocolError::UnsupportedLocale(self.locale.clone()));
        }
        if self.source_name.trim().is_empty() {
            return Err(ProtocolError::MissingField("sourceName"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompileResult {
    pub schema_version: String,
    pub request_id: String,
    pub ok: bool,
    pub source_name: String,
    pub source_fingerprint: String,
    pub policies: Vec<CompiledPolicy>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompiledPolicy {
    pub id: String,
    pub effect: String,
    pub source_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    UnsupportedVersion(String),
    UnsupportedLocale(String),
    MissingField(&'static str),
}

impl ProtocolError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion(_) => "AIPC-PROTO-0001",
            Self::UnsupportedLocale(_) => "AIPC-PROTO-0002",
            Self::MissingField(_) => "AIPC-PROTO-0003",
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Self::UnsupportedVersion(value) | Self::UnsupportedLocale(value) => value,
            Self::MissingField(value) => value,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rejects_unknown_protocol_version() {
        let request = CompileRequest {
            schema_version: "aipc.compile.v9".into(),
            request_id: "r-1".into(),
            locale: "en-US".into(),
            source_name: "sample.aipl".into(),
            source: "policy sample { effect permit }".into(),
        };

        assert_eq!(
            request.validate(),
            Err(ProtocolError::UnsupportedVersion("aipc.compile.v9".into()))
        );
    }

    #[test]
    fn request_accepts_both_required_locales() {
        for locale in ["pt-BR", "en-US"] {
            let request = CompileRequest {
                schema_version: COMPILE_PROTOCOL_VERSION.into(),
                request_id: "r-1".into(),
                locale: locale.into(),
                source_name: "sample.aipl".into(),
                source: "policy sample { effect permit }".into(),
            };
            assert_eq!(request.validate(), Ok(()));
        }
    }
}
