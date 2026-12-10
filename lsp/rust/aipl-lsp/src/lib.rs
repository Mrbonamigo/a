use aipl_syntax::{SyntaxDiagnostic, Token, TokenKind, parse};
use serde_json::{Value, json};

pub const EDITOR_PROTOCOL_VERSION: &str = "aipc.editor.v2";
pub const TOKEN_TYPES: [&str; 8] = [
    "keyword",
    "string",
    "number",
    "comment",
    "operator",
    "namespace",
    "type",
    "property",
];
const KEYWORDS: [&str; 19] = [
    "module",
    "import",
    "constitution",
    "charter",
    "policy",
    "exception",
    "claim",
    "assurance",
    "scenario",
    "decision",
    "attestation",
    "rule",
    "effect",
    "target",
    "when",
    "require",
    "permit",
    "forbid",
    "defer",
];

#[derive(Debug, Clone)]
struct Document {
    uri: String,
    text: String,
}

#[derive(Debug, Clone)]
pub struct LspSession {
    locale: String,
    documents: Vec<Document>,
}

impl LspSession {
    pub fn new(locale: &str) -> Self {
        Self {
            locale: if locale == "pt-BR" { "pt-BR" } else { "en-US" }.into(),
            documents: Vec::new(),
        }
    }

    pub fn handle_json(&mut self, source: &str) -> Vec<String> {
        let request: Value = match serde_json::from_str(source) {
            Ok(value) => value,
            Err(error) => {
                return vec![json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":error.to_string()}}).to_string()];
            }
        };
        let method = request["method"].as_str().unwrap_or_default();
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => vec![response(
                id,
                json!({
                    "capabilities": {
                        "textDocumentSync": 1,
                        "hoverProvider": true,
                        "completionProvider": {"triggerCharacters": [".", "@"]},
                        "documentFormattingProvider": true,
                        "semanticTokensProvider": {
                            "legend": {"tokenTypes": TOKEN_TYPES, "tokenModifiers": []},
                            "full": true
                        }
                    },
                    "serverInfo": {"name":"aipl-lsp","version":env!("CARGO_PKG_VERSION"),"protocol":EDITOR_PROTOCOL_VERSION}
                }),
            )],
            "shutdown" => vec![response(id, Value::Null)],
            "textDocument/didOpen" => {
                let uri = request["params"]["textDocument"]["uri"]
                    .as_str()
                    .unwrap_or("untitled:aipl")
                    .to_owned();
                let text = request["params"]["textDocument"]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                self.upsert(uri.clone(), text.clone());
                vec![publish_diagnostics(&uri, &parse(&text, &self.locale).diagnostics)]
            }
            "textDocument/didChange" => {
                let uri = request["params"]["textDocument"]["uri"]
                    .as_str()
                    .unwrap_or("untitled:aipl")
                    .to_owned();
                let text = request["params"]["contentChanges"]
                    .as_array()
                    .and_then(|changes| changes.last())
                    .and_then(|change| change["text"].as_str())
                    .unwrap_or_default()
                    .to_owned();
                self.upsert(uri.clone(), text.clone());
                vec![publish_diagnostics(&uri, &parse(&text, &self.locale).diagnostics)]
            }
            "textDocument/completion" => vec![response(id, completion_items(&self.locale))],
            "textDocument/hover" => vec![response(
                id,
                json!({"contents":{"kind":"markdown","value": if self.locale == "pt-BR" { "**AIPL 2** — boundary tipado de governance." } else { "**AIPL 2** — typed governance boundary." }}}),
            )],
            "textDocument/semanticTokens/full" => {
                let uri = request["params"]["textDocument"]["uri"].as_str().unwrap_or_default();
                let text = self.document(uri).unwrap_or_default();
                vec![response(id, json!({"data": semantic_data(&parse(text, &self.locale).tokens)}))]
            }
            "textDocument/formatting" => {
                let uri = request["params"]["textDocument"]["uri"].as_str().unwrap_or_default();
                let text = self.document(uri).unwrap_or_default();
                let formatted = format_document(text);
                let (line, character) = end_position(text);
                vec![response(id, json!([{"range":{"start":{"line":0,"character":0},"end":{"line":line,"character":character}},"newText":formatted}]))]
            }
            _ if request.get("id").is_some() => vec![json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}}).to_string()],
            _ => vec![],
        }
    }

    fn upsert(&mut self, uri: String, text: String) {
        if let Some(document) = self.documents.iter_mut().find(|item| item.uri == uri) {
            document.text = text;
        } else {
            self.documents.push(Document { uri, text });
        }
    }

    fn document(&self, uri: &str) -> Option<&str> {
        self.documents
            .iter()
            .find(|item| item.uri == uri)
            .map(|item| item.text.as_str())
    }
}

fn response(id: Value, result: Value) -> String {
    json!({"jsonrpc":"2.0","id":id,"result":result}).to_string()
}

fn publish_diagnostics(uri: &str, diagnostics: &[SyntaxDiagnostic]) -> String {
    let items: Vec<_> = diagnostics
        .iter()
        .map(|item| {
            json!({
                "range": {
                    "start": {"line":item.range.start.line.saturating_sub(1),"character":item.range.start.column.saturating_sub(1)},
                    "end": {"line":item.range.end.line.saturating_sub(1),"character":item.range.end.column.saturating_sub(1)}
                },
                "severity": 1,
                "code": item.code,
                "source": "aipl",
                "message": item.message
            })
        })
        .collect();
    json!({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":uri,"diagnostics":items}}).to_string()
}

fn completion_items(locale: &str) -> Value {
    let detail = if locale == "pt-BR" {
        "Keyword AIPL 2; technical English preservado."
    } else {
        "AIPL 2 keyword."
    };
    Value::Array(
        KEYWORDS
            .iter()
            .map(|keyword| json!({"label":keyword,"kind":14,"detail":detail,"insertText":keyword}))
            .collect(),
    )
}

fn semantic_data(tokens: &[Token]) -> Vec<u32> {
    let mut absolute = Vec::new();
    for token in tokens {
        let Some(token_type) = token_type(token) else {
            continue;
        };
        for (segment_index, segment) in token.lexeme.lines().enumerate() {
            if segment.is_empty() {
                continue;
            }
            let line = token.range.start.line.saturating_sub(1) as u32 + segment_index as u32;
            let character = if segment_index == 0 {
                token.range.start.column.saturating_sub(1) as u32
            } else {
                0
            };
            absolute.push((line, character, segment.chars().count() as u32, token_type));
        }
    }
    let mut data = Vec::new();
    let mut previous_line = 0;
    let mut previous_character = 0;
    for (line, character, length, token_type) in absolute {
        let delta_line = line - previous_line;
        let delta_character = if delta_line == 0 {
            character - previous_character
        } else {
            character
        };
        data.extend([delta_line, delta_character, length, token_type, 0]);
        previous_line = line;
        previous_character = character;
    }
    data
}

fn token_type(token: &Token) -> Option<u32> {
    match token.kind {
        TokenKind::String => Some(1),
        TokenKind::Number => Some(2),
        TokenKind::LineComment | TokenKind::DocComment | TokenKind::BlockComment => Some(3),
        TokenKind::Equals | TokenKind::At => Some(4),
        TokenKind::Identifier if KEYWORDS.contains(&token.lexeme.as_str()) => Some(0),
        TokenKind::Identifier => Some(7),
        _ => None,
    }
}

fn format_document(source: &str) -> String {
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let final_newline = source.ends_with('\n');
    let formatted = source
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join(newline);
    if final_newline {
        formatted + newline
    } else {
        formatted
    }
}

fn end_position(source: &str) -> (usize, usize) {
    let mut lines = source.lines();
    let mut count: usize = 0;
    let mut last = "";
    for line in &mut lines {
        last = line;
        count += 1;
    }
    (count.saturating_sub(1), last.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    const URI: &str = "file:///standalone-policy.aipl";
    const SOURCE: &str = include_str!("../../../../examples/v2/e07/standalone-policy.aipl");

    fn request(id: i32, method: &str, params: Value) -> String {
        json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string()
    }

    fn open(session: &mut LspSession, text: &str) -> Value {
        let message = json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":URI,"languageId":"aipl","version":1,"text":text}}}).to_string();
        serde_json::from_str(&session.handle_json(&message)[0]).unwrap()
    }

    #[test]
    fn initialize_exposes_required_public_capabilities() {
        let mut session = LspSession::new("en-US");
        let value: Value =
            serde_json::from_str(&session.handle_json(&request(1, "initialize", json!({})))[0])
                .unwrap();
        let capabilities = &value["result"]["capabilities"];
        assert_eq!(capabilities["documentFormattingProvider"], true);
        assert_eq!(
            capabilities["semanticTokensProvider"]["legend"]["tokenTypes"]
                .as_array()
                .unwrap()
                .len(),
            TOKEN_TYPES.len()
        );
        assert!(capabilities["completionProvider"].is_object());
    }

    #[test]
    fn did_open_publishes_localized_stable_diagnostics() {
        let mut pt = LspSession::new("pt-BR");
        let mut en = LspSession::new("en-US");
        let pt_value = open(&mut pt, "policy broken {");
        let en_value = open(&mut en, "policy broken {");
        assert_eq!(
            pt_value["params"]["diagnostics"][0]["code"],
            en_value["params"]["diagnostics"][0]["code"]
        );
        assert_ne!(
            pt_value["params"]["diagnostics"][0]["message"],
            en_value["params"]["diagnostics"][0]["message"]
        );
    }

    #[test]
    fn completion_labels_are_stable_and_details_bilingual() {
        let mut pt = LspSession::new("pt-BR");
        let mut en = LspSession::new("en-US");
        let pt_value: Value = serde_json::from_str(
            &pt.handle_json(&request(2, "textDocument/completion", json!({})))[0],
        )
        .unwrap();
        let en_value: Value = serde_json::from_str(
            &en.handle_json(&request(2, "textDocument/completion", json!({})))[0],
        )
        .unwrap();
        assert_eq!(
            pt_value["result"][0]["label"],
            en_value["result"][0]["label"]
        );
        assert_ne!(
            pt_value["result"][0]["detail"],
            en_value["result"][0]["detail"]
        );
        assert_eq!(pt_value["result"].as_array().unwrap().len(), KEYWORDS.len());
    }

    #[test]
    fn semantic_tokens_and_formatting_use_open_document() {
        let mut session = LspSession::new("en-US");
        open(&mut session, SOURCE);
        let tokens: Value = serde_json::from_str(
            &session.handle_json(&request(
                3,
                "textDocument/semanticTokens/full",
                json!({"textDocument":{"uri":URI}}),
            ))[0],
        )
        .unwrap();
        assert!(!tokens["result"]["data"].as_array().unwrap().is_empty());
        let formatting: Value = serde_json::from_str(
            &session.handle_json(&request(
                4,
                "textDocument/formatting",
                json!({"textDocument":{"uri":URI}}),
            ))[0],
        )
        .unwrap();
        assert_eq!(formatting["result"][0]["newText"], SOURCE);
    }
}
