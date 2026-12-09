use aipc_localization::message;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenKind {
    Identifier,
    Number,
    String,
    Whitespace,
    Newline,
    LineComment,
    DocComment,
    BlockComment,
    LeftBrace,
    RightBrace,
    LeftParen,
    RightParen,
    LeftBracket,
    RightBracket,
    Comma,
    Equals,
    Dot,
    Colon,
    Semicolon,
    At,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Position {
    pub offset: usize,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceRange {
    pub start: Position,
    pub end: Position,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Token {
    pub kind: TokenKind,
    pub lexeme: String,
    pub range: SourceRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyntaxDiagnostic {
    pub code: String,
    pub message: String,
    pub range: SourceRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CstNodeKind {
    Document,
    BraceGroup,
    ParenthesisGroup,
    BracketGroup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CstNode {
    pub kind: CstNodeKind,
    pub range: SourceRange,
    pub first_token: usize,
    pub last_token: usize,
    pub parent: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntaxTree {
    pub tokens: Vec<Token>,
    pub nodes: Vec<CstNode>,
    pub diagnostics: Vec<SyntaxDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatterPrimitives {
    pub line_ending: String,
    pub indent_unit: String,
}

impl FormatterPrimitives {
    pub fn detect(source: &str, indent_width: usize) -> Self {
        Self {
            line_ending: if source.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            }
            .to_owned(),
            indent_unit: " ".repeat(indent_width),
        }
    }

    pub fn indentation(&self, depth: usize) -> String {
        self.indent_unit.repeat(depth)
    }
}

impl SyntaxTree {
    pub fn print_lossless(&self) -> String {
        self.tokens
            .iter()
            .map(|token| token.lexeme.as_str())
            .collect()
    }

    pub fn is_well_formed(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

pub fn parse(source: &str, locale: &str) -> SyntaxTree {
    let (tokens, mut diagnostics) = lex(source, locale);
    let nodes = build_groups(&tokens, locale, &mut diagnostics);
    SyntaxTree {
        tokens,
        nodes,
        diagnostics,
    }
}

fn lex(source: &str, locale: &str) -> (Vec<Token>, Vec<SyntaxDiagnostic>) {
    let mut cursor = Cursor::new(source);
    let mut tokens = Vec::new();
    let mut diagnostics = Vec::new();
    while cursor.peek().is_some() {
        let start = cursor.position();
        let ch = cursor.peek().expect("checked above");
        let kind = if matches!(ch, ' ' | '\t') {
            cursor.take_while(|value| matches!(value, ' ' | '\t'));
            TokenKind::Whitespace
        } else if matches!(ch, '\r' | '\n') {
            if ch == '\r' {
                cursor.advance();
                if cursor.peek() == Some('\n') {
                    cursor.advance();
                }
            } else {
                cursor.advance();
            }
            TokenKind::Newline
        } else if ch == '#' {
            cursor.take_while(|value| !matches!(value, '\r' | '\n'));
            TokenKind::LineComment
        } else if ch == '/' && cursor.peek_n(1) == Some('/') {
            let doc = cursor.peek_n(2) == Some('/');
            cursor.take_while(|value| !matches!(value, '\r' | '\n'));
            if doc {
                TokenKind::DocComment
            } else {
                TokenKind::LineComment
            }
        } else if ch == '/' && cursor.peek_n(1) == Some('*') {
            let doc = cursor.peek_n(2) == Some('*');
            cursor.advance();
            cursor.advance();
            let mut terminated = false;
            while cursor.peek().is_some() {
                if cursor.peek() == Some('*') && cursor.peek_n(1) == Some('/') {
                    cursor.advance();
                    cursor.advance();
                    terminated = true;
                    break;
                }
                cursor.advance();
            }
            if !terminated {
                diagnostics.push(diagnostic(
                    locale,
                    "AIPL-SYNTAX-1003",
                    &[],
                    SourceRange {
                        start,
                        end: cursor.position(),
                    },
                ));
            }
            if doc {
                TokenKind::DocComment
            } else {
                TokenKind::BlockComment
            }
        } else if ch == '"' {
            cursor.advance();
            let mut terminated = false;
            while let Some(value) = cursor.peek() {
                if value == '\\' {
                    cursor.advance();
                    if cursor.peek().is_some() {
                        cursor.advance();
                    }
                    continue;
                }
                if value == '"' {
                    cursor.advance();
                    terminated = true;
                    break;
                }
                if matches!(value, '\r' | '\n') {
                    break;
                }
                cursor.advance();
            }
            if !terminated {
                diagnostics.push(diagnostic(
                    locale,
                    "AIPL-SYNTAX-1002",
                    &[],
                    SourceRange {
                        start,
                        end: cursor.position(),
                    },
                ));
            }
            TokenKind::String
        } else if is_identifier_start(ch) {
            cursor.take_while(is_identifier_part);
            TokenKind::Identifier
        } else if ch.is_ascii_digit() {
            cursor.take_while(|value| value.is_ascii_digit());
            if cursor.peek() == Some('.')
                && cursor.peek_n(1).is_some_and(|value| value.is_ascii_digit())
            {
                cursor.advance();
                cursor.take_while(|value| value.is_ascii_digit());
            }
            TokenKind::Number
        } else if let Some(kind) = punctuation(ch) {
            cursor.advance();
            kind
        } else {
            cursor.advance();
            let value = &source[start.offset..cursor.position().offset];
            diagnostics.push(diagnostic(
                locale,
                "AIPL-SYNTAX-1001",
                &[("value", value)],
                SourceRange {
                    start,
                    end: cursor.position(),
                },
            ));
            TokenKind::Unknown
        };
        let end = cursor.position();
        tokens.push(Token {
            kind,
            lexeme: source[start.offset..end.offset].to_owned(),
            range: SourceRange { start, end },
        });
    }
    (tokens, diagnostics)
}

fn build_groups(
    tokens: &[Token],
    locale: &str,
    diagnostics: &mut Vec<SyntaxDiagnostic>,
) -> Vec<CstNode> {
    let origin = Position {
        offset: 0,
        line: 1,
        column: 1,
    };
    let end = tokens.last().map_or(origin, |token| token.range.end);
    let mut nodes = vec![CstNode {
        kind: CstNodeKind::Document,
        range: SourceRange { start: origin, end },
        first_token: 0,
        last_token: tokens.len().saturating_sub(1),
        parent: None,
    }];
    let mut stack: Vec<(TokenKind, usize, usize)> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if matches!(
            token.kind,
            TokenKind::LeftBrace | TokenKind::LeftParen | TokenKind::LeftBracket
        ) {
            let node_kind = group_kind(token.kind);
            let node_index = nodes.len();
            nodes.push(CstNode {
                kind: node_kind,
                range: SourceRange {
                    start: token.range.start,
                    end: token.range.end,
                },
                first_token: index,
                last_token: index,
                parent: stack.last().map(|item| item.1).or(Some(0)),
            });
            stack.push((token.kind, node_index, index));
        } else if matches!(
            token.kind,
            TokenKind::RightBrace | TokenKind::RightParen | TokenKind::RightBracket
        ) {
            let Some((opening, node_index, _)) = stack.pop() else {
                diagnostics.push(diagnostic(
                    locale,
                    "AIPL-SYNTAX-1004",
                    &[("value", token.lexeme.as_str())],
                    token.range,
                ));
                continue;
            };
            let expected = closing_for(opening);
            if token.kind != expected {
                let expected_text = punctuation_text(expected);
                diagnostics.push(diagnostic(
                    locale,
                    "AIPL-SYNTAX-1005",
                    &[
                        ("expected", expected_text),
                        ("found", token.lexeme.as_str()),
                    ],
                    token.range,
                ));
            }
            nodes[node_index].range.end = token.range.end;
            nodes[node_index].last_token = index;
        }
    }
    for (opening, node_index, token_index) in stack {
        diagnostics.push(diagnostic(
            locale,
            "AIPL-SYNTAX-1006",
            &[("value", punctuation_text(opening))],
            tokens[token_index].range,
        ));
        nodes[node_index].range.end = end;
        nodes[node_index].last_token = tokens.len().saturating_sub(1);
    }
    nodes
}

fn diagnostic(
    locale: &str,
    code: &str,
    arguments: &[(&str, &str)],
    range: SourceRange,
) -> SyntaxDiagnostic {
    SyntaxDiagnostic {
        code: code.to_owned(),
        message: message(locale, "compiler", code, arguments),
        range,
    }
}

fn group_kind(kind: TokenKind) -> CstNodeKind {
    match kind {
        TokenKind::LeftBrace => CstNodeKind::BraceGroup,
        TokenKind::LeftParen => CstNodeKind::ParenthesisGroup,
        _ => CstNodeKind::BracketGroup,
    }
}

fn closing_for(kind: TokenKind) -> TokenKind {
    match kind {
        TokenKind::LeftBrace => TokenKind::RightBrace,
        TokenKind::LeftParen => TokenKind::RightParen,
        _ => TokenKind::RightBracket,
    }
}

fn punctuation_text(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::LeftBrace => "{",
        TokenKind::RightBrace => "}",
        TokenKind::LeftParen => "(",
        TokenKind::RightParen => ")",
        TokenKind::LeftBracket => "[",
        TokenKind::RightBracket => "]",
        _ => "?",
    }
}

fn punctuation(ch: char) -> Option<TokenKind> {
    Some(match ch {
        '{' => TokenKind::LeftBrace,
        '}' => TokenKind::RightBrace,
        '(' => TokenKind::LeftParen,
        ')' => TokenKind::RightParen,
        '[' => TokenKind::LeftBracket,
        ']' => TokenKind::RightBracket,
        ',' => TokenKind::Comma,
        '=' => TokenKind::Equals,
        '.' => TokenKind::Dot,
        ':' => TokenKind::Colon,
        ';' => TokenKind::Semicolon,
        '@' => TokenKind::At,
        _ => return None,
    })
}

fn is_identifier_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}
fn is_identifier_part(ch: char) -> bool {
    is_identifier_start(ch) || ch.is_ascii_digit() || ch == '-'
}

struct Cursor<'a> {
    source: &'a str,
    offset: usize,
    line: usize,
    column: usize,
}
impl<'a> Cursor<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            offset: 0,
            line: 1,
            column: 1,
        }
    }
    fn position(&self) -> Position {
        Position {
            offset: self.offset,
            line: self.line,
            column: self.column,
        }
    }
    fn peek(&self) -> Option<char> {
        self.source.get(self.offset..)?.chars().next()
    }
    fn peek_n(&self, index: usize) -> Option<char> {
        self.source.get(self.offset..)?.chars().nth(index)
    }
    fn advance(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.offset += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(ch)
    }
    fn take_while(&mut self, predicate: impl Fn(char) -> bool) {
        while self.peek().is_some_and(&predicate) {
            self.advance();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_v1_corpus_byte_for_byte() {
        for source in [
            include_str!("../../../../examples/support-pii.aipl"),
            include_str!("../../../../examples/finance-transfer-v2.aipl"),
            include_str!("../../../../examples/language-cookbook/support-pii-standard.aipl"),
        ] {
            let tree = parse(source, "en-US");
            assert_eq!(tree.print_lossless().as_bytes(), source.as_bytes());
            assert!(tree.is_well_formed(), "{:?}", tree.diagnostics);
        }
    }

    #[test]
    fn preserves_docs_imports_modules_comments_and_unicode_ranges() {
        let source = "/// Política pública\nmodule governança.core;\nimport evidence.claims;\npolicy invoice { effect = permit } # keep\n";
        let tree = parse(source, "pt-BR");
        assert!(tree.is_well_formed());
        assert_eq!(tree.print_lossless(), source);
        assert!(
            tree.tokens
                .iter()
                .any(|token| token.kind == TokenKind::DocComment)
        );
        let module = tree
            .tokens
            .iter()
            .find(|token| token.lexeme == "module")
            .unwrap();
        assert_eq!(module.range.start.line, 2);
        assert_eq!(module.range.start.offset, "/// Política pública\n".len());
    }

    #[test]
    fn malformed_input_recovers_with_stable_localized_diagnostics() {
        let source = "policy broken { effect = \"permit\n] @";
        let pt = parse(source, "pt-BR");
        let en = parse(source, "en-US");
        assert_eq!(pt.print_lossless(), source);
        assert_eq!(
            pt.diagnostics
                .iter()
                .map(|item| item.code.as_str())
                .collect::<Vec<_>>(),
            en.diagnostics
                .iter()
                .map(|item| item.code.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            pt.diagnostics
                .iter()
                .any(|item| item.code == "AIPL-SYNTAX-1002"
                    && item.message.contains("não finalizado"))
        );
        assert!(
            en.diagnostics.iter().any(
                |item| item.code == "AIPL-SYNTAX-1002" && item.message.contains("Unterminated")
            )
        );
        assert_eq!(pt.diagnostics.len(), 2);
    }

    #[test]
    fn formatter_primitives_preserve_line_ending_policy() {
        let primitives = FormatterPrimitives::detect("policy x {\r\n}\r\n", 2);
        assert_eq!(primitives.line_ending, "\r\n");
        assert_eq!(primitives.indentation(3), "      ");
    }
}
