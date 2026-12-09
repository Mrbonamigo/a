//! AIPL 3 front end.
//!
//! One lexer, one recursive-descent parser, one lowering into the canonical `GovernanceIr`.
//! A file opts in with the pragma `aipl 3;` as its first statement. The normative description
//! lives in `docs/language/aipl-3.md`; the summary below is the grammar this parser accepts.
//!
//! ```text
//! file        := "aipl" "3" ";" module? item*
//! module      := "module" dotted ("version" STRING)? ";"
//! item        := constitution | charter | policy | scenario | tool | data
//! tool        := "tool" IDENT "{" ("actions" patterns ";" | "risk" STRING ";" | "owner" STRING ";")* "}"
//! data        := "data" IDENT "{" ("resources" patterns ";" | "classification" STRING ";"
//!              | "owner" STRING ";")* "}"
//! constitution:= "constitution" IDENT "{" ("authority" STRING ";" | rule)* "}"
//! charter     := "charter" IDENT "{" charter_stmt* "}"
//! charter_stmt:= "principal" STRING ";" | "purpose" STRING ";"
//!              | ("permit" | "forbid") patterns ";" | "attribute" IDENT "=" literal ";"
//! policy      := "policy" IDENT ("version" STRING)? "{" ("default" "forbid" ";" | rule)* "}"
//! rule        := "rule" IDENT "{" rule_body "}" | rule_body
//! rule_body   := effect patterns ("on" patterns)? ("when" expr)? ("require" req ("," req)*)?
//!                ("because" STRING)? ";"
//! effect      := "permit" | "forbid" | "defer" | "quarantine"
//! req         := "approval" "(" STRING ("," STRING)* ")" | "audit" "(" STRING ")"
//!              | "evidence" "(" STRING ")" | "max_risk" "(" STRING ")"
//! expr        := and ("or" and)* ;  and := unary ("and" unary)*
//! unary       := "not" unary | "(" expr ")" | value op value
//! op          := "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "contains" | "like"
//! value       := STRING | NUMBER | "true" | "false" | reference | "[" (value ("," value)*)? "]"
//! scenario    := "scenario" IDENT "{" scenario_stmt* "}"
//! scenario_stmt := ("policy" | "charter") IDENT ";" | ("principal"|"action"|"resource") STRING ";"
//!              | ("context" | "payload" | "resource_attributes") record ";"?
//!              | "expect" effect ("approval" "(" STRING ("," STRING)* ")")? ";"
//! ```

use std::collections::{BTreeMap, BTreeSet};

use aipl_ir::{Declaration, GOVERNANCE_IR_VERSION, GovernanceIr};
use aipl_types::pattern::pattern_covers;
use aipl_types::{
    AuthorityRef, Charter, ComparisonOperator, ConditionExpression, Constitution,
    DATA_CLASSIFICATIONS, DataClass, Effect, Policy, PolicyRule, RISK_LEVELS, Requirement,
    RuleTarget, SourceMap, SourcePosition, ValueExpression,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AIPL3_PRAGMA: &str = "aipl 3;";

/// A compile error with a stable code and a 1-based source position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Aipl3Diagnostic {
    pub code: String,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

impl std::fmt::Display for Aipl3Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: {} {}",
            self.line, self.column, self.code, self.message
        )
    }
}

/// An in-language test case. Scenarios are not part of the semantic hash: they describe
/// expected behaviour and are executed against the real decision engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioCase {
    pub id: String,
    pub policy_id: String,
    pub charter_id: Option<String>,
    pub principal_id: String,
    pub action: String,
    pub resource: String,
    pub context: Value,
    pub payload: Value,
    pub resource_attributes: Value,
    pub expected_effect: String,
    pub expected_approval_roles: Option<Vec<String>>,
    pub line: usize,
}

/// Charter as authored in AIPL 3: a ceiling of capabilities, not a grant. It is issued and
/// signed out of band; the decision engine enforces it from the signed envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharterSpec {
    pub id: String,
    pub principal_id: String,
    pub purpose: Option<String>,
    pub capabilities: Vec<String>,
    pub prohibitions: Vec<String>,
    pub attributes: BTreeMap<String, Value>,
}

/// A declared tool: the actions it exposes and how dangerous they are. Once a module
/// declares tools, enabling rules and Charter capabilities may only name declared actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolSpec {
    pub id: String,
    pub actions: Vec<String>,
    pub risk: String,
    pub owner: Option<String>,
    pub line: usize,
}

/// A declared data set: the resources it covers and their classification. The
/// classification is authoritative at decision time for every resource it matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSpec {
    pub id: String,
    pub resources: Vec<String>,
    pub classification: String,
    pub owner: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledModule {
    pub ir: GovernanceIr,
    pub charters: Vec<CharterSpec>,
    pub scenarios: Vec<ScenarioCase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<DataSpec>,
}

/// True when the first statement of `source` is the AIPL 3 pragma.
pub fn is_aipl3(source: &str) -> bool {
    let mut lexer = Lexer::new(source);
    matches!(
        (lexer.next_token(), lexer.next_token(), lexer.next_token()),
        (
            Ok(Tok { kind: K::Ident(ref a), .. }),
            Ok(Tok { kind: K::Number(ref n), .. }),
            Ok(Tok { kind: K::Semi, .. })
        ) if a == "aipl" && n == "3"
    )
}

pub fn compile_module(
    source_name: &str,
    source: &str,
) -> Result<CompiledModule, Vec<Aipl3Diagnostic>> {
    let tokens = Lexer::new(source).tokenize().map_err(|error| vec![error])?;
    let mut parser = Parser {
        tokens,
        index: 0,
        source_id: source_name.replace('\\', "/"),
        diagnostics: Vec::new(),
    };
    let ast = parser.file();
    if !parser.diagnostics.is_empty() {
        return Err(parser.diagnostics);
    }
    let ast = ast.map_err(|error| vec![error])?;
    lower(ast, &parser.source_id)
}

// ---------------------------------------------------------------- lexer

#[derive(Debug, Clone, PartialEq)]
enum K {
    Ident(String),
    Str(String),
    Number(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    Assign,
    Op(ComparisonOperator),
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
struct Tok {
    kind: K,
    line: usize,
    column: usize,
    offset: usize,
    end: usize,
}

struct Lexer<'a> {
    chars: Vec<(usize, char)>,
    source: &'a str,
    index: usize,
    line: usize,
    column: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        Self {
            chars: source.char_indices().collect(),
            source,
            index: 0,
            line: 1,
            column: 1,
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.index + ahead).map(|(_, c)| *c)
    }

    fn offset(&self) -> usize {
        self.chars
            .get(self.index)
            .map_or(self.source.len(), |(offset, _)| *offset)
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek(0)?;
        self.index += 1;
        if c == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(c)
    }

    fn error(&self, code: &str, message: impl Into<String>) -> Aipl3Diagnostic {
        Aipl3Diagnostic {
            code: code.into(),
            message: message.into(),
            line: self.line,
            column: self.column,
        }
    }

    fn tokenize(mut self) -> Result<Vec<Tok>, Aipl3Diagnostic> {
        let mut tokens = Vec::new();
        loop {
            let token = self.next_token()?;
            let eof = token.kind == K::Eof;
            tokens.push(token);
            if eof {
                return Ok(tokens);
            }
        }
    }

    fn next_token(&mut self) -> Result<Tok, Aipl3Diagnostic> {
        loop {
            match self.peek(0) {
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                Some('#') => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.bump();
                    }
                }
                Some('/') if self.peek(1) == Some('/') => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.bump();
                    }
                }
                Some('/') if self.peek(1) == Some('*') => {
                    self.bump();
                    self.bump();
                    loop {
                        match self.peek(0) {
                            None => {
                                return Err(
                                    self.error("AIPL3-LEX-COMMENT", "unterminated block comment")
                                );
                            }
                            Some('*') if self.peek(1) == Some('/') => {
                                self.bump();
                                self.bump();
                                break;
                            }
                            _ => {
                                self.bump();
                            }
                        }
                    }
                }
                _ => break,
            }
        }
        let (line, column, offset) = (self.line, self.column, self.offset());
        let make = |kind: K, lexer: &Self| Tok {
            kind,
            line,
            column,
            offset,
            end: lexer.offset(),
        };
        let Some(c) = self.bump() else {
            return Ok(make(K::Eof, self));
        };
        let kind = match c {
            '{' => K::LBrace,
            '}' => K::RBrace,
            '(' => K::LParen,
            ')' => K::RParen,
            '[' => K::LBracket,
            ']' => K::RBracket,
            ',' => K::Comma,
            ';' => K::Semi,
            '.' => K::Dot,
            '=' if self.peek(0) == Some('=') => {
                self.bump();
                K::Op(ComparisonOperator::Eq)
            }
            '=' => K::Assign,
            '!' if self.peek(0) == Some('=') => {
                self.bump();
                K::Op(ComparisonOperator::Neq)
            }
            '<' if self.peek(0) == Some('=') => {
                self.bump();
                K::Op(ComparisonOperator::Lte)
            }
            '<' => K::Op(ComparisonOperator::Lt),
            '>' if self.peek(0) == Some('=') => {
                self.bump();
                K::Op(ComparisonOperator::Gte)
            }
            '>' => K::Op(ComparisonOperator::Gt),
            '"' => {
                let mut value = String::new();
                loop {
                    match self.bump() {
                        None | Some('\n') => {
                            return Err(Aipl3Diagnostic {
                                code: "AIPL3-LEX-STRING".into(),
                                message: "unterminated string literal".into(),
                                line,
                                column,
                            });
                        }
                        Some('"') => break,
                        Some('\\') => match self.bump() {
                            Some('"') => value.push('"'),
                            Some('\\') => value.push('\\'),
                            Some('n') => value.push('\n'),
                            Some('t') => value.push('\t'),
                            other => {
                                return Err(self.error(
                                    "AIPL3-LEX-ESCAPE",
                                    format!("unsupported escape \\{}", other.unwrap_or(' ')),
                                ));
                            }
                        },
                        Some(other) => value.push(other),
                    }
                }
                K::Str(value)
            }
            c if c.is_ascii_digit()
                || (c == '-' && self.peek(0).is_some_and(|d| d.is_ascii_digit())) =>
            {
                let mut value = String::from(c);
                while self.peek(0).is_some_and(|d| d.is_ascii_digit() || d == '_') {
                    let d = self.bump().expect("peeked");
                    if d != '_' {
                        value.push(d);
                    }
                }
                if self.peek(0) == Some('.') && self.peek(1).is_some_and(|d| d.is_ascii_digit()) {
                    value.push(self.bump().expect("peeked"));
                    while self.peek(0).is_some_and(|d| d.is_ascii_digit()) {
                        value.push(self.bump().expect("peeked"));
                    }
                }
                K::Number(value)
            }
            c if c.is_alphabetic() || c == '_' => {
                let mut value = String::from(c);
                while self
                    .peek(0)
                    .is_some_and(|d| d.is_alphanumeric() || d == '_' || d == '-')
                {
                    value.push(self.bump().expect("peeked"));
                }
                K::Ident(value)
            }
            other => {
                return Err(Aipl3Diagnostic {
                    code: "AIPL3-LEX-CHAR".into(),
                    message: format!("unexpected character {other:?}"),
                    line,
                    column,
                });
            }
        };
        Ok(make(kind, self))
    }
}

// ---------------------------------------------------------------- AST

#[derive(Debug)]
struct FileAst {
    module: Option<(String, Option<String>)>,
    constitutions: Vec<ConstitutionAst>,
    charters: Vec<CharterAst>,
    policies: Vec<PolicyAst>,
    scenarios: Vec<ScenarioCase>,
    tools: Vec<ToolSpec>,
    data: Vec<DataSpec>,
}

#[derive(Debug)]
struct ConstitutionAst {
    id: String,
    authority: Option<String>,
    rules: Vec<RuleAst>,
    span: SourceMap,
}

#[derive(Debug)]
struct CharterAst {
    spec: CharterSpec,
    span: SourceMap,
}

#[derive(Debug)]
struct PolicyAst {
    id: String,
    version: Option<String>,
    rules: Vec<RuleAst>,
    span: SourceMap,
}

#[derive(Debug, Clone)]
enum Req {
    Approval(Vec<String>),
    Audit(String),
    Evidence(String),
    MaxRisk(String),
}

#[derive(Debug, Clone)]
struct RuleAst {
    id: String,
    effect: Effect,
    actions: Vec<String>,
    resources: Vec<String>,
    condition: Option<ConditionExpression>,
    requirements: Vec<Req>,
    reason: Option<String>,
    span: SourceMap,
    line: usize,
    column: usize,
}

// ---------------------------------------------------------------- parser

struct Parser {
    tokens: Vec<Tok>,
    index: usize,
    source_id: String,
    diagnostics: Vec<Aipl3Diagnostic>,
}

type PResult<T> = Result<T, Aipl3Diagnostic>;

const MAX_EXPRESSION_DEPTH: usize = 48;

impl Parser {
    fn peek(&self) -> &Tok {
        &self.tokens[self.index.min(self.tokens.len() - 1)]
    }

    fn advance(&mut self) -> Tok {
        let token = self.peek().clone();
        if token.kind != K::Eof {
            self.index += 1;
        }
        token
    }

    fn error_at(&self, token: &Tok, code: &str, message: impl Into<String>) -> Aipl3Diagnostic {
        Aipl3Diagnostic {
            code: code.into(),
            message: message.into(),
            line: token.line,
            column: token.column,
        }
    }

    fn expected(&self, what: &str) -> Aipl3Diagnostic {
        let token = self.peek();
        self.error_at(
            token,
            "AIPL3-PARSE-EXPECTED",
            format!("expected {what}, found {}", describe(&token.kind)),
        )
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(&self.peek().kind, K::Ident(value) if value == word)
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.is_word(word) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn expect_word(&mut self, word: &str) -> PResult<Tok> {
        if self.is_word(word) {
            Ok(self.advance())
        } else {
            Err(self.expected(&format!("`{word}`")))
        }
    }

    fn expect(&mut self, kind: K, what: &str) -> PResult<Tok> {
        if self.peek().kind == kind {
            Ok(self.advance())
        } else {
            Err(self.expected(what))
        }
    }

    fn ident(&mut self) -> PResult<String> {
        match &self.peek().kind {
            K::Ident(value) => {
                let value = value.clone();
                self.index += 1;
                Ok(value)
            }
            _ => Err(self.expected("an identifier")),
        }
    }

    fn string(&mut self) -> PResult<String> {
        match &self.peek().kind {
            K::Str(value) => {
                let value = value.clone();
                self.index += 1;
                Ok(value)
            }
            _ => Err(self.expected("a string literal")),
        }
    }

    fn span(&self, start: &Tok) -> SourceMap {
        let end = &self.tokens[self.index.saturating_sub(1)];
        SourceMap {
            source_id: self.source_id.clone(),
            start: SourcePosition {
                offset: start.offset,
                line: start.line,
                column: start.column,
            },
            end: SourcePosition {
                offset: end.end,
                line: end.line,
                column: end.column + (end.end - end.offset),
            },
        }
    }

    /// Skips to the end of the current statement or block so that one error does not hide
    /// the next ones.
    fn recover(&mut self) {
        let mut depth = 0usize;
        loop {
            match self.peek().kind {
                K::Eof => return,
                K::LBrace => depth += 1,
                K::RBrace if depth == 0 => return,
                K::RBrace => {
                    depth -= 1;
                    if depth == 0 {
                        self.index += 1;
                        return;
                    }
                }
                K::Semi if depth == 0 => {
                    self.index += 1;
                    return;
                }
                _ => {}
            }
            self.index += 1;
        }
    }

    fn file(&mut self) -> PResult<FileAst> {
        self.expect_word("aipl")?;
        let version = self.advance();
        if version.kind != K::Number("3".into()) {
            return Err(self.error_at(
                &version,
                "AIPL3-PRAGMA",
                "this front end accepts `aipl 3;` only",
            ));
        }
        self.expect(K::Semi, "`;` after the language pragma")?;
        let mut file = FileAst {
            module: None,
            constitutions: Vec::new(),
            charters: Vec::new(),
            policies: Vec::new(),
            scenarios: Vec::new(),
            tools: Vec::new(),
            data: Vec::new(),
        };
        if self.eat_word("module") {
            let mut name = self.ident()?;
            while self.peek().kind == K::Dot {
                self.index += 1;
                name.push('.');
                name.push_str(&self.ident()?);
            }
            let version = if self.eat_word("version") {
                Some(self.string()?)
            } else {
                None
            };
            self.expect(K::Semi, "`;` after the module declaration")?;
            file.module = Some((name, version));
        }
        while self.peek().kind != K::Eof {
            let start = self.peek().clone();
            let result = match &start.kind {
                K::Ident(word) if word == "constitution" => {
                    self.constitution().map(|c| file.constitutions.push(c))
                }
                K::Ident(word) if word == "charter" => {
                    self.charter().map(|c| file.charters.push(c))
                }
                K::Ident(word) if word == "policy" => self.policy().map(|p| file.policies.push(p)),
                K::Ident(word) if word == "scenario" => {
                    self.scenario().map(|s| file.scenarios.push(s))
                }
                K::Ident(word) if word == "tool" => self.tool().map(|t| file.tools.push(t)),
                K::Ident(word) if word == "data" => self.data().map(|d| file.data.push(d)),
                _ => Err(self
                    .expected("`constitution`, `charter`, `policy`, `scenario`, `tool` or `data`")),
            };
            if let Err(error) = result {
                self.diagnostics.push(error);
                if self.index == start_index(&self.tokens, &start) {
                    self.index += 1;
                }
                self.recover();
                if self.peek().kind == K::RBrace {
                    self.index += 1;
                }
            }
        }
        Ok(file)
    }

    fn block_items<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> PResult<Option<T>>,
    ) -> PResult<Vec<T>> {
        self.expect(K::LBrace, "`{`")?;
        let mut items = Vec::new();
        while self.peek().kind != K::RBrace {
            if self.peek().kind == K::Eof {
                return Err(self.expected("`}`"));
            }
            let before = self.index;
            match item(self) {
                Ok(Some(value)) => items.push(value),
                Ok(None) => {}
                Err(error) => {
                    self.diagnostics.push(error);
                    if self.index == before {
                        self.index += 1;
                    }
                    self.recover();
                }
            }
        }
        self.expect(K::RBrace, "`}`")?;
        Ok(items)
    }

    fn constitution(&mut self) -> PResult<ConstitutionAst> {
        let start = self.expect_word("constitution")?;
        let id = self.ident()?;
        let mut authority = None;
        let mut index = 0usize;
        let rules = self.block_items(|parser| {
            if parser.eat_word("authority") {
                authority = Some(parser.string()?);
                parser.expect(K::Semi, "`;`")?;
                return Ok(None);
            }
            index += 1;
            parser.rule(&format!("constitution:{id}"), index).map(Some)
        })?;
        Ok(ConstitutionAst {
            id,
            authority,
            rules,
            span: self.span(&start),
        })
    }

    fn charter(&mut self) -> PResult<CharterAst> {
        let start = self.expect_word("charter")?;
        let id = self.ident()?;
        let mut spec = CharterSpec {
            id: id.clone(),
            principal_id: String::new(),
            purpose: None,
            capabilities: Vec::new(),
            prohibitions: Vec::new(),
            attributes: BTreeMap::new(),
        };
        self.block_items(|parser| {
            let token = parser.peek().clone();
            if parser.eat_word("principal") {
                spec.principal_id = parser.string()?;
            } else if parser.eat_word("purpose") {
                spec.purpose = Some(parser.string()?);
            } else if parser.eat_word("permit") {
                spec.capabilities.extend(parser.patterns()?);
            } else if parser.eat_word("forbid") {
                spec.prohibitions.extend(parser.patterns()?);
            } else if parser.eat_word("attribute") {
                let name = parser.ident()?;
                parser.expect(K::Assign, "`=`")?;
                let value = parser.literal(0)?;
                if spec.attributes.insert(name.clone(), value).is_some() {
                    return Err(parser.error_at(
                        &token,
                        "AIPL3-DUPLICATE",
                        format!("attribute {name} declared twice"),
                    ));
                }
            } else {
                return Err(
                    parser.expected("`principal`, `purpose`, `permit`, `forbid` or `attribute`")
                );
            }
            parser.expect(K::Semi, "`;`")?;
            Ok(None::<()>)
        })?;
        if spec.principal_id.is_empty() {
            return Err(self.error_at(
                &start,
                "AIPL3-CHARTER-PRINCIPAL",
                format!("charter {id} must declare a principal"),
            ));
        }
        Ok(CharterAst {
            spec,
            span: self.span(&start),
        })
    }

    /// Parses the body shared by `tool` and `data`: one pattern list, one level drawn
    /// from an ordered enum, and an optional owner.
    fn inventory_block(
        &mut self,
        kind: &str,
        patterns_word: &str,
        level_word: &str,
        levels: &[&str],
    ) -> PResult<(String, Vec<String>, String, Option<String>, usize)> {
        let start = self.expect_word(kind)?;
        let id = self.ident()?;
        let mut patterns = Vec::new();
        let mut level = None;
        let mut owner = None;
        self.block_items(|parser| {
            let token = parser.peek().clone();
            if parser.eat_word(patterns_word) {
                patterns.extend(parser.patterns()?);
            } else if parser.eat_word(level_word) {
                let value = parser.string()?;
                if !levels.contains(&value.as_str()) {
                    return Err(parser.error_at(
                        &token,
                        "AIPL3-INVENTORY-LEVEL",
                        format!("{level_word} must be one of {}", levels.join(", ")),
                    ));
                }
                if level.replace(value).is_some() {
                    return Err(parser.error_at(
                        &token,
                        "AIPL3-DUPLICATE",
                        format!("{level_word} declared twice"),
                    ));
                }
            } else if parser.eat_word("owner") {
                owner = Some(parser.string()?);
            } else {
                return Err(
                    parser.expected(&format!("`{patterns_word}`, `{level_word}` or `owner`"))
                );
            }
            parser.expect(K::Semi, "`;`")?;
            Ok(None::<()>)
        })?;
        if patterns.is_empty() {
            return Err(self.error_at(
                &start,
                "AIPL3-INVENTORY-EMPTY",
                format!("{kind} {id} must declare {patterns_word}"),
            ));
        }
        // No default level: an undeclared risk or classification would have to be
        // guessed, and either guess is wrong for someone.
        let Some(level) = level else {
            return Err(self.error_at(
                &start,
                "AIPL3-INVENTORY-LEVEL",
                format!("{kind} {id} must declare its {level_word}"),
            ));
        };
        Ok((id, patterns, level, owner, start.line))
    }

    fn tool(&mut self) -> PResult<ToolSpec> {
        let (id, actions, risk, owner, line) =
            self.inventory_block("tool", "actions", "risk", RISK_LEVELS)?;
        Ok(ToolSpec {
            id,
            actions,
            risk,
            owner,
            line,
        })
    }

    fn data(&mut self) -> PResult<DataSpec> {
        let (id, resources, classification, owner, line) =
            self.inventory_block("data", "resources", "classification", DATA_CLASSIFICATIONS)?;
        Ok(DataSpec {
            id,
            resources,
            classification,
            owner,
            line,
        })
    }

    fn policy(&mut self) -> PResult<PolicyAst> {
        let start = self.expect_word("policy")?;
        let id = self.ident()?;
        let version = if self.eat_word("version") {
            Some(self.string()?)
        } else {
            None
        };
        let mut index = 0usize;
        let rules = self.block_items(|parser| {
            if parser.is_word("default") {
                let token = parser.advance();
                let effect = parser.ident()?;
                if effect != "forbid" {
                    return Err(parser.error_at(
                        &token,
                        "AIPL3-DEFAULT-OPEN",
                        "the only default is `forbid`; AIPL policies fail closed",
                    ));
                }
                parser.expect(K::Semi, "`;`")?;
                return Ok(None);
            }
            index += 1;
            parser.rule(&id, index).map(Some)
        })?;
        Ok(PolicyAst {
            id,
            version,
            rules,
            span: self.span(&start),
        })
    }

    fn rule(&mut self, owner: &str, index: usize) -> PResult<RuleAst> {
        if self.is_word("rule") {
            self.index += 1;
            let name = self.ident()?;
            self.expect(K::LBrace, "`{`")?;
            let rule = self.rule_body(format!("{owner}.{name}"))?;
            self.expect(K::RBrace, "`}` closing the rule")?;
            return Ok(rule);
        }
        self.rule_body(format!("{owner}.#{index}"))
    }

    fn rule_body(&mut self, id: String) -> PResult<RuleAst> {
        let start = self.peek().clone();
        let effect = match &start.kind {
            K::Ident(word) => match word.as_str() {
                "permit" => Effect::Permit,
                "forbid" => Effect::Forbid,
                "defer" => Effect::Defer,
                "quarantine" => Effect::Quarantine,
                _ => return Err(self.expected("`permit`, `forbid`, `defer` or `quarantine`")),
            },
            _ => return Err(self.expected("a rule effect")),
        };
        self.index += 1;
        let actions = self.patterns()?;
        let resources = if self.eat_word("on") {
            self.patterns()?
        } else {
            vec!["*".into()]
        };
        let condition = if self.eat_word("when") {
            Some(self.expr(0)?)
        } else {
            None
        };
        let mut requirements = Vec::new();
        if self.eat_word("require") {
            loop {
                requirements.push(self.requirement()?);
                if self.peek().kind == K::Comma {
                    self.index += 1;
                } else {
                    break;
                }
            }
        }
        let reason = if self.eat_word("because") {
            Some(self.string()?)
        } else {
            None
        };
        self.expect(K::Semi, "`;` ending the rule")?;
        Ok(RuleAst {
            id,
            effect,
            actions,
            resources,
            condition,
            requirements,
            reason,
            span: self.span(&start),
            line: start.line,
            column: start.column,
        })
    }

    fn requirement(&mut self) -> PResult<Req> {
        let token = self.peek().clone();
        let name = self.ident()?;
        self.expect(K::LParen, "`(`")?;
        let mut args = vec![self.string()?];
        while self.peek().kind == K::Comma {
            self.index += 1;
            args.push(self.string()?);
        }
        self.expect(K::RParen, "`)`")?;
        let single = |args: Vec<String>, parser: &Self| {
            if args.len() == 1 {
                Ok(args.into_iter().next().expect("one"))
            } else {
                Err(parser.error_at(
                    &token,
                    "AIPL3-REQUIREMENT-ARITY",
                    format!("{name}(...) takes one argument"),
                ))
            }
        };
        match name.as_str() {
            "approval" => Ok(Req::Approval(args)),
            "audit" => Ok(Req::Audit(single(args, self)?)),
            "evidence" => Ok(Req::Evidence(single(args, self)?)),
            "max_risk" => {
                let level = single(args, self)?;
                if !matches!(level.as_str(), "low" | "medium" | "high" | "critical") {
                    return Err(self.error_at(
                        &token,
                        "AIPL3-RISK-LEVEL",
                        format!("unknown risk level {level:?}"),
                    ));
                }
                Ok(Req::MaxRisk(level))
            }
            other => Err(self.error_at(
                &token,
                "AIPL3-REQUIREMENT-UNKNOWN",
                format!(
                    "unknown requirement {other}; expected approval, audit, evidence or max_risk"
                ),
            )),
        }
    }

    fn patterns(&mut self) -> PResult<Vec<String>> {
        let token = self.peek().clone();
        let values = if self.peek().kind == K::LBracket {
            self.index += 1;
            let mut values = vec![self.string()?];
            while self.peek().kind == K::Comma {
                self.index += 1;
                if self.peek().kind == K::RBracket {
                    break;
                }
                values.push(self.string()?);
            }
            self.expect(K::RBracket, "`]`")?;
            values
        } else {
            vec![self.string()?]
        };
        if let Some(bad) = values
            .iter()
            .find(|value| value.trim().is_empty() || value.trim() != value.as_str())
        {
            return Err(self.error_at(&token, "AIPL3-PATTERN", format!("invalid pattern {bad:?}")));
        }
        Ok(values)
    }

    fn expr(&mut self, depth: usize) -> PResult<ConditionExpression> {
        if depth > MAX_EXPRESSION_DEPTH {
            return Err(self.error_at(
                &self.peek().clone(),
                "AIPL3-EXPR-DEPTH",
                "expression nesting is too deep",
            ));
        }
        let mut operands = vec![self.and(depth + 1)?];
        while self.eat_word("or") {
            operands.push(self.and(depth + 1)?);
        }
        Ok(if operands.len() == 1 {
            operands.pop().expect("one")
        } else {
            ConditionExpression::Any { operands }
        })
    }

    fn and(&mut self, depth: usize) -> PResult<ConditionExpression> {
        let mut operands = vec![self.unary(depth + 1)?];
        while self.eat_word("and") {
            operands.push(self.unary(depth + 1)?);
        }
        Ok(if operands.len() == 1 {
            operands.pop().expect("one")
        } else {
            ConditionExpression::All { operands }
        })
    }

    fn unary(&mut self, depth: usize) -> PResult<ConditionExpression> {
        if depth > MAX_EXPRESSION_DEPTH {
            return Err(self.error_at(
                &self.peek().clone(),
                "AIPL3-EXPR-DEPTH",
                "expression nesting is too deep",
            ));
        }
        if self.eat_word("not") {
            return Ok(ConditionExpression::Not {
                operand: Box::new(self.unary(depth + 1)?),
            });
        }
        if self.peek().kind == K::LParen {
            self.index += 1;
            let inner = self.expr(depth + 1)?;
            self.expect(K::RParen, "`)`")?;
            return Ok(inner);
        }
        let left = self.value(depth + 1)?;
        let operator = match &self.peek().kind {
            K::Op(operator) => *operator,
            K::Ident(word) if word == "in" => ComparisonOperator::In,
            K::Ident(word) if word == "contains" => ComparisonOperator::Contains,
            K::Ident(word) if word == "like" => ComparisonOperator::Like,
            _ => {
                return Err(self
                    .expected("a comparison operator (==, !=, <, <=, >, >=, in, contains, like)"));
            }
        };
        self.index += 1;
        let right = self.value(depth + 1)?;
        Ok(ConditionExpression::Comparison {
            operator,
            left,
            right,
        })
    }

    fn value(&mut self, depth: usize) -> PResult<ValueExpression> {
        if depth > MAX_EXPRESSION_DEPTH {
            return Err(self.error_at(
                &self.peek().clone(),
                "AIPL3-EXPR-DEPTH",
                "expression nesting is too deep",
            ));
        }
        let token = self.advance();
        match token.kind.clone() {
            K::Str(value) => Ok(ValueExpression::String { value }),
            K::Number(value) => Ok(ValueExpression::Number { value }),
            K::Ident(word) if word == "true" || word == "false" => Ok(ValueExpression::Boolean {
                value: word == "true",
            }),
            K::Ident(root) => {
                const ROOTS: &[&str] = &["principal", "resource", "context", "payload", "action"];
                if !ROOTS.contains(&root.as_str()) {
                    return Err(self.error_at(
                        &token,
                        "AIPL3-REFERENCE-ROOT",
                        format!(
                            "unknown reference root {root}; expected one of {}",
                            ROOTS.join(", ")
                        ),
                    ));
                }
                let mut path = vec![root.clone()];
                while self.peek().kind == K::Dot {
                    self.index += 1;
                    path.push(self.ident()?);
                }
                if (root == "action") != (path.len() == 1) {
                    return Err(self.error_at(
                        &token,
                        "AIPL3-REFERENCE-SHAPE",
                        if root == "action" {
                            "`action` has no attributes".to_owned()
                        } else {
                            format!("`{root}` must be followed by an attribute, e.g. {root}.id")
                        },
                    ));
                }
                Ok(ValueExpression::Reference { path })
            }
            K::LBracket => {
                let mut items = Vec::new();
                while self.peek().kind != K::RBracket {
                    items.push(self.value(depth + 1)?);
                    if self.peek().kind == K::Comma {
                        self.index += 1;
                    } else {
                        break;
                    }
                }
                self.expect(K::RBracket, "`]`")?;
                Ok(ValueExpression::Array { items })
            }
            other => {
                self.index -= 1;
                Err(self.error_at(
                    &token,
                    "AIPL3-PARSE-EXPECTED",
                    format!("expected a value, found {}", describe(&other)),
                ))
            }
        }
    }

    /// JSON-like literal used by charter attributes and scenario records.
    fn literal(&mut self, depth: usize) -> PResult<Value> {
        if depth > MAX_EXPRESSION_DEPTH {
            return Err(self.error_at(
                &self.peek().clone(),
                "AIPL3-EXPR-DEPTH",
                "literal nesting is too deep",
            ));
        }
        let token = self.advance();
        match token.kind.clone() {
            K::Str(value) => Ok(Value::String(value)),
            K::Number(raw) => raw
                .parse::<i64>()
                .map(Value::from)
                .ok()
                .or_else(|| {
                    raw.parse::<f64>()
                        .ok()
                        .and_then(serde_json::Number::from_f64)
                        .map(Value::Number)
                })
                .ok_or_else(|| {
                    self.error_at(&token, "AIPL3-NUMBER", format!("invalid number {raw}"))
                }),
            K::Ident(word) if word == "true" || word == "false" => Ok(Value::Bool(word == "true")),
            K::LBracket => {
                let mut items = Vec::new();
                while self.peek().kind != K::RBracket {
                    items.push(self.literal(depth + 1)?);
                    if self.peek().kind == K::Comma {
                        self.index += 1;
                    } else {
                        break;
                    }
                }
                self.expect(K::RBracket, "`]`")?;
                Ok(Value::Array(items))
            }
            K::LBrace => {
                self.index -= 1;
                self.record(depth + 1)
            }
            other => {
                self.index -= 1;
                Err(self.error_at(
                    &token,
                    "AIPL3-PARSE-EXPECTED",
                    format!("expected a literal, found {}", describe(&other)),
                ))
            }
        }
    }

    fn record(&mut self, depth: usize) -> PResult<Value> {
        self.expect(K::LBrace, "`{`")?;
        let mut map = serde_json::Map::new();
        while self.peek().kind != K::RBrace {
            let token = self.peek().clone();
            let key = match &token.kind {
                K::Ident(value) | K::Str(value) => value.clone(),
                _ => return Err(self.expected("a field name")),
            };
            self.index += 1;
            self.expect(K::Assign, "`=`")?;
            let value = self.literal(depth + 1)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.error_at(
                    &token,
                    "AIPL3-DUPLICATE",
                    format!("field {key} declared twice"),
                ));
            }
            if matches!(self.peek().kind, K::Comma | K::Semi) {
                self.index += 1;
            }
        }
        self.expect(K::RBrace, "`}`")?;
        Ok(Value::Object(map))
    }

    fn scenario(&mut self) -> PResult<ScenarioCase> {
        let start = self.expect_word("scenario")?;
        let id = self.ident()?;
        let mut case = ScenarioCase {
            id: id.clone(),
            policy_id: String::new(),
            charter_id: None,
            principal_id: String::new(),
            action: String::new(),
            resource: "*".into(),
            context: Value::Null,
            payload: Value::Object(Default::default()),
            resource_attributes: Value::Null,
            expected_effect: String::new(),
            expected_approval_roles: None,
            line: start.line,
        };
        self.block_items(|parser| {
            let token = parser.peek().clone();
            let word = parser.ident()?;
            match word.as_str() {
                "policy" => case.policy_id = parser.ident()?,
                "charter" => case.charter_id = Some(parser.ident()?),
                "principal" => case.principal_id = parser.string()?,
                "action" => case.action = parser.string()?,
                "resource" => case.resource = parser.string()?,
                "context" | "payload" | "resource_attributes" => {
                    let record = parser.record(0)?;
                    match word.as_str() {
                        "context" => case.context = record,
                        "payload" => case.payload = record,
                        _ => case.resource_attributes = record,
                    }
                    if parser.peek().kind == K::Semi {
                        parser.index += 1;
                    }
                    return Ok(None::<()>);
                }
                "expect" => {
                    let effect = parser.ident()?;
                    if !matches!(
                        effect.as_str(),
                        "permit" | "forbid" | "defer" | "quarantine" | "transform" | "rate_limited"
                    ) {
                        return Err(parser.error_at(
                            &token,
                            "AIPL3-SCENARIO-EFFECT",
                            format!("unknown effect {effect}"),
                        ));
                    }
                    case.expected_effect = effect;
                    if parser.eat_word("approval") {
                        parser.expect(K::LParen, "`(`")?;
                        let mut roles = vec![parser.string()?];
                        while parser.peek().kind == K::Comma {
                            parser.index += 1;
                            roles.push(parser.string()?);
                        }
                        parser.expect(K::RParen, "`)`")?;
                        case.expected_approval_roles = Some(roles);
                    }
                }
                other => {
                    return Err(parser.error_at(
                        &token,
                        "AIPL3-SCENARIO-FIELD",
                        format!("unknown scenario field {other}"),
                    ));
                }
            }
            parser.expect(K::Semi, "`;`")?;
            Ok(None::<()>)
        })?;
        if case.action.is_empty() || case.expected_effect.is_empty() {
            return Err(self.error_at(
                &start,
                "AIPL3-SCENARIO-INCOMPLETE",
                format!("scenario {id} needs `action` and `expect`"),
            ));
        }
        Ok(case)
    }
}

fn start_index(tokens: &[Tok], token: &Tok) -> usize {
    tokens
        .iter()
        .position(|item| item.offset == token.offset)
        .unwrap_or(0)
}

fn describe(kind: &K) -> String {
    match kind {
        K::Ident(value) => format!("`{value}`"),
        K::Str(value) => format!("string {value:?}"),
        K::Number(value) => format!("number {value}"),
        K::Eof => "end of file".into(),
        K::Op(operator) => format!("operator {operator:?}"),
        other => format!("{other:?}"),
    }
}

// ---------------------------------------------------------------- lowering

fn conjoin(
    condition: Option<ConditionExpression>,
    extra: ConditionExpression,
) -> ConditionExpression {
    match condition {
        None => extra,
        Some(ConditionExpression::All { mut operands }) => {
            operands.push(extra);
            ConditionExpression::All { operands }
        }
        Some(other) => ConditionExpression::All {
            operands: vec![other, extra],
        },
    }
}

fn reference(path: &[&str]) -> ValueExpression {
    ValueExpression::Reference {
        path: path.iter().map(|segment| (*segment).to_owned()).collect(),
    }
}

fn lower_rule(rule: &RuleAst, tag: &str) -> Result<PolicyRule, Aipl3Diagnostic> {
    let error = |code: &str, message: String| Aipl3Diagnostic {
        code: code.into(),
        message,
        line: rule.line,
        column: rule.column,
    };
    let restrictive = matches!(rule.effect, Effect::Forbid | Effect::Quarantine);
    let mut condition = rule.condition.clone();
    let mut requirements = Vec::new();
    let mut approval_roles: Vec<String> = Vec::new();
    for requirement in &rule.requirements {
        match requirement {
            Req::Approval(roles) => {
                if restrictive {
                    return Err(error(
                        "AIPL3-REQUIREMENT-EFFECT",
                        format!(
                            "rule {} cannot require approval: {:?} is already restrictive",
                            rule.id, rule.effect
                        ),
                    ));
                }
                for role in roles {
                    if role.trim().is_empty() {
                        return Err(error(
                            "AIPL3-APPROVAL-ROLE",
                            "approval roles must not be empty".into(),
                        ));
                    }
                    if !approval_roles.contains(role) {
                        approval_roles.push(role.clone());
                    }
                }
            }
            Req::Audit(level) => requirements.push(Requirement::Audit {
                level: level.clone(),
            }),
            // Preconditions narrow when an enabling rule applies. On a restrictive rule they
            // would narrow a prohibition, which is exactly the kind of silent widening AIPL
            // refuses: write the condition explicitly with `when` instead.
            Req::Evidence(id) => {
                if restrictive || rule.effect == Effect::Defer {
                    return Err(error(
                        "AIPL3-REQUIREMENT-EFFECT",
                        format!(
                            "rule {}: evidence(...) is a precondition and only applies to permit rules",
                            rule.id
                        ),
                    ));
                }
                condition = Some(conjoin(
                    condition,
                    ConditionExpression::Comparison {
                        operator: ComparisonOperator::In,
                        left: ValueExpression::String { value: id.clone() },
                        right: reference(&["context", "evidence"]),
                    },
                ));
            }
            Req::MaxRisk(level) => {
                if restrictive || rule.effect == Effect::Defer {
                    return Err(error(
                        "AIPL3-REQUIREMENT-EFFECT",
                        format!(
                            "rule {}: max_risk(...) is a precondition and only applies to permit rules",
                            rule.id
                        ),
                    ));
                }
                condition = Some(conjoin(
                    condition,
                    ConditionExpression::Comparison {
                        operator: ComparisonOperator::Lte,
                        left: reference(&["context", "risk_level"]),
                        right: ValueExpression::String {
                            value: level.clone(),
                        },
                    },
                ));
            }
        }
    }
    if rule.effect == Effect::Defer && approval_roles.is_empty() {
        return Err(error(
            "AIPL3-DEFER-ROLES",
            format!(
                "defer rule {} must name approvers with require approval(...)",
                rule.id
            ),
        ));
    }
    if !approval_roles.is_empty() {
        requirements.push(Requirement::Approval {
            mode: "any".into(),
            roles: approval_roles,
        });
    }
    Ok(PolicyRule {
        id: rule.id.clone(),
        effect: rule.effect,
        target: RuleTarget {
            actions: rule.actions.clone(),
            resources: rule.resources.clone(),
        },
        condition,
        requirements,
        reason: rule.reason.clone(),
        tags: vec![tag.to_owned()],
        source_map: rule.span.clone(),
    })
}

fn lower(ast: FileAst, source_id: &str) -> Result<CompiledModule, Vec<Aipl3Diagnostic>> {
    let mut diagnostics = Vec::new();
    let (module, module_version) = ast
        .module
        .clone()
        .unwrap_or_else(|| (source_id.to_owned(), None));
    let version = module_version.unwrap_or_else(|| "1.0.0".into());
    let mut seen_ids = BTreeSet::new();
    let mut declare = |id: &str, line: usize, diagnostics: &mut Vec<Aipl3Diagnostic>| {
        if !seen_ids.insert(id.to_owned()) {
            diagnostics.push(Aipl3Diagnostic {
                code: "AIPL3-DUPLICATE".into(),
                message: format!("{id} is declared more than once"),
                line,
                column: 1,
            });
        }
    };

    let mut constitutional_rules = Vec::new();
    let mut declarations = Vec::new();
    let policy_ids: Vec<String> = ast
        .policies
        .iter()
        .map(|policy| policy.id.clone())
        .collect();
    for constitution in &ast.constitutions {
        declare(
            &constitution.id,
            constitution.span.start.line,
            &mut diagnostics,
        );
        let Some(authority) = constitution.authority.clone() else {
            diagnostics.push(Aipl3Diagnostic {
                code: "AIPL3-CONSTITUTION-AUTHORITY".into(),
                message: format!("constitution {} must declare an authority", constitution.id),
                line: constitution.span.start.line,
                column: constitution.span.start.column,
            });
            continue;
        };
        for rule in &constitution.rules {
            declare(&rule.id, rule.line, &mut diagnostics);
            match lower_rule(rule, "constitution") {
                Ok(lowered) => constitutional_rules.push(lowered),
                Err(error) => diagnostics.push(error),
            }
        }
        declarations.push(Declaration::Constitution(Constitution {
            id: constitution.id.clone(),
            version: version.clone(),
            authority: AuthorityRef {
                principal_id: authority,
                charter_id: None,
                delegation_chain: Vec::new(),
            },
            policy_ids: if policy_ids.is_empty() {
                vec![module.clone()]
            } else {
                policy_ids.clone()
            },
            evidence: Vec::new(),
            source_map: constitution.span.clone(),
        }));
    }
    let authority = ast.constitutions.first().and_then(|constitution| {
        constitution
            .authority
            .clone()
            .map(|principal_id| AuthorityRef {
                principal_id,
                charter_id: None,
                delegation_chain: Vec::new(),
            })
    });

    let mut charters = Vec::new();
    for charter in &ast.charters {
        declare(&charter.spec.id, charter.span.start.line, &mut diagnostics);
        let spec = &charter.spec;
        if let Some(overlap) = spec
            .prohibitions
            .iter()
            .find(|item| spec.capabilities.contains(item))
        {
            diagnostics.push(Aipl3Diagnostic {
                code: "AIPL3-CHARTER-CONTRADICTION".into(),
                message: format!("charter {} both permits and forbids {overlap}", spec.id),
                line: charter.span.start.line,
                column: charter.span.start.column,
            });
        }
        declarations.push(Declaration::Charter(Charter {
            id: spec.id.clone(),
            owner: AuthorityRef {
                principal_id: spec.principal_id.clone(),
                charter_id: Some(spec.id.clone()),
                delegation_chain: Vec::new(),
            },
            purpose: spec.purpose.clone().unwrap_or_default(),
            allowed_actions: spec.capabilities.clone(),
            forbidden_actions: spec.prohibitions.clone(),
            budgets: Vec::new(),
            evidence: Vec::new(),
            source_map: charter.span.clone(),
        }));
        charters.push(spec.clone());
    }

    for tool in &ast.tools {
        declare(&format!("tool:{}", tool.id), tool.line, &mut diagnostics);
    }
    for data in &ast.data {
        declare(&format!("data:{}", data.id), data.line, &mut diagnostics);
    }
    check_inventory(&ast, &mut diagnostics);
    let data_classes: Vec<DataClass> = ast
        .data
        .iter()
        .flat_map(|data| {
            data.resources.iter().map(|pattern| DataClass {
                pattern: pattern.clone(),
                classification: data.classification.clone(),
            })
        })
        .collect();
    let tools = ast.tools.clone();
    let data = ast.data.clone();

    let mut policies = ast.policies;
    if policies.is_empty() && !constitutional_rules.is_empty() {
        policies.push(PolicyAst {
            id: module.clone(),
            version: None,
            rules: Vec::new(),
            span: SourceMap {
                source_id: source_id.to_owned(),
                ..SourceMap::default()
            },
        });
    }
    for policy in &policies {
        declare(&policy.id, policy.span.start.line, &mut diagnostics);
        // Every policy carries the constitutional rules, so no policy can be evaluated
        // without them; deny-overrides then makes a constitutional forbid unneutralizable.
        let mut rules = constitutional_rules.clone();
        for rule in &policy.rules {
            declare(&rule.id, rule.line, &mut diagnostics);
            match lower_rule(rule, "policy") {
                Ok(lowered) => rules.push(lowered),
                Err(error) => diagnostics.push(error),
            }
        }
        declarations.push(Declaration::Policy(Policy {
            data_classes: data_classes.clone(),
            id: policy.id.clone(),
            version: policy.version.clone().unwrap_or_else(|| version.clone()),
            default_effect: Effect::Forbid,
            authority: authority.clone(),
            rules,
            evidence: Vec::new(),
            source_map: policy.span.clone(),
        }));
    }

    let mut scenarios = ast.scenarios;
    for scenario in &mut scenarios {
        declare(
            &format!("scenario:{}", scenario.id),
            scenario.line,
            &mut diagnostics,
        );
        if scenario.policy_id.is_empty() {
            if policies.len() == 1 {
                scenario.policy_id = policies[0].id.clone();
            } else {
                diagnostics.push(Aipl3Diagnostic {
                    code: "AIPL3-SCENARIO-POLICY".into(),
                    message: format!(
                        "scenario {} must name its policy (the module has {})",
                        scenario.id,
                        policies.len()
                    ),
                    line: scenario.line,
                    column: 1,
                });
            }
        } else if !policies
            .iter()
            .any(|policy| policy.id == scenario.policy_id)
        {
            diagnostics.push(Aipl3Diagnostic {
                code: "AIPL3-SCENARIO-POLICY".into(),
                message: format!(
                    "scenario {} names unknown policy {}",
                    scenario.id, scenario.policy_id
                ),
                line: scenario.line,
                column: 1,
            });
        }
        if let Some(charter_id) = &scenario.charter_id {
            match charters.iter().find(|charter| &charter.id == charter_id) {
                Some(charter) if scenario.principal_id.is_empty() => {
                    scenario.principal_id = charter.principal_id.clone()
                }
                Some(_) => {}
                None => diagnostics.push(Aipl3Diagnostic {
                    code: "AIPL3-SCENARIO-CHARTER".into(),
                    message: format!(
                        "scenario {} names unknown charter {charter_id}",
                        scenario.id
                    ),
                    line: scenario.line,
                    column: 1,
                }),
            }
        }
        if scenario.principal_id.is_empty() {
            scenario.principal_id = "scenario:principal".into();
        }
    }

    if declarations
        .iter()
        .all(|declaration| !matches!(declaration, Declaration::Policy(_)))
    {
        diagnostics.push(Aipl3Diagnostic {
            code: "AIPL3-NO-POLICY".into(),
            message: "the module declares no policy and no constitutional rule".into(),
            line: 1,
            column: 1,
        });
    }
    if !diagnostics.is_empty() {
        diagnostics.sort_by_key(|item| (item.line, item.column));
        return Err(diagnostics);
    }
    let mut ir = GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module,
        declarations,
        compatibility: None,
    };
    ir.normalize();
    Ok(CompiledModule {
        ir,
        charters,
        scenarios,
        tools,
        data,
    })
}

/// Cross-checks rules and Charters against the declared inventory. A kind of check is
/// active only when the module declares at least one item of that kind, so modules
/// without an inventory keep compiling.
///
/// Only enabling statements are checked. A `forbid "mcp.*"` may be as broad as it
/// likes; what must not happen is a permit for a tool nobody declared, or a guard
/// missing on a tool declared dangerous.
fn check_inventory(ast: &FileAst, diagnostics: &mut Vec<Aipl3Diagnostic>) {
    let enabling = |rule: &RuleAst| matches!(rule.effect, Effect::Permit | Effect::Defer);
    let rules = || {
        ast.constitutions
            .iter()
            .flat_map(|constitution| constitution.rules.iter())
            .chain(ast.policies.iter().flat_map(|policy| policy.rules.iter()))
    };
    let mut report = |code: &str, message: String, line: usize, column: usize| {
        diagnostics.push(Aipl3Diagnostic {
            code: code.into(),
            message,
            line,
            column,
        });
    };

    if !ast.tools.is_empty() {
        let declared = |action: &str| {
            ast.tools
                .iter()
                .flat_map(|tool| tool.actions.iter())
                .any(|pattern| pattern_covers(pattern, action))
        };
        for charter in &ast.charters {
            for action in charter.spec.capabilities.iter().filter(|a| !declared(a)) {
                report(
                    "AIPL3-INVENTORY-ACTION",
                    format!(
                        "charter {} permits {action:?}, which no declared tool exposes",
                        charter.spec.id
                    ),
                    charter.span.start.line,
                    charter.span.start.column,
                );
            }
        }
        for rule in rules().filter(|rule| enabling(rule)) {
            for action in rule.actions.iter().filter(|a| !declared(a)) {
                report(
                    "AIPL3-INVENTORY-ACTION",
                    format!(
                        "rule {} enables {action:?}, which no declared tool exposes",
                        rule.id
                    ),
                    rule.line,
                    rule.column,
                );
            }
            // A rule can reach a tool when either pattern covers the other.
            let reached = ast.tools.iter().filter(|tool| {
                tool.actions.iter().any(|pattern| {
                    rule.actions.iter().any(|action| {
                        pattern_covers(pattern, action) || pattern_covers(action, pattern)
                    })
                })
            });
            for tool in reached {
                let approval = rule.effect == Effect::Defer
                    || rule
                        .requirements
                        .iter()
                        .any(|requirement| matches!(requirement, Req::Approval(_)));
                let full_audit = rule
                    .requirements
                    .iter()
                    .any(|requirement| matches!(requirement, Req::Audit(level) if level == "full"));
                if tool.risk == "critical" && !approval {
                    report(
                        "AIPL3-INVENTORY-RISK",
                        format!(
                            "rule {} permits tool {} (risk critical) without human approval: use `defer` or `require approval(...)`",
                            rule.id, tool.id
                        ),
                        rule.line,
                        rule.column,
                    );
                }
                if matches!(tool.risk.as_str(), "high" | "critical") && !full_audit {
                    report(
                        "AIPL3-INVENTORY-RISK",
                        format!(
                            "rule {} enables tool {} (risk {}) without `require audit(\"full\")`",
                            rule.id, tool.id, tool.risk
                        ),
                        rule.line,
                        rule.column,
                    );
                }
            }
        }
    }

    if !ast.data.is_empty() {
        let declared = |resource: &str| {
            ast.data
                .iter()
                .flat_map(|data| data.resources.iter())
                .any(|pattern| pattern_covers(pattern, resource))
        };
        // Rules without `on` target every resource and are left alone: they are about
        // the action, not about a particular data set.
        for rule in rules().filter(|rule| enabling(rule)) {
            for resource in rule
                .resources
                .iter()
                .filter(|r| r.as_str() != "*" && !declared(r))
            {
                report(
                    "AIPL3-INVENTORY-RESOURCE",
                    format!(
                        "rule {} enables access to {resource:?}, which no declared data set covers",
                        rule.id
                    ),
                    rule.line,
                    rule.column,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
aipl 3;
module acme.finance version "3.0.0";

constitution root {
  authority "org:board";
  forbid "funds.*" when payload.amount > 1000000 because "board limit";
}

charter invoice_bot {
  principal "agent:invoice-bot";
  permit ["invoice.*", "funds.transfer"];
  forbid "invoice.delete";
  attribute department = "finance";
}

policy invoices {
  default forbid;
  rule read_own { permit "invoice.read" on "invoice/*" when resource.owner == principal.id; }
  rule pay_small {
    permit "funds.transfer" on "account/*"
      when payload.amount < 10000 and principal.department == "finance"
      require audit("full"), evidence("invoice_matched"), max_risk("medium");
  }
  rule pay_large {
    defer "funds.transfer" on "account/*" when payload.amount >= 10000
      require approval("finance_manager", "cfo");
  }
  quarantine "*" when context.contains_pii == true;
}

scenario small_payment {
  charter invoice_bot;
  action "funds.transfer";
  resource "account/1";
  payload { amount = 500 }
  context { evidence = ["invoice_matched"], risk_level = "low", contains_pii = false }
  expect permit;
}
"#;

    #[test]
    fn sample_compiles_to_typed_ir() {
        assert!(is_aipl3(SAMPLE));
        let compiled = compile_module("sample.aipl", SAMPLE).unwrap();
        assert_eq!(compiled.ir.module, "acme.finance");
        let policy = compiled
            .ir
            .declarations
            .iter()
            .find_map(|d| match d {
                Declaration::Policy(p) => Some(p),
                _ => None,
            })
            .unwrap();
        assert_eq!(policy.id, "invoices");
        // constitutional rule is merged into every policy
        assert!(
            policy
                .rules
                .iter()
                .any(|rule| rule.id == "constitution:root.#1" && rule.tags == ["constitution"])
        );
        let pay_large = policy
            .rules
            .iter()
            .find(|r| r.id == "invoices.pay_large")
            .unwrap();
        assert_eq!(pay_large.effect, Effect::Defer);
        assert!(
            matches!(&pay_large.requirements[0], Requirement::Approval { roles, .. } if roles == &["finance_manager", "cfo"])
        );
        let pay_small = policy
            .rules
            .iter()
            .find(|r| r.id == "invoices.pay_small")
            .unwrap();
        // evidence and max_risk are preconditions, not audit labels
        let ConditionExpression::All { operands } = pay_small.condition.as_ref().unwrap() else {
            panic!()
        };
        assert_eq!(operands.len(), 4);
        assert_eq!(compiled.charters[0].attributes["department"], "finance");
        assert_eq!(compiled.scenarios[0].principal_id, "agent:invoice-bot");
        // source maps survive but do not affect the semantic hash
        assert!(pay_small.source_map.start.line > 0);
    }

    const INVENTORY: &str = r#"aipl 3;
tool reader { actions "files.read"; risk "medium"; }
tool wire { actions "payments.wire"; risk "critical"; owner "treasury"; }
data ledgers { resources "ledger/*"; classification "restricted"; }
data payroll { resources "ledger/payroll/*"; classification "pii"; }
charter clerk { principal "agent:clerk"; permit ["files.read", "payments.wire"]; }
policy p {
  permit "files.read" on "ledger/*" require audit("standard");
  defer "payments.wire" require approval("treasurer"), audit("full");
}
"#;

    fn codes(source: &str) -> Vec<(String, usize)> {
        compile_module("inv.aipl", source)
            .unwrap_err()
            .into_iter()
            .map(|error| (error.code, error.line))
            .collect()
    }

    #[test]
    fn inventory_is_carried_into_the_policy() {
        let module = compile_module("inv.aipl", INVENTORY).unwrap();
        assert_eq!(module.tools.len(), 2);
        assert_eq!(module.data.len(), 2);
        let Some(Declaration::Policy(policy)) = module
            .ir
            .declarations
            .iter()
            .find(|declaration| matches!(declaration, Declaration::Policy(_)))
        else {
            panic!("policy missing");
        };
        assert_eq!(policy.data_classes.len(), 2);
        assert!(
            policy
                .data_classes
                .iter()
                .any(|class| class.pattern == "ledger/payroll/*" && class.classification == "pii")
        );
        // A module without inventory serializes exactly as before.
        let plain = compile_module("p.aipl", "aipl 3;\npolicy p { permit \"a\"; }\n").unwrap();
        let json = serde_json::to_string(&plain).unwrap();
        assert!(
            !json.contains("dataClasses") && !json.contains("\"tools\""),
            "{json}"
        );
    }

    #[test]
    fn enabling_an_undeclared_tool_or_data_set_does_not_compile() {
        // Rule enabling an action no tool exposes (line 8), and a typo is exactly that.
        let typo = INVENTORY.replace("permit \"files.read\" on", "permit \"files.raed\" on");
        assert_eq!(codes(&typo), [("AIPL3-INVENTORY-ACTION".to_string(), 8)]);
        // Charter capability outside the inventory (line 6).
        let wide = INVENTORY.replace("permit [\"files.read\", \"payments.wire\"]", "permit \"*\"");
        assert_eq!(codes(&wide), [("AIPL3-INVENTORY-ACTION".to_string(), 6)]);
        // Resource no data set covers.
        let stray = INVENTORY.replace("on \"ledger/*\"", "on \"vault/*\"");
        assert_eq!(codes(&stray), [("AIPL3-INVENTORY-RESOURCE".to_string(), 8)]);
        // Restrictive rules may be as broad as they like.
        let broad = INVENTORY.replace("policy p {", "policy p {\n  forbid \"*\" on \"vault/*\";");
        assert!(compile_module("inv.aipl", &broad).is_ok());
    }

    #[test]
    fn dangerous_tools_need_their_guards() {
        // Critical tool permitted without a human.
        let unguarded = INVENTORY.replace(
            "defer \"payments.wire\" require approval(\"treasurer\"), audit(\"full\");",
            "permit \"payments.wire\" require audit(\"full\");",
        );
        assert_eq!(codes(&unguarded), [("AIPL3-INVENTORY-RISK".to_string(), 9)]);
        // A wildcard rule reaches the critical tool too.
        let wildcard = INVENTORY
            .replace("actions \"payments.wire\"", "actions \"payments.*\"")
            .replace(
                "defer \"payments.wire\" require approval(\"treasurer\"), audit(\"full\");",
                "permit \"payments.wire\" require audit(\"full\");",
            );
        assert_eq!(codes(&wildcard), [("AIPL3-INVENTORY-RISK".to_string(), 9)]);
        // Approval without full audit on a critical tool.
        let quiet = INVENTORY.replace(", audit(\"full\");", ";");
        assert_eq!(codes(&quiet), [("AIPL3-INVENTORY-RISK".to_string(), 9)]);
    }

    #[test]
    fn inventory_declarations_are_validated() {
        let no_risk = INVENTORY.replace(" risk \"medium\";", "");
        assert_eq!(codes(&no_risk)[0], ("AIPL3-INVENTORY-LEVEL".to_string(), 2));
        let odd = INVENTORY.replace("classification \"pii\"", "classification \"spicy\"");
        assert_eq!(codes(&odd)[0], ("AIPL3-INVENTORY-LEVEL".to_string(), 5));
        let empty = INVENTORY.replace("resources \"ledger/*\"; ", "");
        assert_eq!(codes(&empty)[0], ("AIPL3-INVENTORY-EMPTY".to_string(), 4));
        let twice = INVENTORY.replace("tool wire {", "tool reader {");
        assert!(
            codes(&twice)
                .iter()
                .any(|(code, _)| code == "AIPL3-DUPLICATE")
        );
    }

    #[test]
    fn errors_are_positioned_and_collected() {
        let source = "aipl 3;\npolicy p {\n  default permit;\n  permit \"a\" when context.x === 1;\n  defer \"b\";\n}\n";
        let errors = compile_module("bad.aipl", source).unwrap_err();
        let codes: Vec<_> = errors.iter().map(|e| e.code.as_str()).collect();
        assert!(codes.contains(&"AIPL3-DEFAULT-OPEN"), "{errors:?}");
        // parse errors are collected across statements (recovery), with positions
        assert!(
            errors
                .iter()
                .any(|e| e.line == 4 && e.code == "AIPL3-PARSE-EXPECTED"),
            "{errors:?}"
        );
        let errors =
            compile_module("bad.aipl", "aipl 3;\npolicy p {\n  defer \"b\";\n}\n").unwrap_err();
        assert_eq!(errors[0].code, "AIPL3-DEFER-ROLES");
        assert_eq!(errors[0].line, 3);
    }

    #[test]
    fn restrictive_rules_cannot_be_narrowed_by_preconditions() {
        let source = "aipl 3;\npolicy p { forbid \"a\" require evidence(\"x\"); }\n";
        let errors = compile_module("x.aipl", source).unwrap_err();
        assert_eq!(errors[0].code, "AIPL3-REQUIREMENT-EFFECT");
    }

    #[test]
    fn unknown_reference_roots_are_rejected() {
        let source = "aipl 3;\npolicy p { permit \"a\" when request.user == \"x\"; }\n";
        let errors = compile_module("x.aipl", source).unwrap_err();
        assert_eq!(errors[0].code, "AIPL3-REFERENCE-ROOT");
    }

    #[test]
    fn comments_and_trailing_text_do_not_leak_into_patterns() {
        let source = "aipl 3; // pragma\npolicy p {\n  permit \"read\"; # leitura\n  /* bloco */ forbid \"delete\";\n}\n";
        let compiled = compile_module("x.aipl", source).unwrap();
        let Declaration::Policy(policy) = &compiled.ir.declarations[0] else {
            panic!()
        };
        let actions: Vec<_> = policy
            .rules
            .iter()
            .flat_map(|r| r.target.actions.clone())
            .collect();
        assert_eq!(actions, vec!["read".to_string(), "delete".to_string()]);
    }

    #[test]
    fn deep_nesting_is_rejected_not_overflowed() {
        let source = format!(
            "aipl 3;\npolicy p {{ permit \"a\" when {}context.x == 1{}; }}\n",
            "(".repeat(500),
            ")".repeat(500)
        );
        let errors = compile_module("x.aipl", &source).unwrap_err();
        assert_eq!(errors[0].code, "AIPL3-EXPR-DEPTH");
    }
}
