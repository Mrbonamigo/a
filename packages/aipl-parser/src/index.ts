import { AgenticBlock, AgenticBlockKind, AiplPrimitive, AiplValue, PolicyDocument, PolicyRule, Requirement, RuleTarget, ConditionExpression, ValueExpression, Effect, RiskLevel } from "../../aipl-ast/src";
import { DiagnosticBag, SourceLocation } from "../../shared/src";

type TokenKind =
  | "identifier"
  | "string"
  | "number"
  | "boolean"
  | "lbrace"
  | "rbrace"
  | "lparen"
  | "rparen"
  | "lbracket"
  | "rbracket"
  | "comma"
  | "equals"
  | "dot"
  | "eof";

interface Token {
  kind: TokenKind;
  lexeme: string;
  location: SourceLocation;
}

interface ParseSuccess {
  policy: PolicyDocument;
  diagnostics: ReturnType<DiagnosticBag["toArray"]>;
}

interface ParseFailure {
  policy?: undefined;
  diagnostics: ReturnType<DiagnosticBag["toArray"]>;
}

export type ParseResult = ParseSuccess | ParseFailure;

function isIdentifierStart(char: string): boolean {
  return /[A-Za-z_]/.test(char);
}

function isIdentifierPart(char: string): boolean {
  return /[A-Za-z0-9_\-]/.test(char);
}

function isDigit(char: string): boolean {
  return /[0-9]/.test(char);
}

function cloneLocation(line: number, column: number, offset: number): SourceLocation {
  return { line, column, offset };
}

function tokenize(source: string): { tokens: Token[]; diagnostics: ReturnType<DiagnosticBag["toArray"]> } {
  const diagnostics = new DiagnosticBag();
  const tokens: Token[] = [];

  let index = 0;
  let line = 1;
  let column = 1;

  function current(): string {
    return source[index] ?? "\0";
  }

  function advance(): string {
    const char = source[index] ?? "\0";
    index += 1;
    if (char === "\n") {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
    return char;
  }

  function addToken(kind: TokenKind, lexeme: string, tokenLine: number, tokenColumn: number, tokenOffset: number): void {
    tokens.push({ kind, lexeme, location: cloneLocation(tokenLine, tokenColumn, tokenOffset) });
  }

  while (index < source.length) {
    const char = current();

    if (char === " " || char === "\t" || char === "\r" || char === "\n") {
      advance();
      continue;
    }

    if (char === "#") {
      while (current() !== "\n" && current() !== "\0") {
        advance();
      }
      continue;
    }

    if (char === "/" && source[index + 1] === "/") {
      while (current() !== "\n" && current() !== "\0") {
        advance();
      }
      continue;
    }

    const tokenLine = line;
    const tokenColumn = column;
    const tokenOffset = index;

    if (isIdentifierStart(char)) {
      let lexeme = advance();
      while (isIdentifierPart(current())) {
        lexeme += advance();
      }
      if (lexeme === "true" || lexeme === "false") {
        addToken("boolean", lexeme, tokenLine, tokenColumn, tokenOffset);
      } else {
        addToken("identifier", lexeme, tokenLine, tokenColumn, tokenOffset);
      }
      continue;
    }

    if (isDigit(char)) {
      let lexeme = advance();
      while (isDigit(current())) {
        lexeme += advance();
      }
      if (current() === "." && isDigit(source[index + 1] ?? "")) {
        lexeme += advance();
        while (isDigit(current())) {
          lexeme += advance();
        }
      }
      addToken("number", lexeme, tokenLine, tokenColumn, tokenOffset);
      continue;
    }

    if (char === '"') {
      advance();
      let lexeme = "";
      while (current() !== '"' && current() !== "\0") {
        if (current() === "\\") {
          advance();
          const escaped = advance();
          if (escaped === '"') {
            lexeme += '"';
          } else if (escaped === "n") {
            lexeme += "\n";
          } else if (escaped === "t") {
            lexeme += "\t";
          } else {
            lexeme += escaped;
          }
          continue;
        }
        lexeme += advance();
      }
      if (current() !== '"') {
        diagnostics.error("AIPL100", "Unterminated string literal.", cloneLocation(tokenLine, tokenColumn, tokenOffset));
      } else {
        advance();
        addToken("string", lexeme, tokenLine, tokenColumn, tokenOffset);
      }
      continue;
    }

    const singleTokens: Record<string, TokenKind> = {
      "{": "lbrace",
      "}": "rbrace",
      "(": "lparen",
      ")": "rparen",
      "[": "lbracket",
      "]": "rbracket",
      ",": "comma",
      "=": "equals",
      ".": "dot"
    };

    const tokenKind = singleTokens[char];
    if (tokenKind) {
      advance();
      addToken(tokenKind, char, tokenLine, tokenColumn, tokenOffset);
      continue;
    }

    diagnostics.error("AIPL101", `Unexpected character '${char}'.`, cloneLocation(tokenLine, tokenColumn, tokenOffset));
    advance();
  }

  tokens.push({ kind: "eof", lexeme: "", location: cloneLocation(line, column, index) });
  return { tokens, diagnostics: diagnostics.toArray() };
}

class Parser {
  private index = 0;
  private readonly diagnostics = new DiagnosticBag();

  constructor(private readonly tokens: Token[]) {}

  parseDocument(): PolicyDocument | undefined {
    const policyKeyword = this.consumeIdentifier("policy", "Expected 'policy' at the beginning of the file.");
    if (!policyKeyword) {
      return undefined;
    }

    const policyNameToken = this.consume("string", "Expected policy name string.");
    if (!policyNameToken) {
      return undefined;
    }

    if (!this.consume("lbrace", "Expected '{' after policy name.")) {
      return undefined;
    }

    let schemaVersion: string | undefined;
    let version: string | undefined;
    let defaultEffect: Effect | undefined;
    const rules: PolicyRule[] = [];
    const agenticBlocks: AgenticBlock[] = [];

    while (!this.check("rbrace") && !this.check("eof")) {
      if (this.matchIdentifier("schema_version") || this.matchIdentifier("schemaVersion")) {
        this.consume("equals", "Expected '=' after schema_version.");
        const value = this.consume("string", "Expected schema_version string.");
        if (value) {
          schemaVersion = value.lexeme;
        }
        continue;
      }

      if (this.matchIdentifier("version")) {
        this.consume("equals", "Expected '=' after version.");
        const value = this.consume("string", "Expected version string.");
        if (value) {
          version = value.lexeme;
        }
        continue;
      }

      if (this.matchIdentifier("default")) {
        this.consume("equals", "Expected '=' after default.");
        const value = this.consume("string", "Expected default effect string.");
        if (value) {
          if (value.lexeme === "allow" || value.lexeme === "deny") {
            defaultEffect = value.lexeme;
          } else {
            this.diagnostics.error("AIPL102", `Default effect must be 'allow' or 'deny', got '${value.lexeme}'.`, value.location);
          }
        }
        continue;
      }

      if (this.matchIdentifier("rule")) {
        const rule = this.parseRule();
        if (rule) {
          rules.push(rule);
        }
        continue;
      }

      if (this.check("identifier") && this.isAgenticBlockKind(this.peek().lexeme)) {
        const kindToken = this.advance();
        const block = this.parseAgenticBlock(kindToken.lexeme as AgenticBlockKind, kindToken.location);
        if (block) {
          agenticBlocks.push(block);
        }
        continue;
      }

      this.diagnostics.error("AIPL103", `Unexpected token '${this.peek().lexeme || this.peek().kind}' in policy body.`, this.peek().location);
      this.advance();
    }

    this.consume("rbrace", "Expected closing '}' for policy block.");

    if (!version) {
      this.diagnostics.error("AIPL104", "Policy is missing required 'version'.", policyKeyword.location);
    }

    if (!defaultEffect) {
      this.diagnostics.error("AIPL105", "Policy is missing required 'default'.", policyKeyword.location);
    }

    if (!version || !defaultEffect) {
      return undefined;
    }

    return {
      schemaVersion: schemaVersion ?? (agenticBlocks.length > 0 ? "aipl.v1" : "aipl.v0"),
      policyName: policyNameToken.lexeme,
      version,
      defaultEffect,
      rules,
      agenticBlocks
    };
  }

  getDiagnostics(): ReturnType<DiagnosticBag["toArray"]> {
    return this.diagnostics.toArray();
  }

  private parseRule(): PolicyRule | undefined {
    const name = this.consume("string", "Expected rule name string.");
    if (!name) {
      return undefined;
    }

    if (!this.consume("lbrace", "Expected '{' after rule name.")) {
      return undefined;
    }

    let effect: Effect | undefined;
    let target: RuleTarget | undefined;
    let when: ConditionExpression | undefined;
    let require: Requirement[] = [];
    let reason: string | undefined;
    let tags: string[] = [];

    while (!this.check("rbrace") && !this.check("eof")) {
      if (this.matchIdentifier("effect")) {
        this.consume("equals", "Expected '=' after effect.");
        const value = this.consume("string", "Expected effect string.");
        if (value) {
          if (value.lexeme === "allow" || value.lexeme === "deny") {
            effect = value.lexeme;
          } else {
            this.diagnostics.error("AIPL106", `Effect must be 'allow' or 'deny', got '${value.lexeme}'.`, value.location);
          }
        }
        continue;
      }

      if (this.matchIdentifier("target")) {
        target = this.parseTargetBlock();
        continue;
      }

      if (this.matchIdentifier("when")) {
        this.consume("equals", "Expected '=' after when.");
        const expr = this.parseConditionExpression();
        if (expr) {
          when = expr;
        }
        continue;
      }

      if (this.matchIdentifier("require")) {
        this.consume("equals", "Expected '=' after require.");
        require = this.parseRequirementsArray();
        continue;
      }

      if (this.matchIdentifier("reason")) {
        this.consume("equals", "Expected '=' after reason.");
        const value = this.consume("string", "Expected reason string.");
        if (value) {
          reason = value.lexeme;
        }
        continue;
      }

      if (this.matchIdentifier("tags")) {
        this.consume("equals", "Expected '=' after tags.");
        tags = this.parseStringArray();
        continue;
      }

      this.diagnostics.error("AIPL107", `Unexpected token '${this.peek().lexeme || this.peek().kind}' in rule body.`, this.peek().location);
      this.advance();
    }

    this.consume("rbrace", "Expected closing '}' for rule block.");

    if (!effect) {
      this.diagnostics.error("AIPL108", `Rule '${name.lexeme}' is missing required 'effect'.`, name.location);
    }

    if (!target) {
      this.diagnostics.error("AIPL109", `Rule '${name.lexeme}' is missing required 'target'.`, name.location);
    }

    if (!effect || !target) {
      return undefined;
    }

    return {
      name: name.lexeme,
      effect,
      target,
      when,
      require,
      reason,
      tags,
      sourceLocation: name.location
    };
  }

  private parseTargetBlock(): RuleTarget | undefined {
    if (!this.consume("lbrace", "Expected '{' after target.")) {
      return undefined;
    }

    let actions: string[] | undefined;
    let resources: string[] | undefined;

    while (!this.check("rbrace") && !this.check("eof")) {
      if (this.matchIdentifier("actions")) {
        this.consume("equals", "Expected '=' after actions.");
        actions = this.parseStringArray();
        continue;
      }
      if (this.matchIdentifier("resources")) {
        this.consume("equals", "Expected '=' after resources.");
        resources = this.parseStringArray();
        continue;
      }
      this.diagnostics.error("AIPL110", `Unexpected token '${this.peek().lexeme || this.peek().kind}' in target block.`, this.peek().location);
      this.advance();
    }

    this.consume("rbrace", "Expected closing '}' for target block.");

    if (!actions || actions.length === 0) {
      this.diagnostics.error("AIPL111", "Target requires at least one action.", this.peek().location);
    }

    if (!resources || resources.length === 0) {
      this.diagnostics.error("AIPL112", "Target requires at least one resource.", this.peek().location);
    }

    if (!actions || !resources || actions.length === 0 || resources.length === 0) {
      return undefined;
    }

    return { actions, resources };
  }

  private parseStringArray(): string[] {
    const values: string[] = [];
    if (!this.consume("lbracket", "Expected '[' to start array.")) {
      return values;
    }

    while (!this.check("rbracket") && !this.check("eof")) {
      const value = this.consume("string", "Expected string element.");
      if (value) {
        values.push(value.lexeme);
      }
      if (!this.match("comma")) {
        break;
      }
    }

    this.consume("rbracket", "Expected closing ']' for array.");
    return values;
  }

  private parseRequirementsArray(): Requirement[] {
    const values: Requirement[] = [];
    if (!this.consume("lbracket", "Expected '[' to start requirements array.")) {
      return values;
    }

    while (!this.check("rbracket") && !this.check("eof")) {
      const requirement = this.parseRequirement();
      if (requirement) {
        values.push(requirement);
      }
      if (!this.match("comma")) {
        break;
      }
    }

    this.consume("rbracket", "Expected closing ']' for requirements array.");
    return values;
  }

  private parseRequirement(): Requirement | undefined {
    const fn = this.consume("identifier", "Expected requirement function.");
    if (!fn) {
      return undefined;
    }

    this.consume("lparen", "Expected '(' after requirement function.");
    const arg = this.consumeAny(["string", "identifier"], "Expected requirement argument.");
    this.consume("rparen", "Expected ')' after requirement argument.");
    if (!arg) {
      return undefined;
    }

    if (fn.lexeme === "approval") {
      return { kind: "approval", mode: arg.lexeme };
    }

    if (fn.lexeme === "audit") {
      return { kind: "audit", level: arg.lexeme };
    }

    if (fn.lexeme === "max_risk") {
      if (["low", "medium", "high", "critical"].includes(arg.lexeme)) {
        return { kind: "max_risk", level: arg.lexeme as RiskLevel };
      }
      this.diagnostics.error("AIPL113", `Invalid max_risk level '${arg.lexeme}'.`, arg.location);
      return undefined;
    }

    this.diagnostics.error("AIPL114", `Unknown requirement '${fn.lexeme}'.`, fn.location);
    return undefined;
  }

  private parseConditionExpression(): ConditionExpression | undefined {
    const fn = this.consume("identifier", "Expected condition function.");
    if (!fn) {
      return undefined;
    }

    this.consume("lparen", "Expected '(' after condition function.");

    if (fn.lexeme === "all" || fn.lexeme === "any") {
      const operands: ConditionExpression[] = [];
      while (!this.check("rparen") && !this.check("eof")) {
        const operand = this.parseConditionExpression();
        if (operand) {
          operands.push(operand);
        }
        if (!this.match("comma")) {
          break;
        }
      }
      this.consume("rparen", "Expected ')' after condition operands.");
      return { kind: fn.lexeme, operands };
    }

    if (fn.lexeme === "not") {
      const operand = this.parseConditionExpression();
      this.consume("rparen", "Expected ')' after not operand.");
      if (!operand) {
        return undefined;
      }
      return { kind: "not", operand };
    }

    if (["eq", "neq", "in", "contains", "lt", "lte", "gt", "gte"].includes(fn.lexeme)) {
      const left = this.parseValueExpression();
      this.consume("comma", "Expected ',' between comparison operands.");
      const right = this.parseValueExpression();
      this.consume("rparen", "Expected ')' after comparison operands.");
      if (!left || !right) {
        return undefined;
      }
      return {
        kind: "comparison",
        operator: fn.lexeme as ConditionExpression extends { kind: "comparison"; operator: infer Operator } ? Operator : never,
        left,
        right
      };
    }

    this.diagnostics.error("AIPL115", `Unknown condition function '${fn.lexeme}'.`, fn.location);
    while (!this.check("rparen") && !this.check("eof")) {
      this.advance();
    }
    this.consume("rparen", "Expected ')' after condition function.");
    return undefined;
  }

  private parseValueExpression(): ValueExpression | undefined {
    if (this.check("string")) {
      return { kind: "string", value: this.advance().lexeme };
    }
    if (this.check("number")) {
      return { kind: "number", value: Number(this.advance().lexeme) };
    }
    if (this.check("boolean")) {
      return { kind: "boolean", value: this.advance().lexeme === "true" };
    }
    if (this.check("lbracket")) {
      this.advance();
      const items: ValueExpression[] = [];
      while (!this.check("rbracket") && !this.check("eof")) {
        const item = this.parseValueExpression();
        if (item) {
          items.push(item);
        }
        if (!this.match("comma")) {
          break;
        }
      }
      this.consume("rbracket", "Expected closing ']' for value array.");
      return { kind: "array", items };
    }
    if (this.check("identifier")) {
      const path = [this.advance().lexeme];
      while (this.match("dot")) {
        const segment = this.consume("identifier", "Expected identifier after '.'.");
        if (!segment) {
          return undefined;
        }
        path.push(segment.lexeme);
      }
      return { kind: "reference", path };
    }

    this.diagnostics.error("AIPL116", `Expected value expression but got '${this.peek().lexeme || this.peek().kind}'.`, this.peek().location);
    return undefined;
  }

  private parseAgenticBlock(kind: AgenticBlockKind, location: SourceLocation): AgenticBlock | undefined {
    const name = this.consumeAny(["string", "identifier"], `Expected ${kind} name.`);
    if (!name) {
      return undefined;
    }

    if (!this.consume("lbrace", `Expected '{' after ${kind} name.`)) {
      return undefined;
    }

    const fields = this.parseGenericObjectBody(kind);
    return {
      kind,
      name: name.lexeme,
      fields,
      sourceLocation: location
    };
  }

  private parseGenericObjectBody(contextName: string): Record<string, AiplValue> {
    const fields: Record<string, AiplValue> = {};

    while (!this.check("rbrace") && !this.check("eof")) {
      const key = this.consume("identifier", `Expected field name inside ${contextName}.`);
      if (!key) {
        this.advance();
        continue;
      }

      if (this.check("lbrace")) {
        this.advance();
        fields[key.lexeme] = this.parseGenericObjectBody(key.lexeme);
        continue;
      }

      this.consume("equals", `Expected '=' after field '${key.lexeme}'.`);
      const value = this.parseGenericValue();
      if (value !== undefined) {
        fields[key.lexeme] = value;
      }
    }

    this.consume("rbrace", `Expected closing '}' for ${contextName}.`);
    return fields;
  }

  private parseGenericValue(): AiplValue | undefined {
    if (this.check("string")) {
      return this.advance().lexeme;
    }
    if (this.check("number")) {
      return Number(this.advance().lexeme);
    }
    if (this.check("boolean")) {
      return this.advance().lexeme === "true";
    }
    if (this.check("identifier")) {
      const path = [this.advance().lexeme];
      while (this.match("dot")) {
        const segment = this.consume("identifier", "Expected identifier after '.'.");
        if (!segment) {
          return undefined;
        }
        path.push(segment.lexeme);
      }
      return path.join(".");
    }
    if (this.check("lbracket")) {
      this.advance();
      const values: AiplPrimitive[] = [];
      while (!this.check("rbracket") && !this.check("eof")) {
        const value = this.parseGenericValue();
        if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
          values.push(value);
        } else if (value !== undefined) {
          this.diagnostics.error("AIPL120", "AIPL v1 arrays currently accept only scalar string, number, boolean, or identifier values.", this.peek().location);
        }
        if (!this.match("comma")) {
          break;
        }
      }
      this.consume("rbracket", "Expected closing ']' for array.");
      return values;
    }

    this.diagnostics.error("AIPL121", `Expected AIPL v1 value but got '${this.peek().lexeme || this.peek().kind}'.`, this.peek().location);
    return undefined;
  }

  private isAgenticBlockKind(value: string): value is AgenticBlockKind {
    return [
      "ai_system",
      "agent",
      "tool",
      "data_source",
      "action",
      "approval_workflow",
      "evidence_policy",
      "memory_policy",
      "incident_policy",
      "deployment",
      "regulatory_profile"
    ].includes(value);
  }

  private match(kind: TokenKind): boolean {
    if (!this.check(kind)) {
      return false;
    }
    this.advance();
    return true;
  }

  private matchIdentifier(identifier: string): boolean {
    if (!this.check("identifier") || this.peek().lexeme !== identifier) {
      return false;
    }
    this.advance();
    return true;
  }

  private consume(kind: TokenKind, message: string): Token | undefined {
    if (this.check(kind)) {
      return this.advance();
    }
    this.diagnostics.error("AIPL117", message, this.peek().location);
    return undefined;
  }

  private consumeAny(kinds: TokenKind[], message: string): Token | undefined {
    for (const kind of kinds) {
      if (this.check(kind)) {
        return this.advance();
      }
    }
    this.diagnostics.error("AIPL118", message, this.peek().location);
    return undefined;
  }

  private consumeIdentifier(identifier: string, message: string): Token | undefined {
    if (this.check("identifier") && this.peek().lexeme === identifier) {
      return this.advance();
    }
    this.diagnostics.error("AIPL119", message, this.peek().location);
    return undefined;
  }

  private check(kind: TokenKind): boolean {
    return this.peek().kind === kind;
  }

  private peek(): Token {
    return this.tokens[this.index] ?? this.tokens[this.tokens.length - 1];
  }

  private advance(): Token {
    const token = this.peek();
    if (token.kind !== "eof") {
      this.index += 1;
    }
    return token;
  }
}

export function parsePolicySource(source: string): ParseResult {
  const lexical = tokenize(source);
  const parser = new Parser(lexical.tokens);
  const policy = parser.parseDocument();
  const diagnostics = [...lexical.diagnostics, ...parser.getDiagnostics()];
  if (!policy || diagnostics.some((item) => item.severity === "error")) {
    return { diagnostics };
  }
  return { policy, diagnostics };
}
