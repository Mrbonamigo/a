export type DiagnosticSeverity = "error" | "warning" | "info";

export interface SourceLocation {
  line: number;
  column: number;
  offset: number;
}

export interface Diagnostic {
  code: string;
  severity: DiagnosticSeverity;
  message: string;
  location?: SourceLocation;
}

export interface CompileReport {
  summary: string;
  sourceName?: string;
  diagnostics: Diagnostic[];
}

export class DiagnosticBag {
  private readonly items: Diagnostic[] = [];

  add(diagnostic: Diagnostic): void {
    this.items.push(diagnostic);
  }

  error(code: string, message: string, location?: SourceLocation): void {
    this.add({ code, severity: "error", message, location });
  }

  warning(code: string, message: string, location?: SourceLocation): void {
    this.add({ code, severity: "warning", message, location });
  }

  info(code: string, message: string, location?: SourceLocation): void {
    this.add({ code, severity: "info", message, location });
  }

  get hasErrors(): boolean {
    return this.items.some((item) => item.severity === "error");
  }

  toArray(): Diagnostic[] {
    return [...this.items];
  }
}

export function summarizeDiagnostics(sourceName: string | undefined, diagnostics: Diagnostic[]): string {
  const errorCount = diagnostics.filter((item) => item.severity === "error").length;
  const warningCount = diagnostics.filter((item) => item.severity === "warning").length;
  const parts = [];
  if (sourceName) {
    parts.push(sourceName);
  }
  parts.push(`${errorCount} error(s)`);
  parts.push(`${warningCount} warning(s)`);
  return parts.join(" — ");
}
