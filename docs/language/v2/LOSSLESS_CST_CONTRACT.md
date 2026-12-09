# AIPL 2 lossless CST contract

The source is authoritative. Lexing records UTF-8 byte offsets plus one-based line and Unicode-scalar columns. Whitespace, line endings, comments, documentation comments, punctuation, unknown characters, and incomplete constructs remain as tokens.

`print_lossless(parse(source))` must reproduce the exact source bytes for valid and malformed input. The CST groups delimiters without assigning governance meaning. Typed declarations, normalization, effects, authority, evidence, and semantic shortcuts belong to E05 or later.

Recovery diagnostics have stable machine codes. Human messages use the shared PT-BR/EN-US catalog; locale never changes ranges, tokenization, or diagnostic codes.
