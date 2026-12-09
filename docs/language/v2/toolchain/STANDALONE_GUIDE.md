# AIPL 2 standalone toolchain

The public toolchain is the same language boundary used by product surfaces. Workbench has no private parser, semantic rule, migration route, or privileged compiler API.

## PT-BR

Use `aipc-cli --locale=pt-BR help` para listar os comandos. O fluxo independente é: editar um `.aipl`, executar `fmt`, `check`, `expand`, `witness`, `verify` e `migrate`. `conformance` fecha syntax, migration e semantics em uma execução. Technical English de keywords, effects, APIs, schemas, reason codes e commands não é traduzido.

Configure o editor para iniciar `aipl-lsp` por stdio com `AIPC_LOCALE=pt-BR`. O servidor publica diagnostics, completions, hover, formatting e semantic tokens.

## EN-US

Use `aipc-cli --locale=en-US help` to list commands. The standalone path is: edit an `.aipl`, run `fmt`, `check`, `expand`, `witness`, `verify`, and `migrate`. `conformance` closes syntax, migration, and semantics in one run.

Configure the editor to start `aipl-lsp` over stdio with `AIPC_LOCALE=en-US`. The server publishes diagnostics, completions, hover, formatting, and semantic tokens.

## Public boundary

Both executables depend only on public Rust crates and versioned JSON/LSP contracts. No Workbench assembly or UI process is required.
