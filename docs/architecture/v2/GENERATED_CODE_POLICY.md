# Generated code policy

- Schemas in `protocols/` are authoritative machine contracts.
- Generated clients must be written only under an explicit `generated/` directory and must record generator version and source schema hash.
- Generated files are never edited by hand.
- A schema change invalidates only the producer, registered consumers, and generated clients listed in the dependency manifest.
- E01 uses handwritten clients deliberately; it establishes the protocol before introducing a generator.

