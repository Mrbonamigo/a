# Versioning rules

- Protocol identifiers use stable names such as `aipc.compile.v1`; breaking field or semantic changes require a new major protocol identifier.
- Additive fields require consumers to tolerate unknown fields only when the schema explicitly permits them. E01 compile contracts are closed.
- The C ABI exports versioned behavior through the JSON schema identifier. Symbol changes require a new ABI major.
- Node process transport and compile semantics are versioned separately.
- Human messages may change without altering stable diagnostic codes.
- A public contract change invalidates registered producers, generated clients, and consumers; internal implementation changes do not.

