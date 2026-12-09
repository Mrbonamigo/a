# AIPC Command Center UI Surface

This folder defines the buyer-grade Command Center surface for PACK-15.

The preview is intentionally dependency-light in this pack: the generated HTML proves screen structure, navigation, metrics, explanations and exports without adding a frontend toolchain before the enterprise hardening pack.

Future implementation can mount the same `CommandCenterModel` contract in React, Next.js, Vue or another UI shell while preserving the buyer-facing screen semantics.
