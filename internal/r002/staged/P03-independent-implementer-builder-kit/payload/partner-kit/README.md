# AIPC Partner Kit - Reference Edition

PT-BR: use `python conformance/runner.py adapter-kit/sample_adapter.py conformance/cases conformance/profile.json result.json`. O adapter recebe `aipc.conformance.invocation.v2` via stdin e responde `aipc.conformance.response.v2` via stdout. O resultado limita a claim ao profile executado.

EN-US: run `python conformance/runner.py adapter-kit/sample_adapter.py conformance/cases conformance/profile.json result.json`. The adapter receives `aipc.conformance.invocation.v2` on stdin and returns `aipc.conformance.response.v2` on stdout. The result limits any claim to the executed profile.

This kit contains public protocols only. It contains no privileged connector, customer inventory, private valuation, endorsement, or production High-Assurance certification.
