# AIPC Python Runtime Contract

Dependency-free Python client for the HTTP PDP.

```python
from aipc_runtime import AipcPdpClient, RuntimeInput

client = AipcPdpClient("http://127.0.0.1:4010")
client.enforce(RuntimeInput(action="mcp_read_tool_call", resource="approved_mcp_gateway"), lambda: "ok")
```

Production integrations should configure TLS, request identity, timeout budgets, and fail-closed behavior for critical actions.
