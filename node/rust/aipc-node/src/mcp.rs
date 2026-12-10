//! `POST /v2/mcp/tool-calls`: decisions for MCP tool calls as a gateway saw them.

use super::*;

/// An MCP `tools/call` as a gateway sees it. The Node, not the gateway, turns it into a
/// decision request, so every gateway names actions and hashes tool schemas the same way.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpToolCallInput {
    pub(crate) policy_id: String,
    #[serde(default)]
    pub(crate) expected_policy_hash: Option<String>,
    pub(crate) charter_id: String,
    pub(crate) principal_id: String,
    /// The gateway's name for the MCP server (letters, digits, `_`, `-`).
    pub(crate) server: String,
    /// The tool name as the server lists it.
    pub(crate) tool: String,
    /// `arguments` of the `tools/call` request.
    #[serde(default)]
    pub(crate) arguments: Value,
    /// The tool exactly as the server lists it now in `tools/list`: `name`, `description`,
    /// `inputSchema`, `title`, `annotations`, `outputSchema` and anything else it carries.
    /// The model reads all of it, so all of it is hashed: a description rewritten after review
    /// (tool poisoning) changes the hash as surely as a changed parameter.
    pub(crate) tool_definition: Value,
    /// Hash of the definition that was reviewed, from the gateway's registry. When present the
    /// Node computes `context.tool_schema_pinned`; when absent that fact is unknown.
    #[serde(default)]
    pub(crate) reviewed_tool_schema_hash: Option<String>,
    /// The gateway's id for this call; a retry with the same id returns the same decision.
    pub(crate) call_id: String,
    #[serde(default)]
    pub(crate) resource: Option<String>,
    #[serde(default)]
    pub(crate) context: Value,
    #[serde(default)]
    pub(crate) resource_attributes: Value,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpToolCallOutput {
    /// What the gateway does next: `forward`, `await_approval` or `refuse`.
    pub(crate) outcome: &'static str,
    pub(crate) action: String,
    pub(crate) resource: String,
    pub(crate) tool_schema_hash: String,
    pub(crate) decision: aipc_decision::DecisionEnvelope,
    pub(crate) self_check: aipc_decision::DecisionSelfCheck,
}

/// `sha256:` over the RFC 8785 canonical JSON of the whole tool definition. The same function
/// is `toolDefinitionHash` in `packages/node-client`, which gateways use to build their
/// registry of reviewed tools.
pub(crate) fn mcp_tool_definition_hash(tool: &str, definition: &Value) -> Result<String, ApiError> {
    let Value::Object(fields) = definition else {
        return Err(ApiError::unprocessable("toolDefinition must be an object"));
    };
    if fields.get("name").and_then(Value::as_str) != Some(tool) {
        return Err(ApiError::unprocessable(
            "toolDefinition.name must be the tool being called",
        ));
    }
    if !fields.get("inputSchema").is_some_and(Value::is_object) {
        return Err(ApiError::unprocessable(
            "toolDefinition.inputSchema must be an object",
        ));
    }
    Ok(aipc_crypto::canonical_sha256(definition))
}

pub(crate) fn mcp_action(server: &str, tool: &str) -> Result<String, ApiError> {
    let plain = |text: &str, dots: bool| {
        !text.is_empty()
            && text.len() <= 128
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || (dots && c == '.'))
    };
    // No dot in the server name: the segment after `mcp.` is always the server, so a tool
    // called `files.read` on server `a` can never pass for tool `read` on server `a.files`.
    if !plain(server, false) {
        return Err(ApiError::unprocessable(
            "server must be 1-128 characters of letters, digits, `_` or `-`",
        ));
    }
    if !plain(tool, true) {
        return Err(ApiError::unprocessable(
            "tool must be 1-128 characters of letters, digits, `_`, `-` or `.`",
        ));
    }
    Ok(format!("mcp.{server}.{tool}"))
}

pub(crate) fn decide_mcp_tool_call<B: NodeBackend + ?Sized>(
    backend: &B,
    engine: &DecisionEngine,
    call: McpToolCallInput,
) -> Result<McpToolCallOutput, ApiError> {
    let action = mcp_action(&call.server, &call.tool)?;
    if call.call_id.is_empty() || call.call_id.len() > 200 {
        return Err(ApiError::unprocessable("callId must be 1-200 characters"));
    }
    let tool_schema_hash = mcp_tool_definition_hash(&call.tool, &call.tool_definition)?;
    let mut context = match call.context {
        Value::Null => serde_json::Map::new(),
        Value::Object(map) => map,
        _ => return Err(ApiError::unprocessable("context must be an object")),
    };
    // Whether the schema is the reviewed one is computed here, never taken from the caller.
    context.remove("tool_schema_pinned");
    if let Some(reviewed) = &call.reviewed_tool_schema_hash {
        context.insert(
            "tool_schema_pinned".into(),
            Value::Bool(reviewed == &tool_schema_hash),
        );
    }
    let resource = call
        .resource
        .unwrap_or_else(|| format!("mcp/{}/{}", call.server, call.tool));
    let call_key = format!("mcp:{}:{}", call.principal_id, call.call_id);
    let request = DecisionRequest {
        request_id: call.call_id,
        principal_id: call.principal_id,
        charter_id: call.charter_id,
        action: action.clone(),
        resource: resource.clone(),
        payload: if call.arguments.is_null() {
            json!({})
        } else {
            call.arguments
        },
        tool_schema_hash: tool_schema_hash.clone(),
        nonce: call_key.clone(),
        idempotency_key: call_key,
        requested_at_epoch: now_epoch(),
        context: Value::Object(context),
        resource_attributes: call.resource_attributes,
    };
    let output = issue_decision(
        backend,
        engine,
        DecisionApiInput {
            request,
            policy_id: call.policy_id,
            expected_policy_hash: call.expected_policy_hash,
        },
    )?;
    let outcome = match output.decision.effect {
        aipc_decision::DecisionEffect::Permit => "forward",
        // A gateway cannot apply a transformation it does not know; forwarding the original
        // arguments would ignore the decision, so the call does not go through.
        aipc_decision::DecisionEffect::Defer => "await_approval",
        _ => "refuse",
    };
    Ok(McpToolCallOutput {
        outcome,
        action,
        resource,
        tool_schema_hash,
        decision: output.decision,
        self_check: output.self_check,
    })
}
