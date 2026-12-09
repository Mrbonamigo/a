use std::ffi::{CStr, CString, c_char};

use aipc_node_core::{NodeConfig, PostgresStore};
use aipc_protocol::{COMPILE_PROTOCOL_VERSION, CompileRequest, CompileResult, Diagnostic};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aipc_compile_json(request_json: *const c_char) -> *mut c_char {
    let response = if request_json.is_null() {
        protocol_failure("ffi-null", "AIPC-FFI-0001", "The request pointer is null.")
    } else {
        let request_text = unsafe { CStr::from_ptr(request_json) }.to_string_lossy();
        match serde_json::from_str::<CompileRequest>(&request_text) {
            Ok(request) => aipl_compiler::compile(&request),
            Err(error) => protocol_failure("ffi-invalid-json", "AIPC-FFI-0002", &error.to_string()),
        }
    };
    let serialized =
        serde_json::to_string(&response).expect("CompileResult serialization is infallible");
    CString::new(serialized)
        .expect("JSON contains no NUL")
        .into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aipc_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aipc_node_health_json() -> *mut c_char {
    let serialized = NodeConfig::from_env()
        .and_then(PostgresStore::new)
        .and_then(|store| store.health())
        .and_then(|health| {
            serde_json::to_string(&health)
                .map_err(|error| aipc_node_core::NodeError::Contract(error.to_string()))
        })
        .unwrap_or_else(|error| {
            serde_json::json!({"status":"error","detail":error.to_string()}).to_string()
        });
    CString::new(serialized)
        .expect("JSON contains no NUL")
        .into_raw()
}

fn protocol_failure(request_id: &str, code: &str, message: &str) -> CompileResult {
    CompileResult {
        schema_version: COMPILE_PROTOCOL_VERSION.into(),
        request_id: request_id.into(),
        ok: false,
        source_name: "<ffi>".into(),
        source_fingerprint:
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        policies: Vec::new(),
        diagnostics: vec![Diagnostic {
            code: code.into(),
            severity: "error".into(),
            message: message.into(),
            line: 1,
            column: 1,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_round_trip_compiles_policy() {
        let request = CString::new(
            r#"{"schemaVersion":"aipc.compile.v1","requestId":"ffi-1","locale":"en-US","sourceName":"ffi.aipl","source":"policy ffi_sample { effect permit }"}"#,
        )
        .unwrap();
        let pointer = unsafe { aipc_compile_json(request.as_ptr()) };
        let response = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        unsafe { aipc_string_free(pointer) };
        let parsed: CompileResult = serde_json::from_str(&response).unwrap();
        assert!(parsed.ok);
    }

    #[test]
    fn node_health_abi_returns_json() {
        let pointer = aipc_node_health_json();
        let response = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        unsafe { aipc_string_free(pointer) };
        let parsed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert!(parsed.get("status").is_some());
        if std::env::var("AIPC_E08_TEST").as_deref() == Ok("1") {
            assert_eq!(parsed["status"], "ready");
            assert_eq!(parsed["databaseAuthoritative"], true);
            assert_eq!(parsed["database"], "aipc_e08");
        }
    }
}
