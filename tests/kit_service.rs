//! Contract & wire-framing tests for the `benixos-agent` Kit service entry point.
#![forbid(unsafe_code)]

use std::io::Cursor;

use errand_kit::kit_service::{serve_stream, AgentKitService, OPS, REQUEST_VERSION};
use serde_json::Value;

fn encode_req(op: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + op.len() + payload.len());
    body.push(REQUEST_VERSION);
    body.push(op.len() as u8);
    body.extend_from_slice(op.as_bytes());
    body.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn decode_replies(mut buf: &[u8]) -> Result<Vec<Value>, serde_json::Error> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        buf = &buf[4..];
        let v: Value = serde_json::from_slice(&buf[..len])?;
        out.push(v);
        buf = &buf[len..];
    }
    Ok(out)
}

#[test]
fn mandatory_and_agent_ops_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_req("describe", b""));
    wire.extend_from_slice(&encode_req("health", b""));
    wire.extend_from_slice(&encode_req("doctor.list", b""));
    wire.extend_from_slice(&encode_req("doctor.run", br#"{"id":"sandbox-policy"}"#));
    wire.extend_from_slice(&encode_req("agent.risks", b""));
    wire.extend_from_slice(&encode_req("agent.validate", br#"{"risk":"L3"}"#));
    wire.extend_from_slice(&encode_req("shutdown", br#"{"grace_ms":3000}"#));

    let mut reader = Cursor::new(wire);
    let mut out = Vec::new();
    let mut svc = AgentKitService::new();
    serve_stream(&mut reader, &mut out, &mut svc)?;

    let replies = decode_replies(&out)?;
    assert_eq!(replies.len(), 7);
    assert_eq!(replies[0]["data"]["kit"], "agent");
    assert_eq!(replies[0]["data"]["hearth"], "benixos.agent/1");
    let ops: Vec<&str> = replies[0]["data"]["ops"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(ops, OPS);
    assert_eq!(replies[1]["data"]["status"], "ok");
    let expected_sandbox_status = if cfg!(feature = "test-sandbox") {
        "warn"
    } else {
        "pass"
    };
    assert_eq!(replies[3]["data"]["status"], expected_sandbox_status);
    assert_eq!(
        replies[4]["data"]["risks"].as_array().map(Vec::len),
        Some(4)
    );
    assert_eq!(replies[5]["data"]["automatic_allowed"], false);
    assert_eq!(replies[6]["data"]["ok"], true);
    Ok(())
}
