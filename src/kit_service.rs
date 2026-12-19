//! BenixOS Kit service contract for Errand Kit (`benixos.agent/1`, line 0.2 row 10).
//!
//! Speaks the `benix-runtime` v1 length-prefixed request/reply framing over the pre-opened endpoint
//! (`BENIX_ENDPOINT_FD=3`) with zero listening sockets, `#![forbid(unsafe_code)]`, zero
//! `unwrap`/`expect`/`panic`, and zero new third-party dependencies.
//!
//! Mandatory ops: `describe`, `health`, `doctor.list`, `doctor.run`, `shutdown`.
//! Agent domain ops: `agent.status`, `agent.risks`, `agent.validate`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{self, Read, Write};

use serde_json::{json, Value};

use crate::contract::{Risk, SCHEMA_VERSION};

/// Frame cap matching `benix-runtime::FRAME_CAP` (1 MiB, node contract X13).
pub const FRAME_CAP: usize = 1 << 20;
/// Maximum request body accepted by this service (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum op name length (`benix-kit-service::MAX_OP`).
pub const MAX_OP_BYTES: usize = 128;
/// Maximum shutdown grace honored (`benix-kit-service::MAX_GRACE_MS`).
pub const MAX_GRACE_MS: u64 = 30_000;
/// Request framing version (`benix-runtime::REQUEST_VERSION`).
pub const REQUEST_VERSION: u8 = 1;

/// Sorted list of all ops this service answers (matches `kit.toml` exactly).
pub const OPS: &[&str] = &[
    "agent.risks",
    "agent.status",
    "agent.validate",
    "describe",
    "doctor.list",
    "doctor.run",
    "health",
    "shutdown",
];

/// Outcome of dispatching a single request frame.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Serialized JSON reply envelope.
    pub bytes: Vec<u8>,
    /// True after a valid `shutdown` acknowledgement (the loop writes bytes, then exits).
    pub shutdown: bool,
}

/// Stateful dispatcher for `benixos.agent/1`.
#[derive(Debug, Default)]
pub struct AgentKitService {
    shutting_down: bool,
}

impl AgentKitService {
    /// Construct a new agent Kit service dispatcher.
    pub fn new() -> Self {
        Self {
            shutting_down: false,
        }
    }

    /// Dispatch a single `(op, payload)` request and return the wire-format JSON reply.
    pub fn dispatch(&mut self, op_bytes: &[u8], payload: &[u8]) -> Reply {
        if op_bytes.is_empty() || op_bytes.len() > MAX_OP_BYTES {
            return err_reply("unknown_op", "unknown op", false);
        }
        let Ok(op) = std::str::from_utf8(op_bytes) else {
            return err_reply("unknown_op", "unknown op", false);
        };
        if payload.len() > MAX_REQUEST_BYTES {
            return err_reply("too_large", "request exceeds size limit", false);
        }

        match op {
            "describe" => self.op_describe(payload),
            "health" => self.op_health(payload),
            "doctor.list" => self.op_doctor_list(payload),
            "doctor.run" => self.op_doctor_run(payload),
            "shutdown" => self.op_shutdown(payload),
            "agent.status" => self.op_agent_status(),
            "agent.risks" => self.op_agent_risks(),
            "agent.validate" => self.op_agent_validate(payload),
            _ => err_reply("unknown_op", "unknown op", false),
        }
    }

    fn op_describe(&self, payload: &[u8]) -> Reply {
        if !payload.is_empty() && payload != b"{}" && payload != b"null" {
            return err_reply("bad_request", "describe takes no payload", false);
        }
        ok_reply(
            "describe",
            json!({
                "kit": "agent",
                "version": env!("CARGO_PKG_VERSION"),
                "benixos": "0.2",
                "hearth": "benixos.agent/1",
                "ops": OPS,
                "verbs": [
                    { "name": "status", "op": "agent.status", "help": "Inspect agent service status and contract schema" },
                    { "name": "risks", "op": "agent.risks", "help": "List risk tiers and tool allowlists" },
                    { "name": "validate", "op": "agent.validate", "help": "Validate a task risk policy payload" }
                ],
                "checks": [
                    { "id": "contract-ready", "title": "Errand contract schema and risk policy active", "severity": "info" },
                    { "id": "sandbox-policy", "title": "Fail-closed sandbox policy enabled", "severity": "warn" }
                ],
                "state": {
                    "dir": "agent",
                    "partitions": ["household/shared"]
                }
            }),
        )
    }

    fn op_health(&self, payload: &[u8]) -> Reply {
        if !payload.is_empty() && payload != b"{}" && payload != b"null" {
            return err_reply("bad_request", "health takes no payload", false);
        }
        ok_reply(
            "health",
            json!({
                "status": "ok",
                "detail": format!("errand contract v{SCHEMA_VERSION} ready")
            }),
        )
    }

    fn op_doctor_list(&self, payload: &[u8]) -> Reply {
        if !payload.is_empty() && payload != b"{}" && payload != b"null" {
            return err_reply("bad_request", "doctor.list takes no payload", false);
        }
        ok_reply(
            "doctor.list",
            json!({
                "checks": [
                    { "id": "contract-ready", "title": "Errand contract schema and risk policy active", "severity": "info" },
                    { "id": "sandbox-policy", "title": "Fail-closed sandbox policy enabled", "severity": "warn" }
                ]
            }),
        )
    }

    fn op_doctor_run(&self, payload: &[u8]) -> Reply {
        let Ok(v) = serde_json::from_slice::<Value>(payload) else {
            return err_reply("bad_request", "invalid JSON payload", false);
        };
        let Some(obj) = v.as_object() else {
            return err_reply("bad_request", "expected JSON object", false);
        };
        if obj.len() != 1 || !obj.contains_key("id") {
            return err_reply("bad_request", "doctor.run takes only {id}", false);
        }
        let Some(id) = obj.get("id").and_then(Value::as_str) else {
            return err_reply("bad_request", "id must be a string", false);
        };
        match id {
            "contract-ready" => ok_reply(
                "doctor.run",
                json!({
                    "status": "pass",
                    "summary": "errand contract active",
                    "detail": format!("schema_version={SCHEMA_VERSION}, fail_closed_gates=true")
                }),
            ),
            "sandbox-policy" => {
                let test_sandbox = cfg!(feature = "test-sandbox");
                if test_sandbox {
                    ok_reply(
                        "doctor.run",
                        json!({
                            "status": "warn",
                            "summary": "test-sandbox feature compiled in",
                            "detail": "release builds must omit the test-sandbox feature"
                        }),
                    )
                } else {
                    ok_reply(
                        "doctor.run",
                        json!({
                            "status": "pass",
                            "summary": "verified sandbox required (test-sandbox compiled out)",
                            "detail": "workers require container or bubblewrap boundary"
                        }),
                    )
                }
            }
            _ => err_reply("unknown_check", "unknown check id", false),
        }
    }

    fn op_shutdown(&mut self, payload: &[u8]) -> Reply {
        let grace_ms = if payload.is_empty() || payload == b"{}" {
            0
        } else {
            let Ok(v) = serde_json::from_slice::<Value>(payload) else {
                return err_reply("bad_request", "invalid shutdown payload", false);
            };
            let Some(obj) = v.as_object() else {
                return err_reply("bad_request", "expected JSON object", false);
            };
            match obj.get("grace_ms") {
                Some(g) => match g.as_u64() {
                    Some(ms) => ms.min(MAX_GRACE_MS),
                    None => return err_reply("bad_request", "grace_ms must be u64", false),
                },
                None if obj.is_empty() => 0,
                None => return err_reply("bad_request", "unexpected shutdown key", false),
            }
        };
        self.shutting_down = true;
        let mut r = ok_reply(
            "shutdown",
            json!({
                "ok": true,
                "grace_ms": grace_ms
            }),
        );
        r.shutdown = true;
        r
    }

    fn op_agent_status(&self) -> Reply {
        ok_reply(
            "agent.status",
            json!({
                "schema_version": SCHEMA_VERSION,
                "shutting_down": self.shutting_down,
                "test_sandbox_enabled": cfg!(feature = "test-sandbox")
            }),
        )
    }

    fn op_agent_risks(&self) -> Reply {
        let risks = [Risk::L0, Risk::L1, Risk::L2, Risk::L3];
        let entries: Vec<Value> = risks
            .iter()
            .map(|r| {
                json!({
                    "risk": r.to_string(),
                    "tools_allowed": r.tools_allowed()
                })
            })
            .collect();
        ok_reply("agent.risks", json!({ "risks": entries }))
    }

    fn op_agent_validate(&self, payload: &[u8]) -> Reply {
        let Ok(v) = serde_json::from_slice::<Value>(payload) else {
            return err_reply("bad_request", "invalid JSON payload", false);
        };
        let Some(risk_str) = v.get("risk").and_then(Value::as_str) else {
            return err_reply("bad_request", "risk field (L0|L1|L2|L3) is required", false);
        };
        let risk = match risk_str {
            "L0" => Risk::L0,
            "L1" => Risk::L1,
            "L2" => Risk::L2,
            "L3" => Risk::L3,
            _ => return err_reply("bad_request", "unknown risk level", false),
        };
        ok_reply(
            "agent.validate",
            json!({
                "valid": true,
                "risk": risk.to_string(),
                "automatic_allowed": !matches!(risk, Risk::L3),
                "tools_allowed": risk.tools_allowed()
            }),
        )
    }
}

fn ok_reply(op: &str, data: Value) -> Reply {
    let bytes = serde_json::to_vec(&json!({
        "status": "ok",
        "op": op,
        "data": data
    }))
    .unwrap_or_else(|_| {
        br#"{"status":"error","code":"internal","message":"serialization failed","retryable":true}"#
            .to_vec()
    });
    Reply {
        bytes,
        shutdown: false,
    }
}

fn err_reply(code: &str, message: &str, retryable: bool) -> Reply {
    let bytes = serde_json::to_vec(&json!({
        "status": "error",
        "code": code,
        "message": message,
        "retryable": retryable
    }))
    .unwrap_or_else(|_| {
        br#"{"status":"error","code":"internal","message":"serialization failed","retryable":true}"#
            .to_vec()
    });
    Reply {
        bytes,
        shutdown: false,
    }
}

/// Serve the `benix-runtime` v1 framed protocol over `(reader, writer)` until `shutdown` or EOF.
pub fn serve_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    service: &mut AgentKitService,
) -> io::Result<()> {
    let mut hdr = [0u8; 4];
    loop {
        if !read_exact_or_eof(reader, &mut hdr)? {
            return Ok(());
        }
        let len = u32::from_be_bytes(hdr) as usize;
        let max_req_frame = MAX_REQUEST_BYTES + 2 + MAX_OP_BYTES;
        if len == 0 || len > max_req_frame.min(FRAME_CAP) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame length zero or exceeds cap",
            ));
        }
        let mut body = Vec::with_capacity(len.min(8 * 1024));
        let mut remaining = len;
        let mut chunk = [0u8; 8 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = reader.read(&mut chunk[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame body",
                ));
            }
            body.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }

        let reply = if body.len() < 2 {
            err_reply("bad_request", "truncated request header", false)
        } else if body[0] != REQUEST_VERSION {
            err_reply("bad_request", "unsupported request version", false)
        } else {
            let op_len = body[1] as usize;
            if op_len == 0 || op_len > MAX_OP_BYTES || body.len() < 2 + op_len {
                err_reply("bad_request", "invalid op length", false)
            } else {
                let op = &body[2..2 + op_len];
                let payload = &body[2 + op_len..];
                service.dispatch(op, payload)
            }
        };

        let out_len = u32::try_from(reply.bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply too large"))?;
        writer.write_all(&out_len.to_be_bytes())?;
        writer.write_all(&reply.bytes)?;
        writer.flush()?;

        if reply.shutdown {
            return Ok(());
        }
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) if read == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame prefix",
                ))
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
