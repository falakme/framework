//! OpenAPI 3.1 generator for Falak Flow `/flow/v1` endpoints.

use serde_json::{Value as JsonValue, json};

use crate::plan::FlowPlan;

/// Generate a standalone OpenAPI 3.1 description for `/flow/v1`.
pub fn generate_openapi(app_name: &str, plans: &[FlowPlan]) -> JsonValue {
    let mut plan_names: Vec<&str> = plans.iter().map(|p| p.name.as_str()).collect();
    plan_names.sort_unstable();

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": format!("{app_name} — Falak Flow API"),
            "version": "1.0.0",
            "description": "Durable workflow execution, pending human approval tasks, reconciliation and operational metrics."
        },
        "servers": [{ "url": "/" }],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer"
                }
            },
            "schemas": {
                "FlowName": {
                    "type": "string",
                    "enum": plan_names
                },
                "StartRunRequest": {
                    "type": "object",
                    "required": ["input"],
                    "properties": {
                        "input": { "type": "object" },
                        "revision": { "type": "integer", "minimum": 1, "default": 1 },
                        "key": { "type": "string" }
                    }
                },
                "DecisionRequest": {
                    "type": "object",
                    "required": ["decision", "expected_subject_digest", "expected_revision", "request_key"],
                    "properties": {
                        "decision": { "type": "string", "enum": ["approve", "reject"] },
                        "expected_subject_digest": { "type": "string" },
                        "expected_revision": { "type": "integer", "minimum": 1 },
                        "request_key": { "type": "string" }
                    }
                },
                "ResolveEffectRequest": {
                    "type": "object",
                    "required": ["outcome", "evidence"],
                    "properties": {
                        "outcome": { "type": "string", "enum": ["confirmed_succeeded", "confirmed_not_applied", "compensated"] },
                        "evidence": { "type": "string" }
                    }
                }
            }
        },
        "security": [{ "bearerAuth": [] }],
        "paths": {
            "/flow/v1/plans/{name}/runs": {
                "post": {
                    "summary": "Start a flow run idempotently",
                    "parameters": [
                        { "name": "name", "in": "path", "required": true, "schema": { "$ref": "#/components/schemas/FlowName" } },
                        { "name": "Idempotency-Key", "in": "header", "required": false, "schema": { "type": "string" } }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/StartRunRequest" } } }
                    },
                    "responses": {
                        "202": { "description": "Run accepted (or existing run returned for identical duplicate)" },
                        "409": { "description": "Conflicting payload for existing idempotency key" }
                    }
                }
            },
            "/flow/v1/runs": {
                "get": {
                    "summary": "List runs visible to the caller",
                    "responses": { "200": { "description": "List of run summaries" } }
                }
            },
            "/flow/v1/runs/{id}": {
                "get": {
                    "summary": "Get run status, redacted step instances and effects",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Run detail" }, "404": { "description": "Not found" } }
                }
            },
            "/flow/v1/runs/{id}/events": {
                "get": {
                    "summary": "Get scoped run event timeline",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "name": "after", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 0 } }
                    ],
                    "responses": { "200": { "description": "Ordered run events" } }
                }
            },
            "/flow/v1/runs/{id}/cancel": {
                "post": {
                    "summary": "Cancel a run and stop scheduling successors",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Run cancelled" } }
                }
            },
            "/flow/v1/tasks": {
                "get": {
                    "summary": "List pending approval tasks authorised for the caller",
                    "responses": { "200": { "description": "Pending tasks" } }
                }
            },
            "/flow/v1/tasks/{id}/decisions": {
                "post": {
                    "summary": "Approve or reject a pending task",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DecisionRequest" } } }
                    },
                    "responses": {
                        "200": { "description": "Decision recorded" },
                        "403": { "description": "Missing required reviewer role" },
                        "409": { "description": "Already resolved, expired, or stale subject revision/digest" }
                    }
                }
            },
            "/flow/v1/effects/{id}/resolve": {
                "post": {
                    "summary": "Reconcile an uncertain external effect",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ResolveEffectRequest" } } }
                    },
                    "responses": { "200": { "description": "Effect reconciled" } }
                }
            },
            "/flow/v1/plans": {
                "get": {
                    "summary": "List deployed workflow revisions and Mermaid graphs",
                    "responses": { "200": { "description": "Deployed workflow plans" } }
                }
            },
            "/flow/v1/catalog": {
                "get": {
                    "summary": "List registered operation descriptors",
                    "responses": { "200": { "description": "Operation catalog" } }
                }
            },
            "/flow/v1/connectors": {
                "get": {
                    "summary": "List configured connectors (secrets redacted)",
                    "responses": { "200": { "description": "Connector summaries" } }
                }
            },
            "/flow/v1/models/usage": {
                "get": {
                    "summary": "List aggregated model token usage and microcent costs",
                    "responses": { "200": { "description": "Model usage summary and call log" } }
                }
            },
            "/flow/v1/audit": {
                "get": {
                    "summary": "List tenant-scoped cross-run audit events",
                    "responses": { "200": { "description": "Audit event trail" } }
                }
            },
            "/flow/v1/runs/{id}/retry": {
                "post": {
                    "summary": "Manually retry a failed or uncertain step",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Step requeued" } }
                }
            },
            "/flow/v1/runs/{id}/signals": {
                "post": {
                    "summary": "Deliver an external signal payload to a running workflow",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Signal recorded" } }
                }
            },
            "/flow/v1/metrics": {
                "get": {
                    "summary": "Operational Flow queue and wait metrics",
                    "responses": { "200": { "description": "Metrics snapshot" } }
                }
            }
        }
    })
}
