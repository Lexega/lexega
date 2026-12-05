// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Snowflake `CREATE / DROP MCP SERVER` and `CREATE / DROP EXTERNAL MCP
//! SERVER`.
//!
//! An MCP server Snowflake hosts exposes the tools its YAML specification
//! lists to the agents that connect to it: a Cortex search service, a
//! semantic view, SQL execution, a function or a procedure. An external MCP
//! server connects Snowflake's agents to an MCP server outside Snowflake
//! through an API integration. The recognition surface is the tools and
//! their types, and the external server's URL and integration; which tools
//! or hosts are acceptable is YAML.

use super::ddl_plan::CreateDisposition;
use crate::ast::{AstCreateExternalMcpServer, AstCreateMcpServer, AstDrop, NodeId};
use crate::ir::utils::slice_span;
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct McpServerPlan {
    pub action: McpServerAction,
    pub kind: McpServerKindIr,
    /// The server's name.
    pub name_span: Option<Span>,
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
    /// A hosted server's specification, read on CREATE.
    pub specification: Option<McpSpecificationIr>,
    /// Where the specification's string is written.
    pub specification_span: Option<Span>,
    /// An external server's connection, read on CREATE.
    pub connection: Option<ExternalMcpConnectionIr>,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpServerAction {
    Create,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpServerKindIr {
    /// `MCP SERVER`: hosted by Snowflake.
    Hosted,
    /// `EXTERNAL MCP SERVER`.
    External,
}

/// What a hosted server's specification says, where it is YAML that can be
/// read.
#[derive(Debug, Clone)]
pub enum McpSpecificationIr {
    Read {
        tools: Vec<McpToolIr>,
        selections: Vec<McpToolSelectionIr>,
    },
    /// The specification is not a YAML mapping; its tools are unknown.
    Unread,
}

/// One entry of the specification's `tools` list.
#[derive(Debug, Clone, Default)]
pub struct McpToolIr {
    pub name: Option<String>,
    /// `type`, upper-cased.
    pub tool_type: Option<String>,
    /// `identifier`: the object the tool runs, a dotted name.
    pub identifier: Option<String>,
    /// `config.type` of a `GENERIC` tool (`function` or `procedure`),
    /// upper-cased.
    pub routine_kind: Option<String>,
    /// `config.warehouse`.
    pub warehouse: Option<String>,
}

/// One entry of the specification's `tool_config` list.
#[derive(Debug, Clone, Default)]
pub struct McpToolSelectionIr {
    /// `type`, upper-cased.
    pub tool_type: Option<String>,
    /// `selection`, upper-cased.
    pub selection: Option<String>,
}

/// An external server's `DISPLAY_NAME`, `URL` and `API_INTEGRATION`.
#[derive(Debug, Clone, Default)]
pub struct ExternalMcpConnectionIr {
    /// `DISPLAY_NAME`, with where its value is written.
    pub display_name: Option<(String, Span)>,
    /// `URL`, with where its value is written.
    pub url: Option<(String, Span)>,
    /// The `API_INTEGRATION` value, a name.
    pub api_integration_span: Option<Span>,
}

/// Lower a typed [`AstCreateMcpServer`] into a plan.
pub fn lower_create_mcp_server_to_plan(s: &AstCreateMcpServer) -> McpServerPlan {
    McpServerPlan {
        action: McpServerAction::Create,
        kind: McpServerKindIr::Hosted,
        name_span: Some(s.name_span),
        disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
        if_exists: false,
        specification: Some(
            s.specification
                .as_deref()
                .map_or(McpSpecificationIr::Unread, read_specification),
        ),
        specification_span: Some(s.specification_span),
        connection: None,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstCreateExternalMcpServer`] into a plan.
pub fn lower_create_external_mcp_server_to_plan(
    s: &AstCreateExternalMcpServer,
    source: &str,
) -> McpServerPlan {
    let mut connection = ExternalMcpConnectionIr::default();
    for prop in &s.properties {
        let name = slice_span(source, prop.name_span)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let text = || {
            prop.value_span.and_then(|span| {
                slice_span(source, span).map(|text| {
                    (
                        crate::ir::span_extract::literal_value_or_name(text.trim()),
                        span,
                    )
                })
            })
        };
        match name.as_str() {
            "DISPLAY_NAME" => connection.display_name = text(),
            "URL" => connection.url = text(),
            "API_INTEGRATION" => connection.api_integration_span = prop.value_span,
            _ => {}
        }
    }
    McpServerPlan {
        action: McpServerAction::Create,
        kind: McpServerKindIr::External,
        name_span: Some(s.name_span),
        disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
        if_exists: false,
        specification: None,
        specification_span: None,
        connection: Some(connection),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a generic [`AstDrop`] of an MCP server of `kind`.
pub fn lower_drop_mcp_server_to_plan(s: &AstDrop, kind: McpServerKindIr) -> McpServerPlan {
    McpServerPlan {
        action: McpServerAction::Drop,
        kind,
        name_span: s.target_name.as_ref().map(|name| name.span),
        disposition: CreateDisposition::Create,
        if_exists: s.if_exists_span.is_some(),
        specification: None,
        specification_span: None,
        connection: None,
        node_id: s.node_id,
        span: s.span,
    }
}

/// The tools and tool selections a specification's YAML lists.
fn read_specification(text: &str) -> McpSpecificationIr {
    use serde_yaml_ng::Value;
    let Ok(Value::Mapping(root)) = serde_yaml_ng::from_str::<Value>(text) else {
        return McpSpecificationIr::Unread;
    };
    let entries = |key: &str| -> Vec<serde_yaml_ng::Mapping> {
        match root.get(key) {
            Some(Value::Sequence(items)) => items
                .iter()
                .filter_map(|item| match item {
                    Value::Mapping(entry) => Some(entry.clone()),
                    Value::Null
                    | Value::Bool(_)
                    | Value::Number(_)
                    | Value::String(_)
                    | Value::Sequence(_)
                    | Value::Tagged(_) => None,
                })
                .collect(),
            Some(_) | None => Vec::new(),
        }
    };
    let tools = entries("tools")
        .iter()
        .map(|entry| {
            let config = match entry.get("config") {
                Some(Value::Mapping(config)) => Some(config),
                Some(_) | None => None,
            };
            McpToolIr {
                name: scalar(entry.get("name")),
                tool_type: scalar(entry.get("type")).map(|t| t.to_ascii_uppercase()),
                identifier: scalar(entry.get("identifier")),
                routine_kind: config
                    .and_then(|config| scalar(config.get("type")))
                    .map(|t| t.to_ascii_uppercase()),
                warehouse: config.and_then(|config| scalar(config.get("warehouse"))),
            }
        })
        .collect();
    let selections = entries("tool_config")
        .iter()
        .map(|entry| McpToolSelectionIr {
            tool_type: scalar(entry.get("type")).map(|t| t.to_ascii_uppercase()),
            selection: scalar(entry.get("selection")).map(|t| t.to_ascii_uppercase()),
        })
        .collect();
    McpSpecificationIr::Read { tools, selections }
}

/// A YAML scalar's text: a string as written, a number or a boolean as YAML
/// prints it.
fn scalar(value: Option<&serde_yaml_ng::Value>) -> Option<String> {
    use serde_yaml_ng::Value;
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Sequence(_) | Value::Mapping(_) | Value::Tagged(_) => None,
    }
}
