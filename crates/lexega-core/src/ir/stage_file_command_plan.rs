// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The plan of a client file command (`PUT`, `GET`, `REMOVE`, `LIST`): the
//! operation, the stage it names, and each path it reads or writes.

use crate::ast::{types::AstStageFileCommandKind, AstStageFileCommand, AstStageFiles, NodeId};
use crate::facts::LocationAccess;
use crate::lexer::token::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageFileOperation {
    Put,
    Get,
    Remove,
    List,
}

#[derive(Debug, Clone)]
pub struct StageFileCommandPlan {
    pub operation: StageFileOperation,
    /// The named stage the files are on, as written; `None` for a user
    /// (`@~`) or table (`@%t`) stage, and where the files are a path.
    pub target: Option<super::ddl_plan::DdlTarget>,
    /// The path written against the stage's name, from its `/`.
    pub path: Option<Span>,
    /// Each path the command names, a string's quotes included, and what it
    /// does with it: the client's path, and the files' where written as a
    /// path (`'/Volumes/…'`, `'s3://…'`).
    pub locations: Vec<(Span, LocationAccess)>,
    pub node_id: NodeId,
    pub span: Span,
}

pub fn lower_stage_file_command_to_plan(
    s: &AstStageFileCommand,
    source: &str,
) -> StageFileCommandPlan {
    let (operation, files_access, local_access) = match s.kind {
        AstStageFileCommandKind::Put => (
            StageFileOperation::Put,
            LocationAccess::Written,
            Some(LocationAccess::Read),
        ),
        AstStageFileCommandKind::Get => (
            StageFileOperation::Get,
            LocationAccess::Read,
            Some(LocationAccess::Written),
        ),
        AstStageFileCommandKind::Remove => {
            (StageFileOperation::Remove, LocationAccess::Written, None)
        }
        AstStageFileCommandKind::List => (StageFileOperation::List, LocationAccess::Read, None),
    };
    let (stage, files_path) = match &s.files {
        Some(AstStageFiles::Stage { stage, .. }) => (stage.as_ref(), None),
        Some(AstStageFiles::Path { span }) => (None, Some(*span)),
        None => (None, None),
    };
    StageFileCommandPlan {
        operation,
        target: stage.and_then(|stage| super::lower_ddl::target_from_name(&stage.name, source)),
        path: stage.and_then(|stage| stage.path),
        locations: files_path
            .map(|span| (span, files_access))
            .into_iter()
            .chain(s.local_path.zip(local_access))
            .collect(),
        node_id: s.node_id,
        span: s.span,
    }
}
