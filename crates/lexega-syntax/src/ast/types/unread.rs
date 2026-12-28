// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Text the parser kept without reading it, and the nodes that hold such text
//! ([`HoldsUnread`]).

use super::*;
use crate::lexer::Span;

/// Text a statement holds that the parser kept as written and that the
/// analysis does not read: a query, a body, an action or an argument written
/// in a grammar the parser does not read. A statement holding any is read
/// only in part ([`AstStmt::unread`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadText {
    pub span: Span,
}

/// A node that may hold [`UnreadText`]: each node type that holds some, at
/// any depth below a statement, says where.
pub trait HoldsUnread {
    /// Push the span of each unread text the node holds, in written order.
    fn push_unread(&self, out: &mut Vec<Span>);
}

impl HoldsUnread for UnreadText {
    fn push_unread(&self, out: &mut Vec<Span>) {
        out.push(self.span);
    }
}

impl<T: HoldsUnread> HoldsUnread for Option<T> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(node) = self {
            node.push_unread(out);
        }
    }
}

impl<T: HoldsUnread> HoldsUnread for Vec<T> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        for node in self {
            node.push_unread(out);
        }
    }
}

impl<T: HoldsUnread + ?Sized> HoldsUnread for Box<T> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        (**self).push_unread(out);
    }
}

// The query an `UNLOAD` reads is a statement of its own; only its text,
// where it did not parse, is the `UNLOAD`'s.
impl HoldsUnread for Result<AstUnloadSource, UnreadText> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            Ok(AstUnloadSource::Subquery(_) | AstUnloadSource::Table { .. }) => {}
            Err(text) => text.push_unread(out),
        }
    }
}

// The source a load reads; where it did not parse, its text.
impl HoldsUnread for Result<AstCursorSource, UnreadText> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            // The query is a statement, which answers for its own.
            Ok(AstCursorSource::Query(_) | AstCursorSource::ResultSet(_)) => {}
            Err(text) => text.push_unread(out),
        }
    }
}

impl HoldsUnread for Result<AstLoadSource, UnreadText> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            Ok(
                AstLoadSource::Query(_) | AstLoadSource::Files(_) | AstLoadSource::TableStage(_),
            ) => {}
            Err(text) => text.push_unread(out),
        }
    }
}

impl HoldsUnread for AstLoad {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.source.push_unread(out);
    }
}

// A call's arguments: where one did not parse, the list's text.
impl HoldsUnread for Result<Vec<AstCallArg>, UnreadText> {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            Ok(_) => {}
            Err(text) => text.push_unread(out),
        }
    }
}

impl HoldsUnread for AstMssqlExec {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.args.push_unread(out);
    }
}

impl HoldsUnread for AstPgExecute {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match &self.args {
            Ok(_) => {}
            Err(text) => text.push_unread(out),
        }
    }
}

// A rule's commands are statements of their own (`AstStmt::bodies`): only
// their text, where they did not parse, is the rule's.
impl HoldsUnread for AstPgCreateRule {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Err(actions) = &self.actions {
            actions.push_unread(out);
        }
    }
}

// What a routine's body is read as is a statement of its own
// (`AstStmt::bodies`).
impl HoldsUnread for AstRoutineBody {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstProcedureCode {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstProcedureCode::Inline { body, .. } => body.push_unread(out),
            AstProcedureCode::Staged(_) => {}
        }
    }
}

impl HoldsUnread for AstFunctionCode {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstFunctionCode::Inline { body, .. } => body.push_unread(out),
            AstFunctionCode::Staged(_) => {}
        }
    }
}

impl HoldsUnread for AstCreateDataMetricFunction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.body.push_unread(out);
    }
}

impl HoldsUnread for AstFunctionRoutine {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.returned_table.push_unread(out);
        self.header_unread.push_unread(out);
        self.code.push_unread(out);
    }
}

// The block is a statement of its own (`AstStmt::bodies`).
impl HoldsUnread for AstDoBlock {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstCreateProcedureStmt {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.header_unread.push_unread(out);
        self.code.push_unread(out);
    }
}

impl HoldsUnread for AstReturnedTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.elements.push_unread(out);
    }
}

impl HoldsUnread for AstCreateType {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.elements.push_unread(out);
    }
}

impl HoldsUnread for AstCreateFunctionStmt {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.definition.push_unread(out);
    }
}

impl HoldsUnread for AstFunctionDefinition {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstFunctionDefinition::Routine(routine) => routine.push_unread(out),
            AstFunctionDefinition::Class(class) => class.push_unread(out),
        }
    }
}

impl HoldsUnread for AstFunctionClass {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

// An insert flow's INSERT is a statement of its own (`AstStmt::bodies`).
impl HoldsUnread for AstCreateFlow {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.mode.push_unread(out);
    }
}

impl HoldsUnread for AstFlowMode {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstFlowMode::AutoCdc { changes, .. } | AstFlowMode::ApplyChanges(changes) => {
                changes.push_unread(out)
            }
            AstFlowMode::Insert(_) => {}
        }
    }
}

impl HoldsUnread for AstFlowChanges {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.source.push_unread(out);
        self.unread.push_unread(out);
    }
}

// A snapshot's queries are the flow's own.
impl HoldsUnread for AstFlowSource {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstFlowSource::Relation(_) | AstFlowSource::StreamCall(_) => {}
            AstFlowSource::Snapshot { query, version } => {
                push_query_unread(query, out);
                if let Some(version) = version {
                    push_query_unread(version, out);
                }
            }
        }
    }
}

impl HoldsUnread for AstStageFileCommand {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstDbxCommand {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstDbxCommandKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstDbxCommandKind::ConvertToDelta {
                partition_columns, ..
            } => partition_columns.push_unread(out),
            AstDbxCommandKind::Tag { .. }
            | AstDbxCommandKind::CreateWidget { .. }
            | AstDbxCommandKind::RemoveWidget { .. }
            | AstDbxCommandKind::CacheSelect { .. }
            | AstDbxCommandKind::ClearCache
            | AstDbxCommandKind::InsertDirectory { .. }
            | AstDbxCommandKind::Reorg { .. }
            | AstDbxCommandKind::Sync { .. }
            | AstDbxCommandKind::Generate { .. }
            | AstDbxCommandKind::CreateBloomFilterIndex { .. }
            | AstDbxCommandKind::DropBloomFilterIndex { .. }
            | AstDbxCommandKind::CreateRecipient { .. }
            | AstDbxCommandKind::AlterRecipient { .. }
            | AstDbxCommandKind::AlterProvider { .. }
            | AstDbxCommandKind::Analyze { .. }
            | AstDbxCommandKind::FsckRepair { .. }
            | AstDbxCommandKind::RepairPrivileges { .. }
            | AstDbxCommandKind::LoadData { .. }
            | AstDbxCommandKind::CreatePolicy(_)
            | AstDbxCommandKind::DropPolicy { .. }
            | AstDbxCommandKind::ListResources { .. }
            | AstDbxCommandKind::AddResource { .. } => {}
        }
    }
}

impl HoldsUnread for AstRefresh {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstStmt {
    fn push_unread(&self, out: &mut Vec<Span>) {
        out.extend(self.unread());
    }
}

/// The unread text of a query a statement holds as part of itself, or that
/// query's own where it parsed.
pub(super) fn push_query_unread(query: &Result<Box<AstStmt>, UnreadText>, out: &mut Vec<Span>) {
    match query {
        Ok(query) => query.push_unread(out),
        Err(text) => text.push_unread(out),
    }
}

impl HoldsUnread for AstCreateTableColumn {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstCreateTableConstraint {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstTableElements {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.columns.push_unread(out);
        self.constraints.push_unread(out);
        self.like_elements.push_unread(out);
        self.periods.push_unread(out);
    }
}

impl HoldsUnread for AstTableLikeItem {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstTablePeriod {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstAlterTableColumnDef {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(definition) = &self.definition {
            definition.push_unread(out);
        }
    }
}

impl HoldsUnread for AstInsert {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(bulk) = &self.bulk {
            bulk.push_unread(out);
        }
    }
}

impl HoldsUnread for AstMerge {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.clauses.push_unread(out);
    }
}

impl HoldsUnread for AstMergeClause {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstMergeActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstMergeActionKind::Unread(text) => text.push_unread(out),
            AstMergeActionKind::DoNothing { .. }
            | AstMergeActionKind::UpdateAllByName { .. }
            | AstMergeActionKind::UpdateSetStar { .. }
            | AstMergeActionKind::UpdateSet { .. }
            | AstMergeActionKind::Delete { .. }
            | AstMergeActionKind::InsertAllByName { .. }
            | AstMergeActionKind::InsertStar { .. }
            | AstMergeActionKind::InsertRow { .. }
            | AstMergeActionKind::InsertValues { .. }
            | AstMergeActionKind::InsertDefaultValues { .. } => {}
        }
    }
}

// An `INSERT BULK`'s column definitions are read as a table's are.
impl HoldsUnread for AstInsertBulk {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.columns.push_unread(out);
    }
}

impl HoldsUnread for AstCreateTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.columns.push_unread(out);
        self.constraints.push_unread(out);
        self.like_elements.push_unread(out);
        self.periods.push_unread(out);
        if let Some(query) = &self.ctas_query {
            push_query_unread(query, out);
        }
        if let Some(query) = &self.template_query {
            push_query_unread(query, out);
        }
        if let Some(flow) = &self.flow {
            flow.push_unread(out);
        }
    }
}

impl HoldsUnread for AstTableFlow {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

// An insert flow's query is the table's (`AstCreateTable::ctas_query`).
impl HoldsUnread for AstTableFlowKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstTableFlowKind::AutoCdc { changes, .. } => changes.push_unread(out),
            AstTableFlowKind::Insert { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterView {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstAlterViewAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterViewActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        use AstAlterViewActionKind as K;
        match self {
            K::Definition(definition) => definition.push_unread(out),
            K::SetOptions { .. }
            | K::SetTblProperties { .. }
            | K::UnsetTblProperties { .. }
            | K::AlterColumnSetOptions { .. }
            | K::RenameTo { .. }
            | K::RenameColumn { .. }
            | K::SetSecure { .. }
            | K::UnsetSecure { .. }
            | K::SetComment { .. }
            | K::UnsetComment { .. }
            | K::SetChangeTracking { .. }
            | K::SetTag { .. }
            | K::UnsetTag { .. }
            | K::AddRowAccessPolicy { .. }
            | K::DropRowAccessPolicy { .. }
            | K::DropAllRowAccessPolicies { .. }
            | K::SetAggregationPolicy { .. }
            | K::UnsetAggregationPolicy { .. }
            | K::SetJoinPolicy { .. }
            | K::UnsetJoinPolicy { .. }
            | K::AlterColumn { .. }
            | K::AddColumn { .. }
            | K::DataMetricFunction { .. }
            | K::OwnerTo { .. }
            | K::OpaqueRemainder { .. } => {}
        }
    }
}

impl HoldsUnread for AstViewDefinition {
    fn push_unread(&self, out: &mut Vec<Span>) {
        for column in &self.columns {
            column.push_unread(out);
        }
        push_query_unread(&self.query, out);
    }
}

impl HoldsUnread for AstAlterMaterializedView {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstCreateViewColumn {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstCreateView {
    fn push_unread(&self, out: &mut Vec<Span>) {
        for column in &self.columns {
            column.push_unread(out);
        }
        for constraint in &self.constraints {
            constraint.push_unread(out);
        }
        if let Some(query) = &self.query {
            push_query_unread(query, out);
        }
    }
}

impl HoldsUnread for AstCreateForeignTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.elements.push_unread(out);
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstCreateDynamicTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.elements.push_unread(out);
        if let Some(query) = &self.query {
            push_query_unread(query, out);
        }
    }
}

impl HoldsUnread for AstCreateExternalTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.elements.push_unread(out);
        self.partition_columns.push_unread(out);
        self.unread.push_unread(out);
        if let Some(query) = &self.as_query {
            push_query_unread(query, out);
        }
    }
}

// A task's body is a statement of its own (`AstStmt::bodies`): only its
// text where it did not parse is the task's.
impl HoldsUnread for AstCreateTask {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(Err(when)) = &self.when {
            when.push_unread(out);
        }
        if let Some(Err(body)) = &self.body {
            body.push_unread(out);
        }
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateAlert {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(condition) = &self.condition {
            push_query_unread(condition, out);
        }
        if let Some(action) = &self.action {
            push_query_unread(action, out);
        }
    }
}

impl HoldsUnread for AstAlterTask {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterTaskAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterTaskActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterTaskActionKind::ModifyAs { body, .. } => push_query_unread(body, out),
            AstAlterTaskActionKind::ModifyWhen { condition, .. } => {
                if let Err(text) = condition {
                    text.push_unread(out);
                }
            }
            AstAlterTaskActionKind::Unknown { text } => text.push_unread(out),
            AstAlterTaskActionKind::Resume { .. }
            | AstAlterTaskActionKind::Suspend { .. }
            | AstAlterTaskActionKind::AddAfter { .. }
            | AstAlterTaskActionKind::RemoveAfter { .. }
            | AstAlterTaskActionKind::Set { .. }
            | AstAlterTaskActionKind::SetTag { .. }
            | AstAlterTaskActionKind::SetFinalize { .. }
            | AstAlterTaskActionKind::Unset { .. }
            | AstAlterTaskActionKind::UnsetTag { .. }
            | AstAlterTaskActionKind::UnsetFinalize { .. }
            | AstAlterTaskActionKind::RemoveWhen { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterAlert {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterAlertAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterAlertActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterAlertActionKind::ModifyAction { body, .. } => push_query_unread(body, out),
            AstAlterAlertActionKind::ModifyCondition { condition, .. } => {
                push_query_unread(condition, out)
            }
            AstAlterAlertActionKind::Resume { .. }
            | AstAlterAlertActionKind::Suspend { .. }
            | AstAlterAlertActionKind::Set { .. }
            | AstAlterAlertActionKind::Unset { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.actions.push_unread(out);
    }
}

impl HoldsUnread for AstAlterTableAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterTableActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterTableActionKind::GovernanceSpan { text }
            | AstAlterTableActionKind::Unknown { text } => text.push_unread(out),
            AstAlterTableActionKind::NamedAction { unread, .. }
            | AstAlterTableActionKind::AddConstraint { unread, .. } => unread.push_unread(out),
            AstAlterTableActionKind::AddColumn { columns, .. } => columns.push_unread(out),
            AstAlterTableActionKind::RenameTo { .. }
            | AstAlterTableActionKind::RenameColumn { .. }
            | AstAlterTableActionKind::ChangeColumn { .. }
            | AstAlterTableActionKind::SwapWith { .. }
            | AstAlterTableActionKind::DropColumn { .. }
            | AstAlterTableActionKind::AlterColumn { .. }
            | AstAlterTableActionKind::AlterColumnList { .. }
            | AstAlterTableActionKind::DropConstraint { .. }
            | AstAlterTableActionKind::ClusterBy { .. }
            | AstAlterTableActionKind::DropClusteringKey { .. }
            | AstAlterTableActionKind::SuspendRecluster { .. }
            | AstAlterTableActionKind::ResumeRecluster { .. }
            | AstAlterTableActionKind::Set { .. }
            | AstAlterTableActionKind::Unset { .. }
            | AstAlterTableActionKind::AddRowAccessPolicy { .. }
            | AstAlterTableActionKind::DropRowAccessPolicy { .. }
            | AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
            | AstAlterTableActionKind::SetRowFilter { .. }
            | AstAlterTableActionKind::DropRowFilter { .. }
            | AstAlterTableActionKind::SetAggregationPolicy { .. }
            | AstAlterTableActionKind::UnsetAggregationPolicy { .. }
            | AstAlterTableActionKind::SetJoinPolicy { .. }
            | AstAlterTableActionKind::UnsetJoinPolicy { .. }
            | AstAlterTableActionKind::SetColumnMaskingPolicy { .. }
            | AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
            | AstAlterTableActionKind::SetColumnMask { .. }
            | AstAlterTableActionKind::AddColumnMasked { .. }
            | AstAlterTableActionKind::DropColumnMask { .. }
            | AstAlterTableActionKind::SetColumnProjectionPolicy { .. }
            | AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
            | AstAlterTableActionKind::SetTag { .. }
            | AstAlterTableActionKind::UnsetTag { .. }
            | AstAlterTableActionKind::SetColumnTag { .. }
            | AstAlterTableActionKind::UnsetColumnTag { .. }
            | AstAlterTableActionKind::AddSearchOptimization { .. }
            | AstAlterTableActionKind::DropSearchOptimization { .. }
            | AstAlterTableActionKind::SetDataMetricSchedule { .. }
            | AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
            | AstAlterTableActionKind::AddDataMetricFunction { .. }
            | AstAlterTableActionKind::DropDataMetricFunction { .. }
            | AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
            | AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
            | AstAlterTableActionKind::SetOptions { .. }
            | AstAlterTableActionKind::SetDefaultCollate { .. }
            | AstAlterTableActionKind::DropPrimaryKey { .. }
            | AstAlterTableActionKind::AlterColumnSetOptions { .. }
            | AstAlterTableActionKind::AlterColumnDropNotNull { .. }
            | AstAlterTableActionKind::AlterColumnSetDataType { .. }
            | AstAlterTableActionKind::AlterColumnSetDefault { .. }
            | AstAlterTableActionKind::AlterColumnDropDefault { .. }
            | AstAlterTableActionKind::SetTblProperties { .. }
            | AstAlterTableActionKind::UnsetTblProperties { .. }
            | AstAlterTableActionKind::RowLevelSecurity { .. }
            | AstAlterTableActionKind::OwnerTo { .. }
            | AstAlterTableActionKind::SetSchema { .. }
            | AstAlterTableActionKind::AttachPartition { .. }
            | AstAlterTableActionKind::DetachPartition { .. }
            | AstAlterTableActionKind::TriggerState { .. }
            | AstAlterTableActionKind::SwitchTo { .. } => {}
        }
    }
}

impl HoldsUnread for AstGrant {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.shape.push_unread(out);
    }
}

impl HoldsUnread for AstGrantShape {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstGrantShape::Membership(membership) => membership.push_unread(out),
            AstGrantShape::Unparsed { body } => body.push_unread(out),
            AstGrantShape::Privilege(_)
            | AstGrantShape::Role(_)
            | AstGrantShape::DatabaseRole(_)
            | AstGrantShape::Ownership(_) => {}
        }
    }
}

impl HoldsUnread for AstRevoke {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.shape.push_unread(out);
    }
}

impl HoldsUnread for AstRevokeShape {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstRevokeShape::Membership(membership) => membership.push_unread(out),
            AstRevokeShape::Unparsed { body } => body.push_unread(out),
            AstRevokeShape::Privilege(_)
            | AstRevokeShape::Role(_)
            | AstRevokeShape::DatabaseRole(_) => {}
        }
    }
}

impl HoldsUnread for AstRoleMembership {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDatabase {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDatabaseAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDatabaseActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterDatabaseActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstAlterDatabaseActionKind::RenameTo { .. }
            | AstAlterDatabaseActionKind::SwapWith { .. }
            | AstAlterDatabaseActionKind::SetProperties { .. }
            | AstAlterDatabaseActionKind::UnsetProperties { .. }
            | AstAlterDatabaseActionKind::SetTag { .. }
            | AstAlterDatabaseActionKind::UnsetTag { .. }
            | AstAlterDatabaseActionKind::SetComment { .. }
            | AstAlterDatabaseActionKind::UnsetComment { .. }
            | AstAlterDatabaseActionKind::EnableReplication { .. }
            | AstAlterDatabaseActionKind::DisableReplication { .. }
            | AstAlterDatabaseActionKind::Refresh { .. }
            | AstAlterDatabaseActionKind::EnableFailover { .. }
            | AstAlterDatabaseActionKind::DisableFailover { .. }
            | AstAlterDatabaseActionKind::Primary { .. }
            | AstAlterDatabaseActionKind::ModifyName { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterDatashare {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDatashareAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDatashareActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterDatashareActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstAlterDatashareActionKind::AddObject { .. }
            | AstAlterDatashareActionKind::RemoveObject { .. }
            | AstAlterDatashareActionKind::SetPublicAccessible { .. }
            | AstAlterDatashareActionKind::SetIncludeNew { .. }
            | AstAlterDatashareActionKind::SetProperty { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterDynamicTable {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDynamicTableAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterDynamicTableActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterDynamicTableActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterDynamicTableActionKind::Suspend { .. }
            | AstAlterDynamicTableActionKind::Resume { .. }
            | AstAlterDynamicTableActionKind::RenameTo { .. }
            | AstAlterDynamicTableActionKind::SwapWith { .. }
            | AstAlterDynamicTableActionKind::Refresh { .. }
            | AstAlterDynamicTableActionKind::Set { .. }
            | AstAlterDynamicTableActionKind::Unset { .. }
            | AstAlterDynamicTableActionKind::SetComment { .. }
            | AstAlterDynamicTableActionKind::UnsetComment { .. }
            | AstAlterDynamicTableActionKind::ClusterBy { .. }
            | AstAlterDynamicTableActionKind::DropClusteringKey { .. }
            | AstAlterDynamicTableActionKind::SuspendRecluster { .. }
            | AstAlterDynamicTableActionKind::ResumeRecluster { .. }
            | AstAlterDynamicTableActionKind::SetColumnComment { .. }
            | AstAlterDynamicTableActionKind::UnsetColumnComment { .. }
            | AstAlterDynamicTableActionKind::AddRowAccessPolicy { .. }
            | AstAlterDynamicTableActionKind::DropRowAccessPolicy { .. }
            | AstAlterDynamicTableActionKind::DropAllRowAccessPolicies { .. }
            | AstAlterDynamicTableActionKind::SetAggregationPolicy { .. }
            | AstAlterDynamicTableActionKind::UnsetAggregationPolicy { .. }
            | AstAlterDynamicTableActionKind::SetColumnMaskingPolicy { .. }
            | AstAlterDynamicTableActionKind::UnsetColumnMaskingPolicy { .. }
            | AstAlterDynamicTableActionKind::SetColumnProjectionPolicy { .. }
            | AstAlterDynamicTableActionKind::UnsetColumnProjectionPolicy { .. }
            | AstAlterDynamicTableActionKind::SetTag { .. }
            | AstAlterDynamicTableActionKind::UnsetTag { .. }
            | AstAlterDynamicTableActionKind::SetColumnTag { .. }
            | AstAlterDynamicTableActionKind::UnsetColumnTag { .. }
            | AstAlterDynamicTableActionKind::AddSearchOptimization { .. }
            | AstAlterDynamicTableActionKind::DropSearchOptimization { .. }
            | AstAlterDynamicTableActionKind::SuspendSearchOptimization { .. }
            | AstAlterDynamicTableActionKind::ResumeSearchOptimization { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterFailoverGroup {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterFunction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterFunctionAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterFunctionActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterFunctionActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterFunctionActionKind::Characteristics(alteration) => {
                alteration.push_unread(out);
            }
            AstAlterFunctionActionKind::SetSchema { .. }
            | AstAlterFunctionActionKind::DependsOnExtension { .. }
            | AstAlterFunctionActionKind::RenameTo { .. }
            | AstAlterFunctionActionKind::SetSecure { .. }
            | AstAlterFunctionActionKind::UnsetSecure { .. }
            | AstAlterFunctionActionKind::SetProperties { .. }
            | AstAlterFunctionActionKind::UnsetProperties { .. }
            | AstAlterFunctionActionKind::SetTag { .. }
            | AstAlterFunctionActionKind::UnsetTag { .. }
            | AstAlterFunctionActionKind::SetApiIntegration { .. }
            | AstAlterFunctionActionKind::SetHeaders { .. }
            | AstAlterFunctionActionKind::SetContextHeaders { .. }
            | AstAlterFunctionActionKind::SetMaxBatchRows { .. }
            | AstAlterFunctionActionKind::SetCompression { .. }
            | AstAlterFunctionActionKind::SetRequestTranslator { .. }
            | AstAlterFunctionActionKind::SetResponseTranslator { .. }
            | AstAlterFunctionActionKind::OwnerTo { .. } => {}
        }
    }
}

impl HoldsUnread for AstRoutineAlteration {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstAlterNetworkPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterNetworkPolicyAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterNetworkPolicyActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterNetworkPolicyActionKind::Set { extras, .. } => {
                extras.push_unread(out);
            }
            AstAlterNetworkPolicyActionKind::UnsetComment { .. }
            | AstAlterNetworkPolicyActionKind::Add { .. }
            | AstAlterNetworkPolicyActionKind::Remove { .. }
            | AstAlterNetworkPolicyActionKind::RenameTo { .. }
            | AstAlterNetworkPolicyActionKind::SetTag { .. }
            | AstAlterNetworkPolicyActionKind::UnsetTag { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterPipe {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterProcedure {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterProcedureAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterProcedureActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterProcedureActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterProcedureActionKind::Characteristics(alteration) => {
                alteration.push_unread(out);
            }
            AstAlterProcedureActionKind::OwnerTo { .. }
            | AstAlterProcedureActionKind::SetSchema { .. }
            | AstAlterProcedureActionKind::DependsOnExtension { .. }
            | AstAlterProcedureActionKind::RenameTo { .. }
            | AstAlterProcedureActionKind::SetSecure { .. }
            | AstAlterProcedureActionKind::UnsetSecure { .. }
            | AstAlterProcedureActionKind::SetProperties { .. }
            | AstAlterProcedureActionKind::UnsetComment { .. }
            | AstAlterProcedureActionKind::SetTag { .. }
            | AstAlterProcedureActionKind::UnsetTag { .. }
            | AstAlterProcedureActionKind::ExecuteAs { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterReplicationGroup {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterSchema {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterSchemaAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterSchemaActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterSchemaActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstAlterSchemaActionKind::RenameTo { .. }
            | AstAlterSchemaActionKind::SwapWith { .. }
            | AstAlterSchemaActionKind::SetProperties { .. }
            | AstAlterSchemaActionKind::UnsetProperties { .. }
            | AstAlterSchemaActionKind::SetTag { .. }
            | AstAlterSchemaActionKind::UnsetTag { .. }
            | AstAlterSchemaActionKind::SetComment { .. }
            | AstAlterSchemaActionKind::UnsetComment { .. }
            | AstAlterSchemaActionKind::EnableManagedAccess { .. }
            | AstAlterSchemaActionKind::DisableManagedAccess { .. }
            | AstAlterSchemaActionKind::SetManagedAccess { .. }
            | AstAlterSchemaActionKind::UnsetManagedAccess { .. }
            | AstAlterSchemaActionKind::SetManagedLocation { .. }
            | AstAlterSchemaActionKind::SetDbProperties { .. }
            | AstAlterSchemaActionKind::OwnerTo { .. }
            | AstAlterSchemaActionKind::PredictiveOptimization { .. }
            | AstAlterSchemaActionKind::DefaultCollation { .. }
            | AstAlterSchemaActionKind::SetTags { .. }
            | AstAlterSchemaActionKind::UnsetTags { .. }
            | AstAlterSchemaActionKind::Transfer { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterSecurityIntegration {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterSecurityIntegrationAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterSecurityIntegrationActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterSecurityIntegrationActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstAlterSecurityIntegrationActionKind::Set { .. }
            | AstAlterSecurityIntegrationActionKind::Unset { .. }
            | AstAlterSecurityIntegrationActionKind::Rename { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterShare {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstAlterShareAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterShareActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterShareActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstAlterShareActionKind::AddObject { unread, .. } => unread.push_unread(out),
            AstAlterShareActionKind::AddAccounts { .. }
            | AstAlterShareActionKind::RemoveAccounts { .. }
            | AstAlterShareActionKind::SetAccounts { .. }
            | AstAlterShareActionKind::Set { .. }
            | AstAlterShareActionKind::Unset { .. }
            | AstAlterShareActionKind::RemoveObject { .. }
            | AstAlterShareActionKind::OwnerTo { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterStage {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
        self.additional_actions.push_unread(out);
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstAlterStageAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterStageActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterStageActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterStageActionKind::RenameTo { .. }
            | AstAlterStageActionKind::SetTag(..)
            | AstAlterStageActionKind::UnsetTag(..)
            | AstAlterStageActionKind::SetEncryption(..)
            | AstAlterStageActionKind::SetUrl(..)
            | AstAlterStageActionKind::SetCredentials(..)
            | AstAlterStageActionKind::SetStorageIntegration(..)
            | AstAlterStageActionKind::SetFileFormat(..)
            | AstAlterStageActionKind::SetComment { .. }
            | AstAlterStageActionKind::SetUsePrivatelink { .. }
            | AstAlterStageActionKind::SetDirectory(..)
            | AstAlterStageActionKind::RefreshDirectory(..)
            | AstAlterStageActionKind::Set { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterWarehouse {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.action.push_unread(out);
    }
}

impl HoldsUnread for AstCreateAggregationPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateApiIntegration {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateAuthenticationPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateDatabase {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateExternalAccessIntegration {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateNetworkPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreatePasswordPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

// A pipe's `COPY` is a statement of its own (`AstStmt::bodies`): only its
// text where it did not parse is the pipe's.
impl HoldsUnread for AstCreatePipe {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(Err(copy)) = &self.copy {
            copy.push_unread(out);
        }
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateProjectionPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateSchema {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateSessionPolicy {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateStage {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateTag {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstCreateWarehouse {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.extras.push_unread(out);
    }
}

impl HoldsUnread for AstReplicationFailoverGroupAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstReplicationFailoverGroupActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstReplicationFailoverGroupActionKind::Unknown(f0) => {
                f0.push_unread(out);
            }
            AstReplicationFailoverGroupActionKind::Set { .. }
            | AstReplicationFailoverGroupActionKind::Unset { .. }
            | AstReplicationFailoverGroupActionKind::AddTo { .. }
            | AstReplicationFailoverGroupActionKind::RemoveFrom { .. }
            | AstReplicationFailoverGroupActionKind::Move { .. }
            | AstReplicationFailoverGroupActionKind::Refresh { .. }
            | AstReplicationFailoverGroupActionKind::Suspend { .. }
            | AstReplicationFailoverGroupActionKind::Resume { .. }
            | AstReplicationFailoverGroupActionKind::Primary { .. }
            | AstReplicationFailoverGroupActionKind::RenameTo { .. } => {}
        }
    }
}

impl HoldsUnread for AstUnknownClause {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.text.push_unread(out);
    }
}

impl HoldsUnread for AstAlterPipeAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterPipeActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterPipeActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterPipeActionKind::Set { .. }
            | AstAlterPipeActionKind::SetTag { .. }
            | AstAlterPipeActionKind::UnsetTag { .. }
            | AstAlterPipeActionKind::Refresh { .. } => {}
        }
    }
}

impl HoldsUnread for AstAlterWarehouseAction {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.kind.push_unread(out);
    }
}

impl HoldsUnread for AstAlterWarehouseActionKind {
    fn push_unread(&self, out: &mut Vec<Span>) {
        match self {
            AstAlterWarehouseActionKind::Unknown { text, .. } => {
                text.push_unread(out);
            }
            AstAlterWarehouseActionKind::Suspend { .. }
            | AstAlterWarehouseActionKind::Resume { .. }
            | AstAlterWarehouseActionKind::AbortAllQueries { .. }
            | AstAlterWarehouseActionKind::RenameTo { .. }
            | AstAlterWarehouseActionKind::Set { .. }
            | AstAlterWarehouseActionKind::Unset { .. }
            | AstAlterWarehouseActionKind::SetTag { .. }
            | AstAlterWarehouseActionKind::AddTables { .. }
            | AstAlterWarehouseActionKind::DropTables { .. }
            | AstAlterWarehouseActionKind::UnsetTag { .. } => {}
        }
    }
}
