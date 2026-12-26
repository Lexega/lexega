// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The query family: what it reads a script's statements with
//! ([`QueryReading`]), the facts of a query, the kind a row statement keeps,
//! and the reading of a script's last statement ([`LastStatement`]).

use std::collections::BTreeSet;

use crate::context::node_metadata::TableRef;
use crate::facts::reasoning::ScriptFold;
use crate::families::evaluate::StatementFactsSink;
use crate::relations::effects::{holds_unread_query, plan_writes, reads_nothing, PlanWrite};
use crate::relations::{LoweredQuery, ReadRelations};
use crate::script_state::ScriptWalk;
use crate::secrets::statement_secrets;
use crate::{ast, catalog, dialect, facts, ir, lexer, template, IdentKey};

/// What the query family reads the statements of a script with.
pub(crate) struct QueryReading<'a> {
    pub(crate) sql: &'a str,
    /// The placeholder spans `sql` was parsed with.
    pub(crate) placeholders: &'a [lexer::token::Span],
    /// Where the render wrote text the run cannot see
    /// ([`template::RenderArtifacts::holes`]).
    pub(crate) holes: template::TemplateHoles<'a>,
    pub(crate) fold: &'a dyn ScriptFold,
    /// The script's function catalogs, in the dialect it was parsed in.
    pub(crate) functions: &'a ir::ScriptFunctions,
    /// What that dialect states its syntax means.
    pub(crate) meaning: dialect::SyntaxMeaning,
    pub(crate) catalog: Option<&'a crate::catalog::CatalogIndex>,
    /// The relations the script's statements make, which a name `catalog`
    /// does not have may name, and the statements reading them lowered,
    /// each taken in place of lowering it again.
    pub(crate) relations: &'a ReadRelations,
    pub(crate) model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
    pub(crate) reasoning: &'a dyn facts::reasoning::Reasoning,
    /// Whether each statement's facts state the columns of the relation it
    /// returns or makes, which a comparison reads.
    pub(crate) output_columns: bool,
    /// The script's last statement and what reads it as it is lowered here.
    pub(crate) last: Option<&'a dyn ReadsLastStatement>,
}

/// What [`QueryReading`] reads a statement at one position with: the
/// function catalog and namespace in force there, the values its variables
/// hold (while this lives) and the names the scopes around it declare.
struct QueryPosition<'q> {
    function_catalog: &'q ir::FunctionCatalog,
    session: ir::SessionContext,
    declared: ir::lower::DeclaredNames,
    relations: catalog::RelationsAt<'q>,
    meaning: dialect::SyntaxMeaning,
    holes: template::TemplateHoles<'q>,
    /// How many nested queries the readings of the statement before this one
    /// found.
    nested_before: usize,
    _values: ir::statement_values::StatementValues,
}

impl QueryPosition<'_> {
    /// What the script and the dialect around the statement tell its
    /// lowering.
    fn around(&self) -> ir::lower::AroundStatement<'_> {
        ir::lower::AroundStatement {
            declared: &self.declared,
            meaning: self.meaning,
            relations: self.relations,
            holes: self.holes,
        }
    }
}

impl QueryReading<'_> {
    /// What a statement starting at `position` is read with.
    fn at(&self, position: u32) -> QueryPosition<'_> {
        // Qualify bare table references under the namespace
        // (USE DATABASE/SCHEMA) active at the position, and name what
        // `IDENTIFIER($v)` names by the text its variable holds.
        let session = self.fold.session_context_at(position);
        let values = self.fold.enter_statement(position);
        QueryPosition {
            function_catalog: self.functions.at(position),
            session,
            declared: self.fold.declared_at(position),
            relations: self.relations.at(position, self.fold.reading()),
            meaning: self.meaning,
            holes: self.holes,
            nested_before: 0,
            _values: values,
        }
    }

    /// `stmt` lowered as the query family lowers it at `at`: as reading the
    /// script's relations lowered it, where that lowering is `taken`, else
    /// lowered here.
    fn lower(
        &self,
        stmt: &ast::AstStmt,
        at: &QueryPosition<'_>,
        taken: Option<LoweredQuery>,
    ) -> Result<LoweredQuery, ir::LowerError> {
        match taken {
            Some(lowered) => Ok(lowered),
            None => ir::lower::lower_query_with_declared_names(
                stmt,
                self.sql,
                ir::StrictMode::Permissive,
                at.function_catalog,
                &at.session,
                self.catalog,
                self.model_catalog,
                at.around(),
            ),
        }
    }

    /// The facts of `plan` and `held_plans`, the statement at `span`
    /// lowered at `at` with `bindings` and `catalog_ctx`, with what they
    /// are derived from of `plan` and the scan index of `plan`; with
    /// `output_columns`, the columns of the relation it returns or makes.
    #[allow(clippy::too_many_arguments)] // one lowered statement, and where it was read
    fn plan_facts(
        &self,
        span: lexer::token::Span,
        at: &QueryPosition<'_>,
        plan: &ir::RelPlan,
        held_plans: &[&ir::RelPlan],
        bindings: &ir::BindingTable,
        catalog_ctx: &ir::IndexedCatalogContext,
        output_columns: bool,
    ) -> (
        facts::StatementFacts,
        ir::derived_facts::DerivedFacts,
        ir::expression_fact::ScanIndex,
    ) {
        // The scan index of the plan alone, and of the plan with the plans
        // its expressions hold, where it holds any.
        let own_index = ir::expression_fact::build_scan_index(plan);
        let held_index = (!held_plans.is_empty()).then(|| {
            let plans: Vec<&ir::RelPlan> = std::iter::once(plan)
                .chain(held_plans.iter().copied())
                .collect();
            ir::expression_fact::build_scan_index_over(&plans)
        });
        let derived_facts = ir::derived_facts::derive_facts_from_indexed_plan(
            self.sql,
            plan,
            held_plans,
            bindings,
            at.function_catalog,
            held_index.as_ref().unwrap_or(&own_index),
        );
        let catalog_for_facts = self.catalog.map(|_| catalog_ctx);
        // Pass the AST statement's outer span so root `RelPlan::Limit`
        // (top-level SELECT with TOP / LIMIT / OFFSET / FETCH) records
        // its `source_span` over the full statement bytes — not just the
        // limit-clause bytes. The analyzer ledger keys on
        // `source_span.start`; without the override, top-level row-cap
        // SELECTs end up mis-indexed and flagged as
        // `UnimplementedStatementType`.
        let facts = facts::extract::derive_facts_from_query_plan_and_held_plans(
            plan,
            held_index.as_ref().unwrap_or(&own_index),
            bindings,
            &derived_facts,
            self.sql,
            at.function_catalog,
            catalog_for_facts,
            Some(catalog_ctx),
            Some(span),
            self.reasoning,
            self.placeholders,
            output_columns,
            at.nested_before,
        );
        (facts, derived_facts, own_index)
    }
}

/// A script read as its analysis reads it, for lowering its statements
/// where they start ([`Self::lower`]).
pub struct ScriptReading<'r> {
    /// The script's state through its relations.
    pub(crate) state: Box<dyn ScriptWalk + 'r>,
    /// The script's text.
    pub(crate) src: &'r str,
    /// The placeholder spans the text was parsed with.
    pub(crate) placeholders: &'r [lexer::token::Span],
    /// Where the render wrote text the run cannot see.
    pub(crate) holes: template::TemplateHoles<'r>,
    pub(crate) meaning: dialect::SyntaxMeaning,
    pub(crate) catalog: Option<&'r crate::catalog::CatalogIndex>,
    pub(crate) model_catalog: Option<&'r ir::model_catalog::ModelCatalog>,
}

impl<'r> ScriptReading<'r> {
    /// The functions triggers run at a write: the script's triggers, and
    /// those of the scripts it was read after.
    pub fn trigger_functions(&self) -> &[crate::catalog::TriggerFunction] {
        &self.state.relations().relations.trigger_functions
    }

    /// The script `src`, its relations read with `inputs` by the state
    /// `read` makes of them.
    pub fn new(
        src: &'r str,
        inputs: crate::script_state::RelationInputs<'r>,
        read: impl FnOnce(crate::script_state::RelationInputs<'r>) -> Box<dyn ScriptWalk + 'r>,
    ) -> Self {
        let placeholders = inputs.placeholders;
        let holes = inputs.holes;
        let meaning = inputs.dialect.syntax_meaning();
        let catalog = inputs.catalog;
        let model_catalog = inputs.models;
        ScriptReading {
            state: read(inputs),
            src,
            placeholders,
            holes,
            meaning,
            catalog,
            model_catalog,
        }
    }
}

impl ScriptReading<'_> {
    /// The script's fold.
    pub fn fold(&self) -> &dyn ScriptFold {
        self.state.fold()
    }

    /// The function catalog in force at each statement.
    pub fn functions(&self) -> &ir::ScriptFunctions {
        self.state.functions()
    }

    /// The relation `table` names in a statement starting at `at`, by where
    /// it stands there; by the parts written where the statement finds none.
    pub fn found(
        &self,
        table: &crate::context::node_metadata::TableRef,
        at: u32,
    ) -> crate::context::node_metadata::TableKey {
        use crate::context::node_metadata::TableKey;
        let session = self.fold().session_context_at(at);
        match self.state.relations().at(at, None).place(table, &session) {
            Some(place) => TableKey::found_at(table, place.database.clone(), place.schema.clone()),
            None => TableKey::of(table),
        }
    }

    /// Leave in `carried` what the script leaves the script run after it.
    pub fn leave_for_next(&self, carried: &mut crate::run_scripts::CarriedRelations) {
        self.state.leave_for_next(carried);
    }

    /// Whether `table`, as a statement starting at `at` names it, is one its
    /// session alone holds: a temporary table a statement before made, a
    /// T-SQL `#t`, or a table variable.
    pub fn is_a_session_table(
        &self,
        table: &crate::context::node_metadata::TableRef,
        at: u32,
    ) -> bool {
        let kept_apart = ir::ddl_plan::NameScope::Temporary.fixed_place();
        let place = table.db.as_deref().zip(table.schema.as_deref());
        let variable = place.is_none() && table.name.starts_with('@');
        variable
            || (kept_apart.is_some() && place == kept_apart)
            || self
                .state
                .relations()
                .at(at, None)
                .temporary(table, &self.fold().session_context_at(at))
    }

    /// `stmt`, a statement of the script, lowered as the analysis lowers a
    /// statement where it starts: under the namespace in force there, with
    /// the values its variables hold, the names the scopes around it
    /// declare, the function catalog and the relations the statements
    /// before it make there, against the catalog and the model catalog.
    pub fn lower(
        &self,
        stmt: &ast::AstStmt,
    ) -> Result<
        (
            ir::RelPlan,
            ir::IndexedCatalogContext,
            ir::BindingTable,
            ir::statement_facts::StatementFacts,
        ),
        ir::LowerError,
    > {
        let relations = self.state.relations();
        let query = QueryReading {
            sql: self.src,
            placeholders: self.placeholders,
            holes: self.holes,
            fold: self.state.fold(),
            functions: self.state.functions(),
            meaning: self.meaning,
            catalog: self.catalog,
            relations,
            model_catalog: self.model_catalog,
            reasoning: &facts::reasoning::RecognitionOnly,
            output_columns: false,
            last: None,
        };
        let at = query.at(stmt.span().start);
        // The relations lowered each statement where it is written.
        let lowered = self
            .fold()
            .reads_where_written()
            .then(|| relations.take_lowered(stmt.span()))
            .flatten();
        query
            .lower(stmt, &at, lowered)
            .map(|(plan, catalog_ctx, bindings, facts, _)| (plan, catalog_ctx, bindings, facts))
    }

    /// The values and conditions `stmt`, a scripting statement, holds outside
    /// any query (an `IF`'s condition), each lowered where the statement
    /// starts, as [`Self::lower`] lowers a query there.
    pub fn lower_values(&self, stmt: &ast::AstStmt) -> (Vec<ir::ScalarExpr>, ir::BindingTable) {
        let held = facts::secrets::script_values(stmt);
        let written: Vec<&ast::AstExpr> = held.iter().flat_map(|value| value.exprs()).collect();
        let at = stmt.span().start;
        let declared = self.fold().declared_at(at);
        let around = ir::lower::AroundStatement {
            declared: &declared,
            meaning: self.meaning,
            relations: self.state.relations().at(at, None),
            holes: self.holes,
        };
        let session = self.fold().session_context_at(at);
        let functions = self.functions().at(at);
        let (lowered, bindings) =
            ir::lower::lower_values_outside_query(&written, self.src, functions, &session, around);
        (lowered.into_iter().flatten().collect(), bindings)
    }
}

/// The kind a statement the query family lowers keeps in place of the one
/// its plan would give: `return` for a `RETURN` of a value and `set` for a
/// `SET` of variables, whose plan is the row their expressions make, and
/// `mssql_receive` for T-SQL `RECEIVE`, whose plan is the `DELETE` of the
/// messages it takes.
fn row_statement_kind(stmt: &ast::AstStmt) -> Option<facts::StatementKind> {
    match stmt {
        ast::AstStmt::Return { expr: Some(_), .. } => Some(facts::StatementKind::Return),
        ast::AstStmt::SetVariable { .. } => Some(facts::StatementKind::Set),
        ast::AstStmt::MssqlReceive(_) => Some(facts::StatementKind::MssqlReceive),
        ast::AstStmt::Return { expr: None, .. }
        | ast::AstStmt::Select(_)
        | ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MssqlExec(_)
        | ast::AstStmt::MssqlExecuteAs(_)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(_)
        | ast::AstStmt::MssqlEventDdl(_)
        | ast::AstStmt::MssqlSecurityObjectDdl(_)
        | ast::AstStmt::MssqlTryCatch(_)
        | ast::AstStmt::MssqlIf(_)
        | ast::AstStmt::MssqlWhile(_)
        | ast::AstStmt::MssqlPrint(_)
        | ast::AstStmt::MssqlThrow(_)
        | ast::AstStmt::MssqlRaiserror(_)
        | ast::AstStmt::MssqlSetOption(_)
        | ast::AstStmt::MysqlSet(_)
        | ast::AstStmt::MysqlUnlockTables(_)
        | ast::AstStmt::MssqlWaitfor(_)
        | ast::AstStmt::MssqlGoto(_)
        | ast::AstStmt::MssqlLabel(_)
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::DropTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
        | ast::AstStmt::Savepoint(_)
        | ast::AstStmt::MssqlBulkInsert(_)
        | ast::AstStmt::MssqlCreateExternalModel(_)
        | ast::AstStmt::MssqlCreateExternalDataSource(_)
        | ast::AstStmt::MssqlAlterExternalDataSource(_)
        | ast::AstStmt::CreateForeignServer(_)
        | ast::AstStmt::AlterForeignServer(_)
        | ast::AstStmt::MssqlAlterServerConfiguration(_)
        | ast::AstStmt::CreateUserMapping(_)
        | ast::AstStmt::AlterUserMapping(_)
        | ast::AstStmt::DropUserMapping(_)
        | ast::AstStmt::CreateForeignTable(_)
        | ast::AstStmt::ImportForeignSchema(_)
        | ast::AstStmt::MssqlAlterExternalModel(_)
        | ast::AstStmt::MssqlDropExternalModel(_)
        | ast::AstStmt::MssqlCreateVectorIndex(_)
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::CreateTable(_)
        | ast::AstStmt::CreateView(_)
        | ast::AstStmt::CreateDynamicTable(_)
        | ast::AstStmt::CreateTask(_)
        | ast::AstStmt::CreateStage(_)
        | ast::AstStmt::CreateRowAccessPolicy(_)
        | ast::AstStmt::CreateMaskingPolicy(_)
        | ast::AstStmt::CreateNetworkPolicy(_)
        | ast::AstStmt::CreateSessionPolicy(_)
        | ast::AstStmt::CreateAuthenticationPolicy(_)
        | ast::AstStmt::CreateApiIntegration(_)
        | ast::AstStmt::CreateNotificationIntegration(_)
        | ast::AstStmt::CreatePasswordPolicy(_)
        | ast::AstStmt::CreateAggregationPolicy(_)
        | ast::AstStmt::CreateProjectionPolicy(_)
        | ast::AstStmt::CreateStorageIntegration(_)
        | ast::AstStmt::AlterRowAccessPolicy(_)
        | ast::AstStmt::AlterMaskingPolicy(_)
        | ast::AstStmt::AlterNetworkPolicy(_)
        | ast::AstStmt::AlterSessionPolicy(_)
        | ast::AstStmt::AlterSession(_)
        | ast::AstStmt::AlterAuthenticationPolicy(_)
        | ast::AstStmt::AlterUser(_)
        | ast::AstStmt::AlterAccount(_)
        | ast::AstStmt::AlterApiIntegration(_)
        | ast::AstStmt::AlterNotificationIntegration(_)
        | ast::AstStmt::CreateShare(_)
        | ast::AstStmt::AlterShare(_)
        | ast::AstStmt::CreateDatashare(_)
        | ast::AstStmt::AlterDatashare(_)
        | ast::AstStmt::CreateSecurityIntegration(_)
        | ast::AstStmt::AlterSecurityIntegration(_)
        | ast::AstStmt::CreateCatalogIntegration(_)
        | ast::AstStmt::AlterCatalogIntegration(_)
        | ast::AstStmt::CreateMcpServer(_)
        | ast::AstStmt::CreateExternalMcpServer(_)
        | ast::AstStmt::AlterReplicationGroup(_)
        | ast::AstStmt::AlterFailoverGroup(_)
        | ast::AstStmt::AlterPasswordPolicy(_)
        | ast::AstStmt::AlterAggregationPolicy(_)
        | ast::AstStmt::AlterProjectionPolicy(_)
        | ast::AstStmt::AlterStorageIntegration(_)
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::Use(_)
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::Drop(_)
        | ast::AstStmt::DropRowAccessPolicy(_)
        | ast::AstStmt::DropAllRowAccessPolicies(_)
        | ast::AstStmt::DropMaskingPolicy(_)
        | ast::AstStmt::DropNetworkPolicy(_)
        | ast::AstStmt::DropSessionPolicy(_)
        | ast::AstStmt::DropAuthenticationPolicy(_)
        | ast::AstStmt::DropApiIntegration(_)
        | ast::AstStmt::DropNotificationIntegration(_)
        | ast::AstStmt::DropPasswordPolicy(_)
        | ast::AstStmt::DropAggregationPolicy(_)
        | ast::AstStmt::DropProjectionPolicy(_)
        | ast::AstStmt::DropStorageIntegration(_)
        | ast::AstStmt::DropTask(_)
        | ast::AstStmt::CreateWarehouse(_)
        | ast::AstStmt::AlterWarehouse(_)
        | ast::AstStmt::DropWarehouse(_)
        | ast::AstStmt::CreatePipe(_)
        | ast::AstStmt::AlterPipe(_)
        | ast::AstStmt::DropPipe(_)
        | ast::AstStmt::CreateTag(_)
        | ast::AstStmt::AlterTag(_)
        | ast::AstStmt::UndropTag(_)
        | ast::AstStmt::CreateFileFormat(_)
        | ast::AstStmt::AlterFileFormat(_)
        | ast::AstStmt::CreateSecret(_)
        | ast::AstStmt::AlterSecret(_)
        | ast::AstStmt::CreateNetworkRule(_)
        | ast::AstStmt::AlterNetworkRule(_)
        | ast::AstStmt::CreateResourceMonitor(_)
        | ast::AstStmt::AlterResourceMonitor(_)
        | ast::AstStmt::CreateComputePool(_)
        | ast::AstStmt::AlterComputePool(_)
        | ast::AstStmt::CreateGitRepository(_)
        | ast::AstStmt::AlterGitRepository(_)
        | ast::AstStmt::CreateImageRepository(_)
        | ast::AstStmt::AlterImageRepository(_)
        | ast::AstStmt::CreateStreamlit(_)
        | ast::AstStmt::AlterStreamlit(_)
        | ast::AstStmt::CreateService(_)
        | ast::AstStmt::AlterService(_)
        | ast::AstStmt::CreateNotebook(_)
        | ast::AstStmt::CreateSnapshot(_)
        | ast::AstStmt::CreateClassInstance(_)
        | ast::AstStmt::AlterSnapshot(_)
        | ast::AstStmt::CreateContact(_)
        | ast::AstStmt::AlterContact(_)
        | ast::AstStmt::AlterNotebook(_)
        | ast::AstStmt::CreateSemanticView(_)
        | ast::AstStmt::AlterSemanticView(_)
        | ast::AstStmt::CreateCortexSearchService(_)
        | ast::AstStmt::AlterCortexSearchService(_)
        | ast::AstStmt::CreateApplication(_)
        | ast::AstStmt::AlterApplication(_)
        | ast::AstStmt::CreateApplicationPackage(_)
        | ast::AstStmt::AlterApplicationPackage(_)
        | ast::AstStmt::CreateListing(_)
        | ast::AstStmt::AlterListing(_)
        | ast::AstStmt::CreateManagedAccount(_)
        | ast::AstStmt::CreateAccount(_)
        | ast::AstStmt::StageFileCommand(_)
        | ast::AstStmt::CreateAlert(_)
        | ast::AstStmt::AlterAlert(_)
        | ast::AstStmt::CreateJoinPolicy(_)
        | ast::AstStmt::AlterJoinPolicy(_)
        | ast::AstStmt::DropJoinPolicy(_)
        | ast::AstStmt::CreateDataMetricFunction(_)
        | ast::AstStmt::CreateReplicationFailoverGroup(_)
        | ast::AstStmt::CreateExternalAccessIntegration(_)
        | ast::AstStmt::AlterExternalAccessIntegration(_)
        | ast::AstStmt::DropExternalAccessIntegration(_)
        | ast::AstStmt::CreateStream(_)
        | ast::AstStmt::AlterStream(_)
        | ast::AstStmt::DropStream(_)
        | ast::AstStmt::CreateDatabase(_)
        | ast::AstStmt::AlterDatabase(_)
        | ast::AstStmt::DropDatabase(_)
        | ast::AstStmt::UndropDatabase(_)
        | ast::AstStmt::CreateSchema(_)
        | ast::AstStmt::AlterSchema(_)
        | ast::AstStmt::DropSchema(_)
        | ast::AstStmt::UndropSchema(_)
        | ast::AstStmt::UndropTable(_)
        | ast::AstStmt::UndropType(_)
        | ast::AstStmt::Insert(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Update(_)
        | ast::AstStmt::Delete(_)
        | ast::AstStmt::Merge(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::MysqlDo(_)
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::DoBlock(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::Vacuum(_)
        | ast::AstStmt::AnalyzeStmt(_)
        | ast::AstStmt::CreateType(_)
        | ast::AstStmt::AlterType(_)
        | ast::AstStmt::CreateExtension(_)
        | ast::AstStmt::CreateSequence(_)
        | ast::AstStmt::AlterSequence(_)
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::AlterPgTrigger(_)
        | ast::AstStmt::PgCreateEventTrigger(_)
        | ast::AstStmt::PgAlterEventTrigger(_)
        | ast::AstStmt::CreateDomain(_)
        | ast::AstStmt::AlterDomain(_)
        | ast::AstStmt::DropDomain(_)
        | ast::AstStmt::CreatePgPolicy(_)
        | ast::AstStmt::AlterPgPolicy(_)
        | ast::AstStmt::DropPgPolicy(_)
        | ast::AstStmt::AlterIndex(_)
        | ast::AstStmt::Reindex(_)
        | ast::AstStmt::PgPrepare(_)
        | ast::AstStmt::PgExecute(_)
        | ast::AstStmt::PgDeallocate(_)
        | ast::AstStmt::PgCopy(_)
        | ast::AstStmt::Refresh(_)
        | ast::AstStmt::PgListen(_)
        | ast::AstStmt::PgNotify(_)
        | ast::AstStmt::PgUnlisten(_)
        | ast::AstStmt::PgLockTable(_)
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::PgDiscard(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgAlterExtension(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
        | ast::AstStmt::PgSet(_)
        | ast::AstStmt::PgDropSequence(_)
        | ast::AstStmt::PgDropType(_)
        | ast::AstStmt::PgDropIndex(_)
        | ast::AstStmt::PgCreateTablespace(_)
        | ast::AstStmt::PgDropTablespace(_)
        | ast::AstStmt::BqExportData(_)
        | ast::AstStmt::DbxCommand(_)
        | ast::AstStmt::BqLoadData(_)
        | ast::AstStmt::MysqlLoadData(_)
        | ast::AstStmt::MysqlRenameTable(_)
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
        | ast::AstStmt::BqAssert(_)
        | ast::AstStmt::BqCreateSnapshotTable(_)
        | ast::AstStmt::BqDropSnapshotTable(_)
        | ast::AstStmt::BqCreateSearchIndex(_)
        | ast::AstStmt::BqDropSearchIndex(_)
        | ast::AstStmt::BqCreateVectorIndex(_)
        | ast::AstStmt::BqDropVectorIndex(_)
        | ast::AstStmt::BqAlterVectorIndex(_)
        | ast::AstStmt::BqCreateModel(_)
        | ast::AstStmt::BqAlterModel(_)
        | ast::AstStmt::BqExportModel(_)
        | ast::AstStmt::BqDropModel(_)
        | ast::AstStmt::Optimize(_)
        | ast::AstStmt::DescribeHistory(_)
        | ast::AstStmt::Restore(_)
        | ast::AstStmt::MssqlBackup(_)
        | ast::AstStmt::MssqlRestore(_)
        | ast::AstStmt::MssqlDbcc(_)
        | ast::AstStmt::UpdateStatistics(_)
        | ast::AstStmt::CreateStatistics(_)
        | ast::AstStmt::AlterStatistics(_)
        | ast::AstStmt::DropStatistics(_)
        | ast::AstStmt::MssqlKeyManagement(_)
        | ast::AstStmt::MssqlSecurityPolicy(_)
        | ast::AstStmt::MssqlKeyBackup(_)
        | ast::AstStmt::MssqlAssembly(_)
        | ast::AstStmt::MssqlAddSignature(_)
        | ast::AstStmt::MssqlSetuser(_)
        | ast::AstStmt::MssqlAlterServiceMasterKey(_)
        | ast::AstStmt::PgAlterDefaultPrivileges(_)
        | ast::AstStmt::CacheTable(_)
        | ast::AstStmt::UncacheTable(_)
        | ast::AstStmt::RepairTable(_)
        | ast::AstStmt::CreateCatalog(_)
        | ast::AstStmt::AlterCatalog(_)
        | ast::AstStmt::DropCatalog(_)
        | ast::AstStmt::CreateVolume(_)
        | ast::AstStmt::AlterVolume(_)
        | ast::AstStmt::DropVolume(_)
        | ast::AstStmt::CreateExternalLocation(_)
        | ast::AstStmt::AlterExternalLocation(_)
        | ast::AstStmt::DropExternalLocation(_)
        | ast::AstStmt::CreateStorageCredential(_)
        | ast::AstStmt::AlterStorageCredential(_)
        | ast::AstStmt::DropStorageCredential(_)
        | ast::AstStmt::CreateConnection(_)
        | ast::AstStmt::AlterConnection(_)
        | ast::AstStmt::DropConnection(_)
        | ast::AstStmt::CreateFlow(_)
        | ast::AstStmt::CreateExternalTable(_)
        | ast::AstStmt::CreateExternalSchema(_)
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Block(_)
        | ast::AstStmt::Assign { .. }
        | ast::AstStmt::Async { .. }
        | ast::AstStmt::If(_)
        | ast::AstStmt::CaseStmt(_)
        | ast::AstStmt::Declare { .. }
        | ast::AstStmt::DeclareTable { .. }
        | ast::AstStmt::DeclareCursor { .. }
        | ast::AstStmt::Let { .. }
        | ast::AstStmt::LetCursor { .. }
        | ast::AstStmt::Raise { .. }
        | ast::AstStmt::Signal { .. }
        | ast::AstStmt::Resignal { .. }
        | ast::AstStmt::GetDiagnostics { .. }
        | ast::AstStmt::DeclareCondition { .. }
        | ast::AstStmt::DeclareHandler(_)
        | ast::AstStmt::For(_)
        | ast::AstStmt::ForEach(_)
        | ast::AstStmt::While(_)
        | ast::AstStmt::Repeat(_)
        | ast::AstStmt::Loop(_)
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::FetchCursor { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CreateProcedure(_)
        | ast::AstStmt::CreateFunction(_)
        | ast::AstStmt::CreateTableFunction(_)
        | ast::AstStmt::ExecuteImmediate { .. }
        | ast::AstStmt::ExecuteImmediateFrom(_)
        | ast::AstStmt::CreateExternalFunction(_)
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::Call { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::Unload { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Grant(_)
        | ast::AstStmt::Revoke(_)
        | ast::AstStmt::Deny(_)
        | ast::AstStmt::AlterAuthorization(_)
        | ast::AstStmt::Error { .. } => None,
    }
}

/// Hands `read` the reader of the expressions `stmt` holds outside any query,
/// read as the query family reads a statement there. `nested_before`: how many
/// nested queries the readings of the statement before this one found.
pub(super) fn with_expressions<R>(
    stmt: &ast::AstStmt,
    query: &QueryReading<'_>,
    nested_before: usize,
    read: impl FnOnce(facts::extract::ExpressionReader<'_>) -> R,
) -> R {
    let at = query.at(stmt.span().start);
    read(facts::extract::ExpressionReader::new(
        query.sql,
        at.function_catalog,
        &at.session,
        at.around(),
        query.catalog,
        query.model_catalog,
        query.reasoning,
        query.placeholders,
        nested_before,
    ))
}

/// The facts of the query an unload reads, the table form's
/// `SELECT * FROM <table>` among them, read as the query family reads a
/// statement where the query starts; `None` where it does not lower.
pub(super) fn unload_query_facts(
    source: &ast::AstUnloadSource,
    query: &QueryReading<'_>,
) -> Option<facts::StatementFacts> {
    let stmt = match source {
        ast::AstUnloadSource::Subquery(stmt) => stmt,
        ast::AstUnloadSource::Table { query, .. } => query,
    };
    let at = query.at(stmt.span().start);
    let (plan, catalog_ctx, bindings, _, policy_facts) = query.lower(stmt, &at, None).ok()?;
    let held_plans = policy_facts
        .as_ref()
        .map(|policy| policy.held_plans())
        .unwrap_or_default();
    let (facts, ..) = query.plan_facts(
        stmt.span(),
        &at,
        &plan,
        &held_plans,
        &bindings,
        &catalog_ctx,
        false,
    );
    Some(facts)
}

/// The query facts of `stmt`, the statement at `position` of the
/// script's flattened statements (the position stale references are read
/// at), read with `query`: its plan's, what earlier statements made stale,
/// and the dynamic SQL its expressions run; `None` where it does not lower.
/// `facts_out` is told when the lowering lost the statement's analysis;
/// `secrets_out` takes the secrets its walk finds. `nested_before`: how many
/// nested queries the other families found in the statement.
pub(crate) fn query_facts(
    position: usize,
    stmt: &ast::AstStmt,
    query: &QueryReading<'_>,
    script_reasoning: &mut dyn facts::reasoning::ScriptReasoning,
    facts_out: Option<&mut StatementFactsSink<'_>>,
    mut secrets_out: Option<(&dyn dialect::Dialect, &mut facts::secrets::Found)>,
    nested_before: usize,
) -> Option<facts::StatementFacts> {
    // A batch separator (`GO`) runs nothing: it has no facts.
    if ir::lower_dispatch::route(stmt) == ir::lower_dispatch::StatementRoute::Separator {
        return None;
    }
    let sql = query.sql;
    let at = QueryPosition {
        nested_before,
        ..query.at(stmt.span().start)
    };
    let function_catalog = at.function_catalog;
    // The relations lowered each statement where it is written.
    let written = query
        .fold
        .reads_where_written()
        .then(|| query.relations.take_lowered(stmt.span()))
        .flatten();
    let lowered = query.lower(stmt, &at, written);
    let (rel_plan, catalog_ctx, bindings, stmt_facts, policy_facts) = match lowered {
        Ok(t) => t,
        Err(_) => return None,
    };
    // The plans a policy statement's body holds: lowering returns
    // no plan for the statement, and their sources name the tables
    // of the columns read of them.
    let held_plans = policy_facts
        .as_ref()
        .map(|policy| policy.held_plans())
        .unwrap_or_default();
    if let Some((dialect, secrets)) = secrets_out.as_mut() {
        let plans: Vec<&ir::RelPlan> = std::iter::once(&rel_plan)
            .chain(held_plans.iter().copied())
            .collect();
        let bodies = policy_facts
            .as_ref()
            .map(|policy| policy.bodies())
            .unwrap_or_default();
        let stated = query.fold.stated_session_at(stmt.span().start);
        let declared = query.fold.declared_tables_at(stmt.span().start);
        secrets.extend(statement_secrets(
            stmt,
            &plans,
            &bodies,
            &bindings,
            &at.session,
            at.around(),
            facts::secrets::Reading {
                source: sql,
                dialect: *dialect,
                functions: function_catalog,
                names: query.relations.relations.column_names(),
                places: facts::secrets::Places {
                    relations: at.relations,
                    catalog: query.catalog,
                    session: &at.session,
                    stated: &stated,
                    declared: &declared,
                },
            },
        ));
    }
    // When lowering reads nothing of the statement, or of a query in it,
    // hand the statement span to the sink, the only channel from here to
    // the report. Drives confidence and `--strict`; the coverage counts
    // stay parse-defined.
    if let Some(sink) = facts_out {
        if reads_nothing(&rel_plan) {
            sink.record_lost_analysis(stmt.span());
        } else if std::iter::once(&rel_plan)
            .chain(held_plans.iter().copied())
            .any(holds_unread_query)
        {
            sink.record_read_in_part(stmt.span());
        }
    }
    let catalog_for_facts = query.catalog.map(|_| &catalog_ctx);
    let (mut facts, derived, tables) = query.plan_facts(
        stmt.span(),
        &at,
        &rel_plan,
        &held_plans,
        &bindings,
        &catalog_ctx,
        query.output_columns,
    );
    // A statement whose plan is the row its expressions make keeps its own
    // kind, not the `select` the row's would be.
    if let Some(kind) = row_statement_kind(stmt) {
        facts.kind = kind;
    }
    // The tables the session holds: named as one, or one an earlier
    // statement of the script made temporary. Each by name, as an event of a
    // scope is of its whole source, alias included; those read apart from
    // those written, as a statement can read a table and make a temporary
    // one of its name.
    let of_session = |table: &&TableRef| {
        let session_tables = &stmt_facts.session_tables;
        let named_as_one = table.span.is_some_and(|at| session_tables.contains(&at));
        named_as_one || at.relations.temporary(table, &at.session)
    };
    let name =
        |table: &TableRef| facts::extract::project_metadata_table_ref(table, table.span).canonical;
    let read_of_session: BTreeSet<String> = derived
        .tables_read
        .iter()
        .filter(of_session)
        .map(name)
        .collect();
    let mut writes = Vec::new();
    plan_writes(&rel_plan, &mut writes);
    let mut written_of_session: BTreeSet<String> = writes
        .iter()
        .map(|write| {
            let (PlanWrite::Insert { target, .. }
            | PlanWrite::Update { target, .. }
            | PlanWrite::Merge { target, .. }
            | PlanWrite::Rows { target, .. }
            | PlanWrite::Removes { target }) = write;
            *target
        })
        .filter(of_session)
        .map(name)
        .collect();
    // The table the statement itself makes temporary: a `CREATE TEMPORARY
    // TABLE … AS`, a `SELECT … INTO #t` or `INTO TEMP t`.
    if let ir::plan::RelPlan::CreateAsQuery {
        kind: ir::plan::CreateAsKind::Table { temp: true, .. },
        target,
        ..
    } = &rel_plan
    {
        written_of_session.insert(name(target));
    }
    if let Some(query_facts) = facts.query.as_mut() {
        query_facts.conflict = facts::extract::project_conflict(stmt, sql);
        let held = |event: &facts::query::TableEvent| {
            let held = match event.access_kind {
                facts::query::TableAccessKind::Read => &read_of_session,
                facts::query::TableAccessKind::ReadAndWritten
                | facts::query::TableAccessKind::Written
                | facts::query::TableAccessKind::DeletedFrom
                | facts::query::TableAccessKind::Updated
                | facts::query::TableAccessKind::Truncated
                | facts::query::TableAccessKind::InsertedInto
                | facts::query::TableAccessKind::Created => &written_of_session,
            };
            held.contains(&event.table.canonical)
        };
        for event in &mut query_facts.tables_used {
            event.temporary = held(event);
        }
        for joined in &mut query_facts.temporal_join_tables {
            joined.temporary = read_of_session.contains(&joined.table.canonical);
        }
        for event in query_facts
            .reads_table
            .iter_mut()
            .chain(query_facts.writes_table.iter_mut())
            .chain(
                query_facts
                    .scopes
                    .iter_mut()
                    .flat_map(|scope| scope.tables.iter_mut()),
            )
        {
            event.temporary = held(event);
            event.table = event.table.clone().with_written_in(sql);
            // The alias written beside the table's name.
            event.alias = event.source_span.and_then(|at| {
                let (_, alias) = stmt_facts
                    .table_aliases
                    .iter()
                    .find(|(name, _)| name.start == at.start)?;
                let raw = ir::utils::slice_span(sql, *alias)?;
                Some(facts::IdentName::written_as(
                    raw,
                    *alias,
                    crate::dialect::NameKind::TableAlias,
                ))
            });
        }
    }
    if let Some(last) = query.last {
        last.offer(
            stmt,
            LastStatement {
                plan: &rel_plan,
                bindings: &bindings,
                catalog: &catalog_ctx,
                functions: function_catalog,
                derived: &derived,
                tables: &tables,
            },
        );
    }

    // Function calls that run an argument as SQL text (`dblink_exec`,
    // `OPENQUERY`, `query_to_xml`): typed `DynamicSqlCall` entries, so the
    // DYNSQL rules fire at the statement level though the surface is an
    // expression, not a dedicated statement type.
    let function_calls = ir::dynamic_sql::collect_function_dynamic_sql_calls(
        &rel_plan,
        stmt,
        script_reasoning.dynamic_sql(),
        sql,
        query.fold.parameters_at(stmt.span()),
    );
    for call_ir in &function_calls {
        facts
            .dynamic_sql_calls
            .push(facts::extract::project_dynamic_sql_call(call_ir));
    }
    // The values a query psql's `\gexec` sends returns run as SQL.
    if let ast::AstStmt::PsqlGexec(_) = stmt {
        if let Some(run) = ir::dynamic_sql::sql_run(stmt, sql, query.fold.synonyms()) {
            match &run.source {
                ir::dynamic_sql::RunSource::Text(text) => {
                    // `\gexec` runs no argument a parameter could be.
                    let call_ir = ir::dynamic_sql::dynamic_sql_call(
                        text,
                        run.node_id,
                        run.span,
                        script_reasoning.dynamic_sql(),
                        sql,
                        &[],
                    );
                    facts
                        .dynamic_sql_calls
                        .push(facts::extract::project_dynamic_sql_call(&call_ir));
                }
                ir::dynamic_sql::RunSource::StagedFile => {}
            }
        }
    }

    // MySQL INTO OUTFILE / DUMPFILE file-export target: lower-time
    // sibling fact (not plan-derivable), projected onto the query
    // surface here. Powers MYSQL-INTO-OUTFILE.
    facts::extract::project_file_export_into(&mut facts, stmt_facts.file_export.as_ref());

    // References to tables / columns that earlier DDL in the script
    // dropped or renamed (Q-FLOW-DROP-REF / Q-FLOW-RENAME-REF /
    // Q-FLOW-COL-DROP).
    let places = StatementPlaces {
        relations: at.relations,
        catalog: query.catalog,
        session: &at.session,
    };
    script_reasoning.attach_stale_references(
        &mut facts,
        position,
        &rel_plan,
        &bindings,
        catalog_for_facts,
        &places,
    );
    Some(facts)
}

/// Where the tables a statement names are: as the relations the
/// statements before it made and the catalog resolve a name under the
/// statement's session ([`catalog::RelationsAt::resolved`]).
struct StatementPlaces<'a> {
    relations: catalog::RelationsAt<'a>,
    catalog: Option<&'a catalog::CatalogIndex>,
    session: &'a ir::SessionContext,
}

impl facts::reasoning::TablePlaces for StatementPlaces<'_> {
    fn place_of(&self, table: &facts::identity::TableRef) -> facts::reasoning::TableIdentity {
        let normalized =
            |part: &facts::IdentName| IdentKey::from_normalized(part.normalized.clone());
        let written = crate::context::node_metadata::TableRef {
            server: table.server.as_ref().map(|part| part.raw.clone()),
            db: table.database.as_ref().map(|part| part.raw.clone()),
            schema: table.schema.as_ref().map(|part| part.raw.clone()),
            name: table.name.raw.clone(),
            span: None,
            unknown: table
                .unknown
                .as_ref()
                .map(facts::identity::UnknownTable::name),
        };
        let resolved = self
            .relations
            .resolved(self.catalog, &written, self.session);
        facts::reasoning::TableIdentity {
            database: table.database.as_ref().map(normalized),
            schema: match (&table.schema, resolved.schema) {
                (Some(schema), _) => Some(normalized(schema)),
                (None, placed) => placed
                    .as_deref()
                    .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            },
            name: normalized(&table.name),
        }
    }
}

/// The last statement of a script as its analysis lowered it to read it as
/// a query ([`Engine::analyze_script_reading_last`](crate::Engine::analyze_script_reading_last)): for a caller that
/// reads more of the statement than the report states.
pub struct LastStatement<'a> {
    pub plan: &'a ir::RelPlan,
    pub bindings: &'a ir::BindingTable,
    /// The catalog context the lowering built.
    pub catalog: &'a ir::IndexedCatalogContext,
    /// The function catalog in force at the statement.
    pub functions: &'a ir::FunctionCatalog,
    /// What the analysis derived of `plan`.
    pub derived: &'a ir::derived_facts::DerivedFacts,
    /// The table each scan of `plan` reads, by the scan's node.
    pub tables: &'a ir::expression_fact::ScanIndex,
}

/// What reads a script's last statement as its analysis lowers it.
pub(crate) type ReadsLast<'a> = dyn FnMut(LastStatement<'_>) + 'a;

/// A script's last statement and what reads it ([`LastStatement`]).
pub(crate) struct ReadLast<'a> {
    pub(crate) stmt: &'a ast::AstStmt,
    pub(crate) read: std::cell::Cell<Option<&'a mut ReadsLast<'a>>>,
}

/// Hands a statement of a script, as the analysis lowered it, to what
/// reads the script's last statement, where it is that statement.
pub(crate) trait ReadsLastStatement {
    fn offer(&self, stmt: &ast::AstStmt, lowered: LastStatement<'_>);
}

impl ReadsLastStatement for ReadLast<'_> {
    fn offer(&self, stmt: &ast::AstStmt, lowered: LastStatement<'_>) {
        if !std::ptr::eq(self.stmt, stmt) {
            return;
        }
        if let Some(read) = self.read.take() {
            read(lowered);
            self.read.set(Some(read));
        }
    }
}
