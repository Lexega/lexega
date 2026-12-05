// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Statement-kind aliases. A rule may write `kind: any_dml`; when it loads,
//! the alias is written as the kinds it stands for (`kind: { in: [...] }`).

use super::compile::is_statement_kind_path;
use super::predicate::{Predicate, PredicateLiteral, ScalarMatch, ScalarOp};
use crate::facts::StatementKind;

/// Resolve an alias to its concrete `StatementKind` set. Returns `None`
/// when the identifier is not a registered alias (callers should treat
/// it as a concrete `StatementKind` token instead).
pub fn resolve_alias(name: &str) -> Option<&'static [StatementKind]> {
    use StatementKind::*;
    Some(match name {
        // Query-bearing
        "any_query" => &[Select, SetSelect],
        "any_dml_write" => &[Insert, Update, Delete, Merge, MultiInsert],
        "any_dml" => &[
            Select,
            SetSelect,
            Insert,
            Update,
            Delete,
            Merge,
            MultiInsert,
        ],

        // Table DDL
        "any_table_ddl" => &[
            CreateTable,
            AlterTable,
            DropTable,
            Truncate,
            RenameTable,
            CloneTable,
            DropAllRowAccessPolicies,
        ],

        // View DDL (regular + materialized)
        "any_view_ddl" => &[
            CreateView,
            AlterView,
            DropView,
            CreateMaterializedView,
            AlterMaterializedView,
            DropMaterializedView,
        ],

        // Policy DDL — all 24 (3 actions × 8 policy kinds)
        "any_policy_ddl" => &[
            CreateMaskingPolicy,
            AlterMaskingPolicy,
            DropMaskingPolicy,
            CreateRowAccessPolicy,
            AlterRowAccessPolicy,
            DropRowAccessPolicy,
            CreateNetworkPolicy,
            AlterNetworkPolicy,
            DropNetworkPolicy,
            CreateSessionPolicy,
            AlterSessionPolicy,
            DropSessionPolicy,
            CreatePasswordPolicy,
            AlterPasswordPolicy,
            DropPasswordPolicy,
            CreateAggregationPolicy,
            AlterAggregationPolicy,
            DropAggregationPolicy,
            CreateProjectionPolicy,
            AlterProjectionPolicy,
            DropProjectionPolicy,
            CreateJoinPolicy,
            AlterJoinPolicy,
            DropJoinPolicy,
            CreateAuthenticationPolicy,
            AlterAuthenticationPolicy,
            DropAuthenticationPolicy,
        ],

        // Privilege
        "any_grant" => &[Grant, Revoke, Deny],

        // Stage / integration
        "any_stage_ddl" => &[CreateStage, AlterStage, DropStage],
        "any_integration_ddl" => &[
            CreateApiIntegration,
            AlterApiIntegration,
            DropApiIntegration,
            CreateStorageIntegration,
            AlterStorageIntegration,
            DropStorageIntegration,
            CreateNotificationIntegration,
            AlterNotificationIntegration,
            DropNotificationIntegration,
            CreateExternalAccessIntegration,
            AlterExternalAccessIntegration,
            DropExternalAccessIntegration,
        ],

        // Session parameters: `alter_session` is Snowflake's `ALTER SESSION
        // SET | UNSET`, `pg_set` is `SET` and `RESET`.
        "alter_session" => &[SetParameter, ResetParameter],
        "pg_set" => &[SetParameter, ResetParameter, ShowParameter],
        // `REFRESH`, by the name PostgreSQL's `REFRESH MATERIALIZED VIEW` had.
        "pg_refresh_matview" => &[Refresh],

        // Bulk load
        "any_copy" => &[
            CopyIntoTable,
            CopyIntoLocation,
            BulkInsert,
            BqLoadData,
            BqExportData,
        ],

        _ => return None,
    })
}

/// `predicate` with each alias it compares the statement's kind with
/// written as the kinds the alias stands for. Only the statement's own scope
/// is read: inside a quantifier, `kind` is a field of the element.
pub(crate) fn expand_kind_aliases(predicate: Predicate) -> Predicate {
    match predicate {
        Predicate::AllOf(parts) => {
            Predicate::AllOf(parts.into_iter().map(expand_kind_aliases).collect())
        }
        Predicate::AnyOf(parts) => {
            Predicate::AnyOf(parts.into_iter().map(expand_kind_aliases).collect())
        }
        Predicate::Not(inner) => Predicate::Not(Box::new(expand_kind_aliases(*inner))),
        Predicate::Scalar(scalar) => Predicate::Scalar(expand_scalar(scalar)),
        Predicate::Relational(relational) => Predicate::Relational(relational),
    }
}

fn expand_scalar(scalar: ScalarMatch) -> ScalarMatch {
    if !is_statement_kind_path(&scalar.path) {
        return scalar;
    }
    let op = match scalar.op {
        ScalarOp::Eq(lit) => alias_kinds(&lit).map_or(ScalarOp::Eq(lit), ScalarOp::In),
        ScalarOp::EqExplicit(lit) => {
            alias_kinds(&lit).map_or(ScalarOp::EqExplicit(lit), ScalarOp::In)
        }
        ScalarOp::Neq(lit) => alias_kinds(&lit).map_or(ScalarOp::Neq(lit), ScalarOp::NotIn),
        ScalarOp::In(lits) => ScalarOp::In(flattened(lits)),
        ScalarOp::NotIn(lits) => ScalarOp::NotIn(flattened(lits)),
        op @ (ScalarOp::Gt(_)
        | ScalarOp::Lt(_)
        | ScalarOp::Gte(_)
        | ScalarOp::Lte(_)
        | ScalarOp::Matches(_)
        | ScalarOp::Contains(_)
        | ScalarOp::ContainsAny(_)
        | ScalarOp::ContainsAll(_)
        | ScalarOp::InList(_)
        | ScalarOp::NotInList(_)
        | ScalarOp::AllInField(_)
        | ScalarOp::Exists(_)
        | ScalarOp::IsNull(_)
        | ScalarOp::Range { .. }) => op,
    };
    ScalarMatch {
        path: scalar.path,
        op,
    }
}

/// `lits`, each alias among them written as its kinds.
fn flattened(lits: Vec<PredicateLiteral>) -> Vec<PredicateLiteral> {
    lits.into_iter()
        .flat_map(|lit| alias_kinds(&lit).unwrap_or_else(|| vec![lit]))
        .collect()
}

/// The kinds the alias `lit` names, as a rule writes each. None where `lit`
/// is no alias, which then stands as written.
fn alias_kinds(lit: &PredicateLiteral) -> Option<Vec<PredicateLiteral>> {
    let PredicateLiteral::String(name) = lit else {
        return None;
    };
    resolve_alias(name)?
        .iter()
        .map(|kind| match serde_json::to_value(kind) {
            Ok(serde_json::Value::String(written)) => Some(PredicateLiteral::String(written)),
            Ok(_) | Err(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alias_of_the_statement_kind_is_written_as_its_kinds() {
        let parsed = |yaml: &str| {
            let value: serde_json::Value = serde_yaml_ng::from_str(yaml).expect("yaml");
            expand_kind_aliases(super::super::predicate::parse_predicate(&value).expect("parses"))
        };
        let kinds = |names: &[&str]| -> Vec<PredicateLiteral> {
            names
                .iter()
                .map(|name| PredicateLiteral::String(name.to_string()))
                .collect()
        };
        let Predicate::Scalar(scalar) = parsed("kind: alter_session") else {
            panic!("a scalar");
        };
        assert_eq!(
            scalar.op,
            ScalarOp::In(kinds(&["set_parameter", "reset_parameter"]))
        );
        let Predicate::Scalar(scalar) = parsed("kind: { not_in: [select, pg_set] }") else {
            panic!("a scalar");
        };
        assert_eq!(
            scalar.op,
            ScalarOp::NotIn(kinds(&[
                "select",
                "set_parameter",
                "reset_parameter",
                "show_parameter"
            ]))
        );
        // Inside a quantifier `kind` is the element's.
        let Predicate::Relational(relational) =
            parsed("diff.events: { exists: { kind: any_dml } }")
        else {
            panic!("a quantifier");
        };
        let super::super::predicate::Quantifier::Exists(body) = relational.quantifier else {
            panic!("exists");
        };
        assert_eq!(
            *body,
            super::super::predicate::parse_predicate(&serde_json::json!({"kind": "any_dml"}))
                .expect("parses")
        );
    }

    #[test]
    fn unknown_alias_returns_none() {
        assert!(resolve_alias("not_an_alias").is_none());
    }

    #[test]
    fn any_dml_includes_select_and_insert() {
        let resolved = resolve_alias("any_dml").expect("alias resolves");
        assert!(resolved.contains(&StatementKind::Select));
        assert!(resolved.contains(&StatementKind::Insert));
        assert!(resolved.contains(&StatementKind::Merge));
    }

    #[test]
    fn any_policy_ddl_has_27_variants() {
        let resolved = resolve_alias("any_policy_ddl").expect("alias resolves");
        assert_eq!(resolved.len(), 27);
    }
}
