// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The kinds of object a statement names by words (`MATERIALIZED VIEW`,
//! `ROW ACCESS POLICIES`), read from one table by every statement that
//! names one.

use crate::ast::AstObjectKind;
use crate::parser::core::Parser;

/// A kind's words, its plural's where it has one, and the kind.
struct ObjectPhrase {
    words: &'static [&'static str],
    plural: &'static [&'static str],
    kind: AstObjectKind,
}

const fn phrase(
    words: &'static [&'static str],
    plural: &'static [&'static str],
    kind: AstObjectKind,
) -> ObjectPhrase {
    ObjectPhrase {
        words,
        plural,
        kind,
    }
}

/// Every kind named by words, longest phrases read first where two begin
/// alike (`TABLE FUNCTION` over `TABLE`).
const OBJECT_PHRASES: &[ObjectPhrase] = {
    use AstObjectKind::*;
    &[
        phrase(&["TABLE"], &["TABLES"], Table),
        phrase(&["TABLE", "FUNCTION"], &[], TableFunction),
        phrase(&["VIEW"], &["VIEWS"], View),
        phrase(
            &["MATERIALIZED", "VIEW"],
            &["MATERIALIZED", "VIEWS"],
            MaterializedView,
        ),
        phrase(&["SEMANTIC", "VIEW"], &["SEMANTIC", "VIEWS"], SemanticView),
        phrase(&["DYNAMIC", "TABLE"], &["DYNAMIC", "TABLES"], DynamicTable),
        phrase(
            &["EXTERNAL", "TABLE"],
            &["EXTERNAL", "TABLES"],
            ExternalTable,
        ),
        phrase(&["ICEBERG", "TABLE"], &["ICEBERG", "TABLES"], IcebergTable),
        phrase(&["HYBRID", "TABLE"], &["HYBRID", "TABLES"], HybridTable),
        phrase(&["EVENT", "TABLE"], &["EVENT", "TABLES"], EventTable),
        phrase(
            &["INTERACTIVE", "TABLE"],
            &["INTERACTIVE", "TABLES"],
            InteractiveTable,
        ),
        phrase(
            &["ONLINE", "FEATURE", "TABLE"],
            &["ONLINE", "FEATURE", "TABLES"],
            OnlineFeatureTable,
        ),
        phrase(&["SCHEMA"], &["SCHEMAS"], Schema),
        phrase(&["DATABASE"], &[], Database),
        phrase(&["DATABASE", "ROLE"], &[], Role),
        phrase(&["WAREHOUSE"], &[], Warehouse),
        phrase(&["INTERACTIVE", "WAREHOUSE"], &[], Warehouse),
        phrase(&["USER"], &[], User),
        phrase(&["ROLE"], &[], Role),
        phrase(&["SHARE"], &[], Share),
        phrase(&["APPLICATION"], &[], Application),
        phrase(&["APPLICATION", "PACKAGE"], &[], ApplicationPackage),
        phrase(
            &["APPLICATION", "SERVICE"],
            &["APPLICATION", "SERVICES"],
            ApplicationService,
        ),
        phrase(&["ACCOUNT"], &[], Account),
        phrase(&["MANAGED", "ACCOUNT"], &[], ManagedAccount),
        phrase(&["INTEGRATION"], &[], Integration),
        phrase(&["SECURITY", "INTEGRATION"], &[], SecurityIntegration),
        phrase(&["CATALOG", "INTEGRATION"], &[], CatalogIntegration),
        phrase(&["RESOURCE", "MONITOR"], &[], ResourceMonitor),
        phrase(&["COMPUTE", "POOL"], &[], ComputePool),
        phrase(&["EXTERNAL", "VOLUME"], &[], ExternalVolume),
        phrase(&["CONNECTION"], &[], Connection),
        phrase(&["FAILOVER", "GROUP"], &[], FailoverGroup),
        phrase(&["REPLICATION", "GROUP"], &[], ReplicationGroup),
        phrase(&["STAGE"], &["STAGES"], Stage),
        phrase(&["FILE", "FORMAT"], &["FILE", "FORMATS"], FileFormat),
        phrase(&["FUNCTION"], &["FUNCTIONS"], Function),
        phrase(&["PROCEDURE"], &["PROCEDURES"], Procedure),
        phrase(&["ROUTINE"], &["ROUTINES"], Routine),
        phrase(
            &["DATA", "METRIC", "FUNCTION"],
            &["DATA", "METRIC", "FUNCTIONS"],
            DataMetricFunction,
        ),
        phrase(&["SEQUENCE"], &["SEQUENCES"], Sequence),
        phrase(&["SYNONYM"], &["SYNONYMS"], Synonym),
        phrase(&["STREAM"], &["STREAMS"], Stream),
        phrase(&["TASK"], &["TASKS"], Task),
        phrase(&["PIPE"], &["PIPES"], Pipe),
        phrase(&["TAG"], &["TAGS"], Tag),
        phrase(&["SECRET"], &["SECRETS"], Secret),
        phrase(&["SERVICE"], &["SERVICES"], Service),
        phrase(&["STREAMLIT"], &["STREAMLITS"], Streamlit),
        phrase(&["ALERT"], &["ALERTS"], Alert),
        phrase(&["NETWORK", "RULE"], &["NETWORK", "RULES"], NetworkRule),
        phrase(
            &["MASKING", "POLICY"],
            &["MASKING", "POLICIES"],
            MaskingPolicy,
        ),
        phrase(
            &["ROW", "ACCESS", "POLICY"],
            &["ROW", "ACCESS", "POLICIES"],
            RowAccessPolicy,
        ),
        phrase(
            &["AGGREGATION", "POLICY"],
            &["AGGREGATION", "POLICIES"],
            AggregationPolicy,
        ),
        phrase(
            &["AUTHENTICATION", "POLICY"],
            &["AUTHENTICATION", "POLICIES"],
            AuthenticationPolicy,
        ),
        phrase(
            &["PASSWORD", "POLICY"],
            &["PASSWORD", "POLICIES"],
            PasswordPolicy,
        ),
        phrase(
            &["NETWORK", "POLICY"],
            &["NETWORK", "POLICIES"],
            NetworkPolicy,
        ),
        phrase(
            &["SESSION", "POLICY"],
            &["SESSION", "POLICIES"],
            SessionPolicy,
        ),
        phrase(
            &["PROJECTION", "POLICY"],
            &["PROJECTION", "POLICIES"],
            ProjectionPolicy,
        ),
        phrase(&["JOIN", "POLICY"], &["JOIN", "POLICIES"], JoinPolicy),
        phrase(
            &["MAINTENANCE", "POLICY"],
            &["MAINTENANCE", "POLICIES"],
            MaintenancePolicy,
        ),
        phrase(
            &["PACKAGES", "POLICY"],
            &["PACKAGES", "POLICIES"],
            PackagesPolicy,
        ),
        phrase(
            &["PRIVACY", "POLICY"],
            &["PRIVACY", "POLICIES"],
            PrivacyPolicy,
        ),
        phrase(
            &["SNAPSHOT", "POLICY"],
            &["SNAPSHOT", "POLICIES"],
            SnapshotPolicy,
        ),
        phrase(
            &["STORAGE", "LIFECYCLE", "POLICY"],
            &["STORAGE", "LIFECYCLE", "POLICIES"],
            StorageLifecyclePolicy,
        ),
        phrase(&["CATALOG"], &[], Catalog),
        phrase(&["VOLUME"], &[], Volume),
        phrase(&["EXTERNAL", "LOCATION"], &[], ExternalLocation),
        phrase(&["STORAGE", "CREDENTIAL"], &[], StorageCredential),
        phrase(&["SERVICE", "CREDENTIAL"], &[], ServiceCredential),
        phrase(&["METASTORE"], &[], Metastore),
        phrase(&["LISTING"], &[], Listing),
        phrase(&["DATA", "EXCHANGE", "LISTING"], &[], Listing),
        phrase(&["NOTEBOOK"], &["NOTEBOOKS"], Notebook),
        phrase(&["WORKSPACE"], &["WORKSPACES"], Workspace),
        phrase(&["AGENT"], &["AGENTS"], Agent),
        phrase(
            &["CORTEX", "EXTENSION"],
            &["CORTEX", "EXTENSIONS"],
            CortexExtension,
        ),
        phrase(
            &["CORTEX", "SEARCH", "SERVICE"],
            &["CORTEX", "SEARCH", "SERVICES"],
            CortexSearchService,
        ),
        phrase(&["DATASET"], &["DATASETS"], Dataset),
        phrase(&["DBT", "PROJECT"], &["DBT", "PROJECTS"], DbtProject),
        phrase(&["DCM", "PROJECT"], &["DCM", "PROJECTS"], DcmProject),
        phrase(&["EXPERIMENT"], &["EXPERIMENTS"], Experiment),
        phrase(&["GATEWAY"], &["GATEWAYS"], Gateway),
        phrase(
            &["GIT", "REPOSITORY"],
            &["GIT", "REPOSITORIES"],
            GitRepository,
        ),
        phrase(
            &["IMAGE", "REPOSITORY"],
            &["IMAGE", "REPOSITORIES"],
            ImageRepository,
        ),
        phrase(
            &["ARTIFACT", "REPOSITORY"],
            &["ARTIFACT", "REPOSITORIES"],
            ArtifactRepository,
        ),
        phrase(&["MCP", "SERVER"], &["MCP", "SERVERS"], McpServer),
        phrase(
            &["EXTERNAL", "MCP", "SERVER"],
            &["EXTERNAL", "MCP", "SERVERS"],
            ExternalMcpServer,
        ),
        phrase(&["MODEL"], &["MODELS"], Model),
        phrase(&["MODEL", "MONITOR"], &["MODEL", "MONITORS"], ModelMonitor),
        phrase(
            &["RESTRICTED", "SESSION", "SCOPE"],
            &["RESTRICTED", "SESSION", "SCOPES"],
            RestrictedSessionScope,
        ),
        phrase(&["SNAPSHOT"], &["SNAPSHOTS"], Snapshot),
        phrase(&["SNAPSHOT", "SET"], &["SNAPSHOT", "SETS"], SnapshotSet),
        phrase(&["CONTACT"], &["CONTACTS"], Contact),
        phrase(&["ORGANIZATION", "PROFILE"], &[], OrganizationProfile),
        phrase(&["TRIGGER"], &[], Trigger),
        phrase(&["INDEX"], &[], Index),
        phrase(&["TYPE"], &[], Type),
        phrase(&["DOMAIN"], &[], Domain),
        phrase(&["EXTENSION"], &[], Extension),
        phrase(&["STATISTICS"], &[], Statistics),
        phrase(&["PUBLICATION"], &[], Publication),
        phrase(&["SUBSCRIPTION"], &[], Subscription),
        phrase(&["RULE"], &[], Rule),
        phrase(&["TABLESPACE"], &[], Tablespace),
        phrase(&["VARIABLE"], &[], Variable),
        phrase(&["VAR"], &[], Variable),
        phrase(&["API", "INTEGRATION"], &[], Integration),
        phrase(&["NOTIFICATION", "INTEGRATION"], &[], Integration),
        phrase(&["STORAGE", "INTEGRATION"], &[], Integration),
        phrase(&["COLUMN"], &[], Column),
        phrase(&["EXTERNAL", "METADATA"], &[], ExternalMetadata),
        phrase(
            &["STREAMING", "TABLE"],
            &["STREAMING", "TABLES"],
            StreamingTable,
        ),
        phrase(&["FOREIGN", "CATALOG"], &[], ForeignCatalog),
        phrase(&["FOREIGN", "SCHEMA"], &[], ForeignSchema),
        phrase(&["FOREIGN", "TABLE"], &["FOREIGN", "TABLES"], ForeignTable),
        phrase(&["MODEL", "SERVICE"], &[], ModelService),
        phrase(&["MODEL", "PROVIDER", "SERVICE"], &[], ModelProviderService),
        phrase(&["MCP", "SERVICE"], &[], McpService),
        phrase(&["AGENT", "SERVICE"], &[], AgentService),
        phrase(&["SKILL"], &[], Skill),
        phrase(&["PROVIDER"], &[], Provider),
        phrase(&["RECIPIENT"], &[], Recipient),
        phrase(&["CREDENTIAL"], &[], Credential),
    ]
};

/// Kinds with no variant of their own, named by these words: each is read
/// as [`AstObjectKind::Other`] with its words.
const OTHER_PHRASES: &[&[&str]] = &[
    &["LANGUAGE"],
    &["PARAMETER"],
    &["FOREIGN", "SERVER"],
    &["FOREIGN", "DATA", "WRAPPER"],
    &["LARGE", "OBJECT"],
    &["APPLICATION", "ROLE"],
    &["ASYMMETRIC", "KEY"],
    &["AVAILABILITY", "GROUP"],
    &["BROKER", "PRIORITY"],
    &["COLUMN", "ENCRYPTION", "KEY"],
    &["COLUMN", "MASTER", "KEY"],
    &["COUNTER", "SIGNATURE"],
    &["CRYPTOGRAPHIC", "PROVIDER"],
    &["DATABASE", "SCOPED", "CREDENTIAL"],
    &["EVENT", "NOTIFICATION"],
    &["EVENT", "SESSION"],
    &["EVENT", "TRIGGER"],
    &["EXTERNAL", "DATA", "SOURCE"],
    &["EXTERNAL", "FILE", "FORMAT"],
    &["EXTERNAL", "LANGUAGE"],
    &["EXTERNAL", "LIBRARY"],
    &["EXTERNAL", "RESOURCE", "POOL"],
    &["EXTERNAL", "STREAM"],
    &["EXTERNAL", "STREAMING", "JOB"],
    &["FULLTEXT", "CATALOG"],
    &["FULLTEXT", "INDEX"],
    &["FULLTEXT", "STOPLIST"],
    &["JSON", "INDEX"],
    &["MESSAGE", "TYPE"],
    &["PARTITION", "FUNCTION"],
    &["PARTITION", "SCHEME"],
    &["REMOTE", "SERVICE", "BINDING"],
    &["RESOURCE", "POOL"],
    &["SEARCH", "PROPERTY", "LIST"],
    &["SECURITY", "POLICY"],
    &["SELECTIVE", "XML", "INDEX"],
    &["SENSITIVITY", "CLASSIFICATION"],
    &["SERVER", "ROLE"],
    &["SYMMETRIC", "KEY"],
    &["WORKLOAD", "CLASSIFIER"],
    &["WORKLOAD", "GROUP"],
    &["XML", "SCHEMA", "COLLECTION"],
];

impl Parser<'_> {
    /// The kind of object written at token `i`, and the index past its
    /// words: the longest phrase written there.
    pub(crate) fn object_kind_at(&self, i: usize) -> Option<(AstObjectKind, usize)> {
        let typed = self.typed_kind_at(i, |phrase| phrase.words);
        let other = OTHER_PHRASES
            .iter()
            .filter_map(|words| {
                self.words_end(i, words).map(|end| {
                    let lexemes = words.iter().map(|w| (*w).to_string()).collect();
                    (AstObjectKind::Other { lexemes }, end)
                })
            })
            .max_by_key(|(_, end)| *end);
        match (typed, other) {
            (Some(typed), Some(other)) if other.1 > typed.1 => Some(other),
            (Some(typed), Some(_) | None) => Some(typed),
            (None, other) => other,
        }
    }

    /// The kind whose plural is written at token `i` (`TABLES`,
    /// `ROW ACCESS POLICIES`), and the index past its words.
    pub(crate) fn plural_object_kind_at(&self, i: usize) -> Option<(AstObjectKind, usize)> {
        self.typed_kind_at(i, |phrase| phrase.plural)
    }

    /// The kind of the longest phrase of the table written at `i`, its
    /// words as `words_of` gives them.
    fn typed_kind_at(
        &self,
        i: usize,
        words_of: fn(&ObjectPhrase) -> &'static [&'static str],
    ) -> Option<(AstObjectKind, usize)> {
        OBJECT_PHRASES
            .iter()
            .filter(|phrase| !words_of(phrase).is_empty())
            .filter_map(|phrase| {
                self.words_end(i, words_of(phrase))
                    .map(|end| (phrase.kind.clone(), end))
            })
            .max_by_key(|(_, end)| *end)
    }
}
