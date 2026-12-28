# Changelog

## 3.6.0

### Breaking

- `options::Value::arity` gives an `Arity`. It replaces `is_flag`, `takes_value` and `is_optional`.

### Added

- `output::source_line` is public.

### Changed

- Text and Markdown reports say what lowers the confidence, such as statements that weren't fully checked. They mention placeholders only for templates.

## 3.5.1

### Fixed

- `lexega` missed the statements after a SQL Server `SET ROWCOUNT 0` and similar options when there was no `;`.

## 3.5.0

### Added

- `--explain-facts` takes `--format yaml`: the same document `--format json` prints.
- `--explain-facts` lists each statement inside SQL text the script runs, with `in_sql_text: true`.
- SQL text written as a string, as in `EXECUTE IMMEDIATE 'SELECT email FROM customers'`, is checked against the catalog.
- `catalog pull` for Databricks records each table's format from Unity Catalog (`"format": "delta"`, or the format's name for another).
- `analyze`, `review` and `ci` take `--exclude <PATH>`, once for each folder or file you don't want checked. Lexega still reads those files, so your other files can use what they define. Each report says how many files were left out.
- `catalog inspect` counts a snapshot's definitions by kind, and says how many have no SQL and why. It also checks the `.defs` file beside the snapshot, and stops with an error if any SQL in the file is missing or was changed.
- `catalog pull --provider postgresql` and `catalog pull --provider mysql` have an extractor of their own: `lexega-pg-catalog` and `lexega-mysql-catalog`. They take the same connection flags as SQL Server: `--server`, `--port`, `--user`, `--password-env`, `--encrypt` and `--trust-server-cert`. The MySQL snapshot says which kinds of object the user may not list, such as procedures without `SHOW_ROUTINE`.
- `catalog pull` saves the SQL of your views, procedures and other objects. It saves the SQL of views, materialized views, dynamic and streaming tables, procedures, functions, triggers, tasks, alerts, pipes, MySQL events and SQL Server Agent jobs. It also lists streams, stages, sequences, synonyms and external tables. It writes the SQL to `<out>.defs`. If your login can see an object but not its SQL, the snapshot says why. `--definitions none` saves no SQL, and `--definitions view,procedure` saves only the SQL of views and procedures.
- `catalog pull --provider mssql` signs in with a Windows account when you pass `--auth kerberos` after the `--`. It takes the account's password, a file with `--keytab`, or the ticket from `kinit`. `--kdc` names a domain controller, and `--spn` gives the server's service name.
- `catalog pull` takes `--include-schema shop.mart_*` and `--exclude-schema *.dbo`.
- `catalog pull --update catalog.json` keeps the SQL of objects that haven't changed since that snapshot.
- `catalog diff` lists the definitions that were added, removed or changed. It names the table of each trigger, since PostgreSQL lets two tables have a trigger of the same name.
- `definition_store::ZipStore` reads the `.defs` file.
- `cmd_ci::reviewed_range` says which commit range a `ci` command line reviews. `io::read_as_the_base_has_it` reads any file as the base of a range has it.
- `Session::place_note` adds a few words beside a finding's place in a Markdown report. The open build adds none.
- `io::HttpClient::trusting_only` makes a client that trusts one certificate, which it knows by its SHA-256 digest, and no other. `io::OneCertificateError` says why there is none.
- `cmd_ci::split_paths_and_options`, `cmd_ci::repository_top`, `cmd_ci::asks_for_help`, `git::repository_root_of`, `io::StagedUpload`, `io::is_web_uri`, `cmd_catalog::resolve_default_catalog_sidecar` and `cmd_catalog::catalog_sidecar_is_runnable` are public.

### Changed

- `extension::SessionOptions` has a new field, `trace_keeps`: which part of each statement's trace the run prints. `--explain-facts` and `--explain-findings` keep only their own part, unless `--report-out` writes the whole.
- `extension::ConnectedSet` has a new field, `read_after`, a list of `ReadAfter`: each file read after a later file that creates a table or view it uses.
- `extension::FormatRenderOptions` has a new field, `dialect`: the dialect of the rendered text.
- `lexega` reads a script's statements in the order they are written. A `USE` or `SET` still applies to the statements after it: after `USE DATABASE alpha`, `CREATE TABLE t (a INT)` creates `alpha.t`. After a block, a branch or a loop that may change the database, schema or role, and after a call to a procedure the script defines, `lexega` treats them as unknown and says so in coverage.
- `lexega` no longer uses the tables and views a script creates when it checks later statements. With a catalog, a later read of such a table lists it as missing and fires `CAT-TBL-UNKNOWN`. `TBL-DROP` and `TBL-TRUNCATE` fire on a table the script created as temporary, as on a permanent table. The report counts these rules among those checked without every fact they read.
- `lexega` no longer fills `script_context.routine_calls`. A custom rule on that fact, such as one for `definition: not_found`, doesn't fire.
- `lexega` checks the SQL text of `EXEC @p N'DELETE FROM dbo.orders'` where `@p` is set to `sp_executesql` before it, as it checks `EXEC sp_executesql N'…'`. It used to list the run in coverage as not read.
- `lexega` doesn't read SQL text passed to a procedure the script defines. `CALL run_sql('DELETE FROM orders')` is listed in coverage as not read.
- `lexega --trace` no longer masks a password whose secret status comes from a table, view or procedure the same script creates, such as `UPDATE v_users SET p = 'x'` after `CREATE VIEW v_users AS SELECT id, password AS p FROM users`. No report format prints these values.
- `recognition::FULL_BUILD_COMMANDS` lists `serve`.

### Fixed

- `--explain-facts` on an input with no statements prints a document listing none (`total_statements: 0`), or "The input holds no statements." in text, where it printed an error about trace mode.
- `--policy`, `--custom-rules`, `--exceptions` and `--catalog` read an `az://` file with the current Azure CLI. The read failed with "Target stream handle must be seekable".
- `--explain-facts` with `--no-builtin` and no custom rules lists the statements and their facts. It printed an error about trace mode.
- `catalog pull` for Databricks gave a shallow clone and a metric view the kind `Unknown`. A shallow clone is now a `Table`, or an `ExternalTable` where its files are outside Databricks, and a metric view is a `View`.

## 3.4.0

### Changed

- Built for a `*-linux-musl` target, the `lexega` binary uses `mimalloc` as its global allocator. musl's own allocator made analysis 1.5 to 1.8 times slower. Builds for other targets are unchanged.

## 3.3.0

### Breaking

- `extension::PolicyOutcome.places` gives what the policy did at each place of the report it decided. The driver records it on the report before `--min-severity` filters the report.
- `extension::BlockedBy.rules` lists every rule a decision blocks on, as `BlockingRule { rule_id, description, exceptions_missed }`. `exceptions_missed` gives one sentence for each exception for the rule, saying why that exception applied to none of the rule's findings. It replaces the single `rule_id` and `description`. `output::findings_and_places` gives the total of findings and the number of places they are listed at.
- `extension::Capability::Impact` is new. `review --impact` needs it, so `Extension::authorize` decides whether the run may use it. A `match` on `Capability` names it.
- `BaseAnalysis::Findings` carries a `BasePairs`: `Compared(pairs)` where the session compared the base with the head, and `ByStructure` where it did not. The driver pairs a `ByStructure` base with `StatementPairs::structural`.
- `extension::Session::dialect_notes` is gone. `Session::project_readings` gives each dbt project the run read, by its root and in root order, with the `lexega_core::template::profile::ProjectReading` it was read with. It is empty by default. The analyze driver lists a project as a project-file gap where neither its profile's adapter nor `--dialect` gave its dialect (`io::project_reading_gap`). It adds a run note for each project that `--dialect` reads in a dialect other than its adapter's (`io::project_reading_run_note`).
- `io::dialect_of_adapter` and `io::adapter_dialect_note` are gone. `ProjectReading::new` decides a project's dialect, and `io::project_reading_note` is what a session says when it first reads a project.
- `extension::Extension::held_text_note(cause)` names what reads the SQL text a statement runs that this build did not follow. The note is printed on the line of each path listed with that cause. It is `None` by default. `coverage::text`, `coverage::markdown` and `coverage::run_note` take the extension.
- `io::collect_sql_files` and `io::collect_sql_files_named` list the `dbt_project.yml` of each project whose run hooks a recursive walk runs: one the walk meets, and the one whose source path holds the walked folder, where it may declare a hook (`template::RunHooks`). `RecognitionSession::render_file` refuses a project file as not rendered.

### Added

- `io::is_jinja_template` says whether a text is a Jinja template, as analysis decides it: the text holds a Jinja delimiter outside its SQL comments, and its Jinja is well formed. A `{{` inside a SQL comment makes no template. `fmt` decides by it, and reads a text that is not a template with `JinjaDelimiters::Text`.

### Changed

- `output::Thresholds::shows` is true for a finding a policy blocks, whatever its level. The counts of findings not shown leave such a finding out.
- `io::list_uri`, `list_uri_recursive`, `write_uri` and `write_new_uri` refuse a location whose scheme is not `s3://`, `gs://` or `az://`, and so does `artifacts::write_report_artifact` (`--report-out`). Before, they read such a location as a local path.
- `coverage::text`, `coverage::markdown` and `coverage::run_note` head the project files "N project files not fully checked". They said "not read, outside the run's paths".
- The single-source report lists the run's project-file gaps in its coverage.
- `io::SessionCatalogs::from_column_tags` reads names as the run's dialect reads them where no provider is named (`lexega_core::catalog_provider_by_name`). In MySQL and BigQuery, such a catalog now keeps a table name's case, as the facts do.
- `output::print_fact_explanation` prints the scope kinds `quantified_subquery` and `function_input_subquery`.

## 3.2.0

### Breaking

- `extension::Extension` has a new method, `persists_docs(commit, project_root, resources)`: for each `extension::DocumentedResource` (a model, seed or snapshot by `DocumentedKind` and name, and its `DocumentedPart`, its own description or its columns'), whether dbt writes that documentation into the warehouse as comments at that commit, `None` where the build cannot tell. `recognition::Recognition` answers `None`. `git::get_changed_files` takes the question as a `git::PersistsDocs`. A YAML change counts as documentation only when it changes nothing but the `description` and `docs` dbt reads as documentation, and no description it changes is one the answer says is written, or cannot tell.
- `extension::Session::analyze_removed` is now `Session::analyze_base(file, base)`. It takes the file's `extension::BatchFile` and an `extension::BaseVersion`: `Removed { text }` for a file the change removes, or `Held { commit, path }` for one the head holds, with the base commit and the file's path there. The session reads a held file's base itself, so a session that already read it for its comparison does not read it again. It returns an `extension::BaseAnalysis`. For a removed file that is `Removal(report)`, or `Unreported`, as before. For a held file it is `Absent`, where the base does not hold the file; the base's `Findings(report)`, read in the base's environment as the file was read in the head's; `Unread(reason)`, a base that could not be read, rendered or analyzed; or `Uncompared(reason)`, a base read whose findings cannot be compared with the head's. By default a removal is unreported, and a held base is read at the base commit, then rendered and analyzed as the session renders and analyzes any source, an error being `Unread`.
- In a review, the batch driver leaves out of each file's report what its base raises too (`analyzer::AnalysisReport::leave_out_raised_by`), before the policy decides and before any output. It then drops a change finding the head raises too: the same rule, on a line one of the head's findings covers. A session's report holds its change findings as the comparison gave them, unmerged. The JSON and YAML batch summary of a review has `already_at_base`, the count of what was left out, and the text, Markdown, SARIF and GitLab reports say it. Where a base is not read, the file's coverage entry gets a base-side `not_compared` gap, and where its findings cannot be compared, a base-side `findings_not_compared` gap; neither where the session's comparison already names the base not compared.
- `extension::BaseAnalysis::Findings` holds an `analyzer::StatementPairs` beside the base's report: each head statement paired with the base statement it is an edit of, where the session compared the two, and none where it did not. The batch driver passes them to `leave_out_raised_by`.

- `output::truncate_for_table` is gone. `output::print_analyze_markdown` prints each message whole in its table's cell, with `|` written `\|` and each line break `<br>`, as the batch Markdown report does.
- `coverage::follow_macros` takes each model the change renders differently as a `coverage::RenderedThrough`: its path and the files of the macros that render it or name its relation. Each macro file's entry lists the models whose files include it (`coverage::models_calling`); one no model calls is a gap. `extension::Session::rerendered_macro_files` gives those files by the model's path, empty by default.
- `extension::SessionOptions::masking` is gone: a report masks only a value with evidence that it is a secret, which needs no setting. `io::rule_corpus` says on stderr that a `masking:` the custom rule file sets does nothing.
- `extension::PolicySetup` holds the policy and its exceptions as the run read them, in `policy: &io::GoverningText` and `exceptions: Option<&io::GoverningText>`. They replace `policy_path` and `exceptions_path`. A gate parses each one's `text` and names it by its `uri`.
- `extension::PolicyOutcome` holds a `verdict` (`PolicyVerdict::Allowed`, `Blocked` or `Unanalyzed`) in place of `allowed`; `PolicyVerdict::allowed()` answers what the field did.
- `extension::SourceCase` has two new fields: `strict`, the run's strict mode, and `unrendered`, why the source's template did not render. A gate deciding in runtime mode refuses a source whose template did not render, and SQL a strict mode finds not fully analyzed; `PolicyVerdict::Unanalyzed` is either refusal, and the run exits 1.
- `extension::ChangeRange` has a new field, `impact`: whether the session's comparison names the columns downstream of a column the change removes. `review --impact` sets it.
- `extension::ChangeRange` has a new field, `sql_names`: which files the run reads as SQL.
- `types::BatchProcessingConfig` has a new field, `min_change_severity`: the level `review --min-change-severity` shows change findings at. Code that builds a `BatchProcessingConfig` with a struct literal sets it.
- `io::read_sql_file` returns an `io::ReadError` (the file could not be read, or its bytes are not text) instead of a `String`. Its `Display` is the message the `String` held.
- `extension::Session::not_compared` is gone. `Session::comparison_gaps` gives, by the file's reported path, what comparing a changed or removed file with its base left unchecked, as an `extension::ComparisonGaps`: each side's statements not read whole and a side not compared. `Session::change_coverage` gives the coverage entries of the project files outside the change that comparing it could not read, which the ledger lists apart from the changed paths. `Session::changed_models_reached` gives the changed models that a change to the project's macros or configuration renders differently too. `Session::change_notes` gives only what is no gap of a path, such as an `--impact` removal.
- `extension::FileFailure` has a new variant, `Unread`, for a side of a file that could not be read.
- `extension::SourceCase` has a new field, `strict_refused`, and `extension::BatchCase` two, `strict` and `strict_refused`: how many places of the source the run's strict mode refuses. A gate refuses a source with any, as the run fails, unless the policy blocks it.
- `extension::PolicyOutcome` has a new field, `blocked_by`, an `extension::BlockedBy`: the rule, the policy entry's description and the decision's reason, where the decision blocks the source.
- `git::FileAtCommitError::Unreadable` holds a `git::UnreadAtCommit`: a symbolic link, a submodule, a file whose bytes are not text, or a git failure. `UnreadAtCommit::unread` gives the coverage reason.
- `extension::Extension::top_help` returns the top-level usage, and `Extension::usage` now prints it by default. `usage::print_top_usage` is gone; `usage::top_help` returns the text.
- `cmd_catalog::handle_catalog_command` and `usage::print_catalog_usage` take the run's `&dyn Extension`.
- `output::write_text_entries` takes an `output::PlacesListed` in place of a count: `Every` place of each entry, or the `First(n)`, then how many more there are.
- `output::BelowThreshold` counts the context entries a threshold leaves out apart from its findings: `count_context` counts them, and `json` gives them in `context_count`. `sentence` is now `sentences`, and it and `markdown` return a `Vec<String>`: the findings' sentence, then the context entries', each only where the threshold left one out.
- `io::DIALECT_OPTIONS` is gone: `io::dialect_options()` lists the dialects from `io::DIALECTS`, which `io::resolve_dialect` reads.
- `extension::Session::analyze_planned` returns an `extension::PlannedAnalysis`: `Analyzed` with the render and report it returned before, or `Deferred`, where the file reads a file of the batch not analyzed yet. The batch driver then puts the file back first among the files left, asks `Session::order_remaining` to order them, and analyzes it again where it lands. `analyze` of one file analyzes a deferred file again at once.
- `extension::PolicySetup::report_artifact_format` is gone. The driver writes `--report-out` with what the run shows, with a policy or without, so a gate writes only the risk report each decision names, beside the decision. A batch's JSON and YAML output print, beside each file's decision, the report `--min-severity` filters.
- `git::get_changed_sql_files` is gone. `git::get_changed_files` and `git::ChangedFiles` are public: every path a range changes, the paths not read as SQL, submodule entries and dbt project configuration in `ChangedFiles::others`, and in `ChangedFiles::moved_from` the path each path moved from. Each takes the run's `io::SqlNames`. The listing comes from `git diff --raw`, so a submodule entry is known by its mode. A path no run reads as SQL reads only the dbt projects above it, not the whole tree.

### Added

- `git::sql_files_at_commit_under` is replaced by `git::files_at_commit_under`, which returns the files a commit holds under the paths, by kind, as a `git::ChangedFiles`, keeping what its `git::Listing` says: `Read` the SQL, macro and embedded files alone (its `sql.files` are what the old function returned), `Every` every path. In a review, the batch driver analyzes a file the session adds wherever the head holds it under the paths, a file that is not SQL included.

- `cmd_analyze::NotReadTally` counts the statements one or more reports did not read whole, by `analyzer::NotReadKind`, with where each is, and gives each kind's coverage line: its label, what it means, the count and the places. Every text and Markdown report writes its coverage lines from it. `cmd_analyze::unrecognized_lines` is gone: the Unrecognized line counts the statements that did not parse, where it subtracted the other skipped statements from the skipped count.
- `recognition::RecognitionSession` reads each source in its dbt project's profile's adapter dialect where the run sets none (`io::dialect_of_adapter`), and renders a file's substitutions in it (`render_file`). `io::adapter_dialect_note` is what a session says of it, nothing for Snowflake. `extension::Session::dialect_notes` gives each project whose adapter no dialect reads as a run note, empty by default. `io::SessionCatalogs::index_for` gives a dialect's index, building it the first time.
- `recognition::RecognitionSession` starts each source in the database and schema of its dbt project's profile (`lexega_core::template::profile::project_target`), the project of the file it names or of the working directory, each part `--default-schema` or `.lexega.toml` gives coming first (`io::session_parts`). It renders no template: a profile's database, schema or adapter written as one is not taken, and the session says so on stderr, once a project. `io::project_of` is new: the root of the dbt project a file is in.
- `git::FileAtCommitError` is `Clone`.
- `io::yaml_text` writes a value as YAML in the shape of its JSON, each enum variant a field and never a YAML tag, and `io::YamlWriteError` says why it could not. Every YAML output of the drivers and `artifacts` is written with it: the report of one file and of a batch, `--report-out` and decision files, and `--explain-findings`. A batch's YAML report holds the document its JSON report holds, `engine_version` included.
- `artifacts::resolve_report_format` and `artifacts::ReportFormatConflict` are public: the format of a `--report-out` artifact, from `--report-artifact-format`, else the target's extension, else a fallback, and the error when the two contradict each other.
- `extension::Session::order_remaining` orders the files of the planned batch left to analyze after a deferral: each after the files it was deferred behind, the order otherwise as it was. By default it leaves the order as it is.
- `extension::Session::plan_analyzed` tells the session which files of the planned batch the driver analyzes. The batch driver calls it when it leaves out a file the session planned, as a `review` with path arguments leaves out a model outside them that the change renders differently. A file that reads a file left out then reads it as one the batch does not analyze. By default it does nothing.
- `options`: each command's options, declared once. A `Declaration` gives an option's spellings (long, short, `aliases` that help lists, `former` ones it leaves out), its `Value` (`None`, `Text`, `OneOf` a closed set, or `Optional`, a closed set whose value may be left out), whether a second, different value is refused (`once`), its `Help` lines and its `Listing` (`Always`, `Offered(Capability)`, `DebugBuilds`, `Never`). A closed set is a `ValueSet<T>`: each `Choice` with its name, the hidden aliases it accepts too, and whether help lists it, compared as a `Fold` says; `read` gives the `T` a spelling names, and the `Choices` trait gives the set without its type. `option_table!` writes an enum naming a command's options and its `Table`, one `Spec` per variant, each with a `Build` that makes the command's own argument type of the option, carrying its value as the option's kind gives it (`(text)`, `(read SET)`, `(optional)`, or none for a flag), checked against the option's `Value` when the table compiles; spellings accepted only to refuse them are `Refusal`s. `Parser` reads a command line against a table and yields each `Arg` (the command's argument, or a positional) or a `ParseError` (`Unknown`, `Missing`, `Repeated`, `Refused`), in order, under a `Grammar` that says what `--` and an unknown option are. `fail` and `refuse` stop a run on an error. `HelpText` prints a help with each option's lines from its table. `CommandTable` is a command's tables without their types (`OptionTable`), the tables of the commands it inherits, and its help; `table_problems` lists what is wrong with a build's tables and helps.
- `command_tables(ext)` gives every command's tables in a build: the program's own options (`TOP_OPTIONS`), the built-in commands' (`cmd_analyze::ANALYZE_OPTIONS`, `cmd_review::REVIEW_OPTIONS`, `cmd_ci::CI_OPTIONS`, `cmd_fmt::FMT_OPTIONS`, `cmd_catalog::CATALOG_OPTIONS` and `CATALOG_PULL_OPTIONS`), then `Extension::command_tables`, the tables of the commands an extension adds.
- The closed sets the built-in commands read: `io::DIALECTS`, `io::CATALOG_PROVIDERS`, `color::COLORS`, `artifacts::REPORT_ARTIFACT_FORMATS` and `DECISION_ARTIFACT_FORMATS`, `types::RENDER_DIAGNOSTICS`, `cmd_analyze::STRICT_MODES`, `RISK_LEVELS` and `OUTPUT_FORMATS`, `cmd_fmt::STYLES`. Each `from_cli_arg` reads its set. `cmd_analyze::DIALECT`, `STRICT`, `FORMAT` and `MIN_SEVERITY` are the declarations other commands reuse.
- `recognition::FULL_BUILD_COMMANDS` is public and lists `policy-init` and `decisions`.
- `usage::analyze_help`, `review_help`, `ci_help`, `fmt_help` and `catalog_help` return each help as text; `usage::global_options` adds the program's options to a top-level usage.
- `extension::Session::change_notes` gives what comparing a change found that no finding carries and that is no gap of a path, a sentence each, such as a column an `--impact` removal leaves read downstream. It returns nothing by default. `review` adds each sentence to its report's notes.
- `coverage`: the run's coverage ledger as each output shows it (`text`, `markdown`, `json`, `run_note`, each told by a `RunPaths` what the run's paths are), and the entries the drivers make of what they read (`skipped_entry`, `unread_entry`, `follow_macros`). `analyze`, `review` and `ci` record every path in scope; the strict mode decides on the ledger alone, and `--strict` fails on every gap on the head side of a change, a submodule entry, a dbt project's YAML and a changed macro file no model the run analyzed calls among them. Each decision on a path lists every gap the run knows of it, an embedded file's places not read included.
- `io::SqlNames`: which files a run reads as SQL. `has_sql_name` knows `.sql`, `.pgsql`, `.psql`, `.tsql`, `.ddl`, `.dml`, `.prc`, `.vw`, `.udf`, `.fnc`, `.trg`, `.hql`, `.sql.j2` and `.sql.jinja`; `SqlNames::of_working_tree` adds the `[files] read_as_sql` globs of `.lexega.toml`, and `SqlNames::of_range` those of both commits and each file a path argument names; a base commit's file that cannot be read or parsed gives no glob, which `SqlNames::notes` says. `io::collect_sql_files_named` scans with it; `io::collect_sql_files`, which `fmt` uses, still finds `.sql` files only. Only a `.sql` file of a dbt macro path holds macros. `io::slash_separated` writes a path with `/` between its parts.
- `output::BelowThreshold` counts the findings `--min-severity` leaves out (`count`, over any iterator of findings) and says what lists them.
- `review` takes `--min-change-severity <level>`. `BatchProcessingConfig::thresholds` gives a run's levels as an `output::Thresholds`: a change finding (`RuleMatch::is_change`) is shown at `change`, every other finding at `findings`, and `change` is `--min-severity`'s level where the option is not given. The policy decides before either filters the report. The text, Markdown and JSON summaries say what each level hid apart; JSON's `below_threshold` keeps `threshold`, `count` and `lowest` and adds `findings` and `change_findings`. `ci` passes the option on to `review`, and drops it with its value on a push run, as it drops `--impact`.
- `review` takes `--impact`, which it passes to the session in `ChangeRange::impact`. `ci` passes it on to `review`, and drops it on a push run as it drops `--pr-comment`.
- `io::read_governing_file` reads the file that `--policy`, `--exceptions` or `--custom-rules` names. In a run over a commit range, it reads the file as the range's base commit has it. It reads any other file as given: a URI, a path outside the repository, or a path the base commit doesn't have. `io::GoverningText` holds the text and the change the range makes to the file. `io::read_governing_files_or_exit` reads all three files into `io::GoverningFiles`, or exits with a message.
- `io::parse_struct_from_json_or_yaml` and `io::parse_custom_rules` parse text already read, as `load_struct_from_json_or_yaml` and `load_custom_rules` parse a file.
- `--scan-embedded` lists each place of a Python file or notebook whose SQL was not read as not analyzed, named `file:line:column`, and `--strict` fails on it. It reads a `.sql` Databricks notebook's magic cells beside its SQL, in a batch and for a file named alone.
- The catalog extractors record each table's column order (`columns_in_order`): Snowflake by `ORDINAL_POSITION`, SQL Server by `column_id`, Databricks by each column's `position`.
- The Snowflake catalog extractor writes each role and user name of the grant graph as a name with `case_sensitive`, as it writes a table's: a name with a lowercase letter, such as `Data Eng`, was created quoted and is case-sensitive.
- `lexega --licenses` prints the Business Source License of each open unit the binary is built from (lexega-syntax, lexega-core, the built-in rule corpus and lexega-cli) before the third-party notices.
- The text and Markdown summaries list the statements read in part and those parsed but not analyzed, with their lines; `cmd_analyze::read_in_part_lines` and `not_analyzed_lines` give them. A Markdown header is not green while any is listed.

### Fixed

- `lexega` reads a `.sql` file whose text holds `{{`, `{%` or `{#` but is not Jinja, such as `WHERE payload LIKE '%{{%'`, as SQL, and checks every statement. It read such a file as a template and checked only its first statement. The ledger says why the file is analyzed as written.
- `review` and `ci` read `--policy`, `--exceptions` and `--custom-rules` as the range's base commit has them, so a pull request can't change the files it is checked against. A range that edits, adds or deletes one of them says so in a note in every report, and in `run_scope.governing_changes` of each report and decision. A range that changes only such a file now writes its text and Markdown reports, and its pull-request comment, with that note.
- A value `--var-env` gives a `${NAME}` deployment variable prints as `****` in every report; the analysis reads it as given.
- The Snowflake catalog extractor sets the driver's `DisableTelemetry`, so the driver sends no usage data of its own to the Snowflake account; the connection carries only the catalog queries.
- With `--scan-embedded`, the JSON report gives a finding's `line_number` and `column_number` as its line and column in the Python file or notebook, the place `location` names. They were its line and column inside the SQL string.

## 3.1.0

### Added

- `io::write_new_uri` writes to a local path, `s3://`, `gs://` or `az://` only where nothing is there yet, and says whether it wrote or found something already there.
- `io::HttpClient` (and `io::shared_http_client`) makes HTTP requests with rustls, the operating system's certificate store and the proxy the standard environment variables name, follows no redirect, and streams the response body (`io::HttpRequest`, `io::HttpResponse`, `io::HttpMethod`).

### Changed

- `io::HttpClient` fetches `https://` inputs and posts `--pr-comment`. `curl` is no longer run.

### Fixed

- `analyze --mode runtime` writes its decision to standard output unless `--decision-out` names a file. `--decision-out -` also means standard output.
- `--explain-findings` lists a finding raised in SQL a statement runs (an `EXECUTE IMMEDIATE` body) under the statement that holds it.

## 3.0.0

Reports say "finding", info-level rules report context, values are masked unless shown safe, and files are named by their path in the repository. Several usage mistakes that passed quietly in 2.0.0 now exit 1.

### Breaking

**Reports.**
- A report's `signals` is `findings`. In a batch summary, `files_with_signals`, `signals` and `top_risky_files[].signal_count` are `files_with_findings`, `findings` and `finding_count`. `--explain-signals` and `--list-signals` are `--explain-findings` and `--rule-syntax`; the old flags still work.
- Entries of info-level rules are context: kept only with `--min-severity info`, under a "Context" heading, not counted as findings, and not written as SARIF results or GitLab SAST vulnerabilities.
- A string or number of the analysed SQL prints only where it is shown to hold no secret; every other value prints as `'****'`. Comments inside a statement are left out of every preview.
- Every report names a file by its path from the git repository the run starts in, else from the working directory, however the path was typed. v2.0.0 used absolute paths for folder runs. Policy exceptions written with repository paths now apply to folder runs and to `ci` alike; a run started outside a repository names files from the working directory, so they do not match there.
- SARIF and GitLab SAST fingerprints change once, for a finding whose file is named differently or whose preview changed. A preview collapses whitespace before it is cut, so re-indenting a statement keeps its fingerprint.
- Top Matched Rules counts every occurrence of a rule (`top_matched_rules[].count`).
- Columns count characters, and SARIF counts UTF-16 code units.

**Policies.**
- A policy sees every finding and context entry; `--min-severity` only filters what a run shows.
- `review --policy` makes one decision per changed file, and needs `--env` and a `--decision-out` directory. v2.0.0 made one decision for the whole range.

**Exit codes and `--strict`.**
- `analyze`, `review` and `ci` exit 1 on an option given twice with different values, on `--stdin` with a path, on an unknown strict mode or dialect, on `--decision-out` without `--policy`, on a `--report-out` or `--decision-out` web address, and on `--explain-findings`, `--explain-facts` or `--verbose` with a batch.
- `--strict` fails a source whose template did not render (`E_STRICT_NOT_ANALYZED`), a batch with a path it could not read, a run whose SQL files are all dbt macro files, and a sqlcmd command that runs what the analysis does not read (`E_STRICT_NOT_READ`, where v2.0.0 gave `E_STRICT_OPAQUE`).
- `--no-builtin` with no custom rules runs no rules. v2.0.0 ran every built-in rule.
- `fmt` uses the default for every option `.lexega.toml` leaves out, so run `fmt -w` once after upgrading. `fmt` refuses `--write` when it renders templates.

**Extension API.**
- `Session::plan_batch` takes and returns `BatchFile`s. `Session` has `renders_templates` and `compares_changes`. `PolicyGate::decide` takes a `SourceCase`, and `PolicySetup` has `rules`. `FormatRenderer::render` takes the path the source was read from.
- `BatchPlan` gains `change` and loses `dbt_project_path`. `ChangeRange` gains `renamed_from` and `paths`; `git::ChangedSqlFiles` gains `renamed_from`; `git::get_changed_sql_files` fails with a `RangeError`.
- `io::collect_sql_files` takes every path of the run and its `template::ProjectsOnDisk`, and returns one `FoundFiles` per path. `SessionOptions`, `FormatRenderOptions` and `cmd_fmt::format_batch` carry the `ProjectsOnDisk`. `SkipReason` has `UnreadableDirectory`, its `MacroDirectory` carries the `MacroPathOwner`, and it is no longer `Copy`.
- `io::load_catalog_index_from_uri` and `load_catalog_index_from_uri_with_overlay` take the run's dialect. `usage::print_review_usage` takes the `Extension`.
- `output::get_signal_location`, `print_signal_explanation` and `usage::print_signal_catalog` are `get_finding_location`, `print_finding_explanation` and `print_rule_syntax`.
- `types::BatchProcessingConfig` and `artifacts::OutputFileFormat` are no longer public.

### Fixed

- `analyze` reads every path it is given as one batch; v2.0.0 analyzed only the last. A named file that cannot be read fails the run, and the rest is still reported.
- `review` reads `main...feature` the way git does, refuses a path that matches no file, and compares a moved file with its old path. `ci` on `pull_request_target` reviews the pull request's head, and `ci DIR` reads the directory recursively.
- Two files whose decision file names would be the same each get their own file; v2.0.0 wrote one over the other.
- `--pr-comment` and `az://` uploads stage their files in a private directory.
- `--scan-embedded` analyzes every fragment in the run's `--dialect`, and places each finding at its line and column in its file.
- Files and standard input are decoded by their byte-order mark, UTF-16 included.
- `lexega diff` and `lexega init` say they are part of the full build.

### New

- **Reports say what was not analyzed:** templates analyzed as written or that failed to render (`batch_summary.rendering`, `batch_summary.notes`), a change a `review` did not compare, each file skipped as a dbt macro file with the `dbt_project.yml` that decided, and each sqlcmd command that runs what the analysis did not read. The text and Markdown summaries are not all clear then.
- **dbt projects decide their own macro files:** a scan skips a file as a macro file where its project's `macro-paths` say so, not by a folder named `macros`. A project's tests and analyses are analyzed.
- **Options:** `--default-schema` (or `default_schema` in `.lexega.toml`'s `[session]` table) sets where a table named without a schema is looked for. `--report-out` writes the format its extension or `--report-artifact-format` names. `--custom-rules` reads the file's `masking:` policy. `--` ends the options.
- **A batch's text report goes to stdout,** and `-q` no longer hides it.
- **Extension API:** provided methods `Session::{not_compared, render_file, analyze_removed}` and `Extension::{reads_dialect, rendering_offer, comparison_offer}`; `io::{SessionCatalogs, rule_corpus, resolve_default_schema}`, `types::GivenOptions`, `git::{CommitRange, changes_sql_files, projects_holding_macros}`; `SessionOptions::{masking, default_schema, change}`.

Building needs Rust 1.99.

## 2.0.0

First published version.
