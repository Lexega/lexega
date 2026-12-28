# Changelog

The rule corpus is versioned in lockstep with the Lexega engine. Entries
describe rules added, removed or renamed, and changes in what a rule matches.

## 3.6.0

**Added.** Five new rules, 1,045 in total. They need a license key.

*Medium*
- `DIFF-POLICY-BODY-CHG`: a change edits the body of a masking policy or a row access policy.

*Info*
- `DIFF-STMT-CHG`: a change edits a statement that isn't a query, such as a task's schedule, and no other `DIFF-*` rule reports it.
- `DIFF-CLAUSE-CHG`: a change edits a clause that no other `DIFF-*` rule checks, such as `AT`, `CONNECT BY` or `RETURNING`.
- `DIFF-ORDERBY-ADD` and `DIFF-ORDERBY-RMV`: a change adds or removes a column in `ORDER BY`.

**Rules that fire on more statements**
- `DML-WRITE-UNBOUNDED` (critical): `WHERE NOT (@a IS NULL)`, `WHERE @a IS DISTINCT FROM 1`, `WHERE 1 = '1'`, `WHERE id IN (id, 3)` and `WHERE 1 = ANY (ARRAY[1, 2])`.
- `MASK-ALLOW-ALL` (critical): `COALESCE(val, '***')`, `CASE WHEN val IS NULL THEN 'x' ELSE val END` and `TO_VARCHAR(val)`.
- `Q-FLOW-COL-DROP` (high), with a license key: a nested query that reads the dropped column of the query around it.
- `SNW-EXPORT-CLASSIFIED` (high): columns of dynamic tables and external tables that your files create.
- `Q-NULL-NEQ` (low): `NOT n = 1`.
- `DIFF-STMT-KIND-CHG` (info): a `DENY` or a `GRANT` that becomes a `REVOKE`, and external tables, sequences and logins.
- With a catalog, the rules on what a grant reaches also check `GRANT reader TO analysts` in PostgreSQL and MySQL.

**Rules that fire on fewer statements**
- `DML-WRITE-UNBOUNDED` (critical): a `MERGE` that only inserts rows.
- `Q-PRED-CONTRA` (high): `v:Status = 1 AND v:status = 2`. Snowflake treats those as two elements.
- `Q-NULL-NEQ` (low): `NOT (n <> 1)`.
- `Q-SCAN-NOFILT` (low): a join with any filter on one table, such as `AND p.active`.

**New facts**
- `projections[].implied_name`, `on_columns[].matches_nulls`, `ddl.mysql_load_data.duplicate_rows`, `policy.variant.default_result` and `privilege.role_grant_impacts`.
- `ddl.targets` lists every object of a statement such as `DROP ROLE a, b`. It used to list only the first.

## 3.5.1

No rule was added, removed or renamed.

- With a license key, `DYNSQL-CONCAT` now fires when quoted text is run as code, such as the text of `DO %L`. It also fires on SQL Server when text quoted as `nvarchar` goes into a `varchar`.
- With a license key, the `DYNSQL-*` rules and `PROC-DYNSQL` now check the SQL text that JavaScript, Python, Perl and Tcl routines run. They don't check Java or Scala.
- The `DYNSQL-*` rules now check the SQL text given to more routines, such as `sp_MSforeachdb`, `crosstab`, `query_to_xml` and `run_command_on_workers`.
- With a license key, the `DYNSQL-*` rules and `PROC-DYNSQL` stay quiet on more SQL text that is built from safe values. `DYNSQL-PARAM-CLEAN` (info) reports it instead.
- With a license key, those rules also stay quiet on a call to a procedure that doesn't run the argument as SQL. If Lexega can't tell which procedure gets the argument, they fire.
- With a license key, `mssql_exec.procedure_name` for `EXEC @sp` is now the procedure in `@sp`, such as `xp_cmdshell`. If Lexega can't tell which procedure it is, the fact is still `@sp`.
- `ddl.target` for `CREATE PROCEDURE IF NOT EXISTS load(…)` is now `load`. It was `IF`.
- With a license key, `Q-FLOW-DROP-REF` flags the right table when two procedures call the same one.
- `INFO-DBX-TBL-CLUSTER-CFG` no longer tells Snowflake users to run `OPTIMIZE`.

## 3.5.0

The `lexega` command reads a script's statements in the order they are written. It doesn't use the tables, views and procedures that earlier statements create, so an entry below that depends on them doesn't apply to it. It also leaves `script_context.routine_calls` empty, which it used to fill. A custom rule on that fact doesn't fire there. `crates/lexega-cli/CHANGELOG.md` says more.

**Added.** Two new rules. Lexega now has 1,040 built-in rules. Like every `DIFF-*` rule, the new rules need a license key.

*Medium*
- `DIFF-COL-TYPE-CHG`: a change gives a column of a `CREATE TABLE` a type that can't hold every old value, such as `email VARCHAR(90)` changed to `email VARCHAR(40)`.

*Info*
- `DIFF-COL-TYPE-WIDER`: the new type holds every old value, such as `email VARCHAR(40)` changed to `email VARCHAR(90)`.

Neither rule fires when the database treats the two types as one. On Snowflake, `BIGINT`, `INT` and `NUMBER(38,0)` are one type. On PostgreSQL, SQL Server, MySQL, Databricks and Redshift, `BIGINT` changed to `INT` fires `DIFF-COL-TYPE-CHG`.

Both rules check `diff.events` of the new kind `column_type_changed`. Each event has the `column`, its type before (`baseline`) and after (`head`), and `widens`, which is true when the new type holds every old value.

### Rules that fire on more statements

**Reviews.** `DIFF-COL-RMV` (low) and `DIFF-COL-ADD` (info) now fire when a change takes a column out of a `CREATE TABLE` or adds one. They used to check only a view or a `CREATE TABLE … AS`.

**Passwords.** `CRED-PWD-LEAK` (critical) fires on a password in a command that a script runs: `EXEC xp_cmdshell 'sqlcmd -S srv -U admin -P <password>'`, or the same command in a SQL Server Agent job step. It checks the `-P` of `sqlcmd`, `bcp`, `osql` and `isql`. `CRED-DUMMY-VALUE` (medium) fires when the password is a placeholder such as `changeme`.

**Tables your files create.** `Q-JOIN-NULL-CENH` (low), `Q-NULL-COUNT-CENH` (low) and `Q-JOIN-TYPEMIS-CENH` (medium) used to need a catalog. They now also use the columns of a `CREATE TABLE` or `ADD COLUMN` in the files you check. The two low rules need a license key for this. After `CREATE TABLE orders (id INT NOT NULL, customer_id INT)`, `SELECT COUNT(customer_id) FROM orders` fires `Q-NULL-COUNT-CENH`.

**Joins of tables with dates.** With a license key, `Q-JOIN-TEMPORAL-CENH` (low) and `Q-MULTI-TEMPORAL-CENH` (low) also use the date columns of a `CREATE TABLE` or `ADD COLUMN` in the files you check. Both used to need a catalog.
- They fire on a join that no date filter limits: `Q-MULTI-TEMPORAL-CENH` when two or more of the tables have a date column, and `Q-JOIN-TEMPORAL-CENH` when only one has.
- `Q-MULTI-TEMPORAL-CENH` no longer fires when nothing joins the tables: `SELECT id FROM orders UNION ALL SELECT id FROM returns`.
- A temporary table with a date column counts too. When your catalog has `orders` and a script joins it to its own `#sent`, `Q-MULTI-TEMPORAL-CENH` now fires where `Q-JOIN-TEMPORAL-CENH` used to.
- They don't fire when every table with a date column is temporary.
- `smalldatetime`, `time(7)` and `timetz` now count as dates. SQL Server's `timestamp` no longer does.

**Triggers.**
- `PG-TRIG-OFF` (high) and `INFO-PG-TRIG-ON` (info) fire on PostgreSQL's `ALTER EVENT TRIGGER audit_ddl DISABLE` and `ENABLE`. They also fire when an `ALTER TABLE` turns a trigger off or on beside another action, as in `ALTER TABLE t DROP COLUMN c, DISABLE TRIGGER a`.
- `PG-TRIG-NAME-CHG` (low) and `TRIG-CHG` (low) fire on `ALTER EVENT TRIGGER`. `TRIG-DROP` (high) fires on `DROP EVENT TRIGGER`.

**Grants.**
- `PRIV-ON-FUTURE` (medium) fires on MySQL's `GRANT SELECT ON shop.* TO app` and `ON *`, because the grant also covers tables created later.
- `GRT-TO-SHARE` (critical) fires on Snowflake's `GRANT USAGE ON DATABASE db TO SHARE IN APPLICATION PACKAGE p`.

**Renames.** `TBL-RENAME` (low) fires on MySQL's `RENAME TABLE orders TO orders_old` and on SQL Server's `EXEC sp_rename 'dbo.orders', 'orders_old'`. It stays quiet on an `sp_rename` of a column or an index.

**Snowflake.**
- `TBL-MASK-RMV` (critical) fires on `ALTER ICEBERG TABLE t MODIFY COLUMN email UNSET MASKING POLICY`, and `TBL-RAP-RMV` (critical) on `ALTER ICEBERG TABLE t DROP ROW ACCESS POLICY p`.
- `TBL-TAG-ADD` (info) fires on `ALTER TABLE t ADD TAG g('EMAIL') ON COLUMN email`. It used to fire `TBL-COL-ADD`.
- `SNW-TAG-ALLOWED-RMV` (low) fires on `ALTER TAG t DROP ALLOWED_VALUES ('a')`, with the values in parentheses.
- `SNW-ACCT-RETENTION-ZERO` (high) fires on the lowercase `alter account set min_data_retention_time_in_days = 1, data_retention_time_in_days = 0`. `SNW-SECINTG-SCIM-SYNC-PASSWORD` (medium) fires on `sync_password = true` in a lowercase `create security integration`.

**Writes without a filter.** `DML-WRITE-UNBOUNDED` (critical) fires on a `WHERE` that compares a variable with itself, such as SQL Server's `DELETE FROM users WHERE @id = @id`.

**Values that may be NULL.** With a license key, `Q-NULL-NEQ` (low) fires on `k <> 'a'` when a subquery takes `k` from JSON, as in `SELECT v->>'kind' AS k`. The lookup gives NULL when the JSON has no such key.

**Dynamic SQL.**
- With a license key, `DYNSQL-CONCAT` fires on `CAST(@quoted AS nvarchar(20))`, and on `DECLARE @short nvarchar(20) = QUOTENAME(@name)`. The shorter type can cut off the closing quote of a quoted name.
- With a license key, `DYNSQL-CONCAT` fires on a template of the script's that is filled with an unsafe value, such as `REPLACE(N'SELECT 1 FROM {t}', N'{t}', @name)`. `DYNSQL-PARAM-TEXT` (critical) or `PROC-DYNSQL` (high) used to fire. `DYNSQL-PARAM-TEXT` still fires when the script rewrites the parameter itself: `REPLACE(@sql, N'a', N'b')`.
- `DYNSQL-CONCAT` fires when the joined text is converted before it runs, such as `CONVERT(nvarchar(max), N'SELECT 1 FROM ' + @name)` or `('SELECT 1 FROM ' || name)::text`. `DYNSQL-PARAM-TEXT` or `PROC-DYNSQL` used to fire.
- With a license key, `DYNSQL-CONCAT` fires when a query joins an unquoted name into the text, such as `(SELECT TOP (1) N'DROP TABLE ' + name FROM sys.tables)`. `PROC-DYNSQL` used to fire.
- With a license key, `DYNSQL` (high) fires on `EXEC sp_executesql N'EXEC dbo.run_it @a', …` when `dbo.run_it` runs its parameter as SQL.

**Classified values.** With a catalog that tags `customers.email`, `Q-FLOW-TAINT` (info) now fires on the column in:
- SQL text written as a string: `EXECUTE IMMEDIATE 'SELECT email FROM customers'`.
- A whole row: Snowflake's `OBJECT_CONSTRUCT(*)` and `HASH(*)`, Databricks' `to_json(struct(*))`, PostgreSQL's `to_jsonb(c)`, BigQuery's `TO_JSON_STRING(c)`, and SQL Server's `FOR JSON` and `FOR XML` in a subquery.

With a license key, `Q-FLOW-TAINT` and `Q-FLOW-TAINT-WRITE` (medium) also follow the value through:
- A table the script filled first: `INSERT INTO stage (contact) SELECT email FROM customers`, then `INSERT INTO report (contact) SELECT contact FROM stage`. The same goes for a table that only one branch of an `IF` fills.
- A temporary table or table variable filled by `UPDATE`, `MERGE`, `SELECT … INTO` or `OUTPUT … INTO`.

With a license key, `Q-FLOW-TAINT-WRITE` also fires on an `INSERT` without a column list, when the catalog lists the table's columns.

**Dropped and renamed tables.** With a license key, `Q-FLOW-DROP-REF`, `Q-FLOW-RENAME-REF` and `Q-FLOW-COL-DROP` (all high) now follow procedures:
- After `EXEC dbo.cleanup`, whose body runs `DROP TABLE dbo.staging`, `SELECT id FROM dbo.staging` fires `Q-FLOW-DROP-REF`. With `--cross-script`, the `SELECT` can be in a later file. 3.3.0 said Lexega doesn't track a table that a procedure's body drops.
- After `DROP TABLE dbo.x`, `EXEC dbo.reads_x` fires the rule on the statement in `reads_x` that reads `dbo.x`. When a script calls a procedure twice, Lexega checks the body at both calls.
- The rules now count a drop after a label when a `GOTO` jumps back to that label.

They now follow SQL text too:
- After `EXECUTE IMMEDIATE 'DROP TABLE staging'`, `SELECT id FROM staging` fires `Q-FLOW-DROP-REF`. So does `EXECUTE IMMEDIATE 'SELECT id FROM staging'` after a plain `DROP TABLE staging`.
- The text can also be in a variable, `EXEC (…)`, `sp_executesql` or a prepared statement.
- After `EXEC (N'CREATE TABLE #work (id int)')`, a read of `#work` raises nothing. SQL Server removes `#work` when the text ends, and no statement dropped it.

### Rules that fire on fewer statements

**Dynamic SQL.** With a license key, `DYNSQL-CONCAT` and `DYNSQL-PARAM-TEXT` (both critical) no longer fire when each part of the text is the script's own, a number or a quoted name. `DYNSQL-PARAM-CLEAN` (info) reports these statements instead. Examples:
- A value from a column of numbers, dates or ids, such as `N'KILL ' + CONVERT(nvarchar(20), s.id)` when the script or the catalog says that `s.id` is an `int`.
- A template value in the text, such as `EXEC ('SELECT 1 FROM {{ tbl }}')`, or a `$$` block with `&{deployment_db}`. Lexega now treats the text like the same SQL written plainly. `DYNSQL-CONCAT` still fires when the script joins an unsafe value into that text.
- Fixed text in a variable: `@head + N'SELECT 1'` after `DECLARE @head nvarchar(100) = N'SET NOCOUNT ON; '`.
- A character written by its code: `CHAR(39)`, `NCHAR(10)`.
- Repeated fixed text: `REPLICATE('A', 4000)`, `SPACE(4)`, MySQL's `REPEAT('0', 3)`.
- A number: `CONVERT(nvarchar(10), @n)`, or a parameter declared `int`.
- A date or an id: `CONVERT(nvarchar(30), GETDATE(), 121)`, `CAST(NEWID() AS nvarchar(36))`, or a parameter declared `datetime`.
- Text cut inside the script's own words: `LEFT(@cols, LEN(@cols) - 1)` when `@cols` ends with the script's comma. Cutting into a quoted name still fires.
- Quoted names gathered from rows: `STRING_AGG(QUOTENAME(name), N',')`, or the same with `FOR XML PATH('')`.
- What a built-in function makes of the script's own text: `UPPER('main')`, or an element of an array of fixed names.
- Text that an `IF` or a `CASE` picks, when every choice is safe.
- A fixed template filled with quoted names: `REPLACE(@template, N'{t}', QUOTENAME(@t))`.
- A list of quoted names: `SELECT @cols += QUOTENAME(name) + N',' FROM sys.columns`.
- A value with its quotes doubled, inside a quoted string of SQL Server: `N'… ''' + REPLACE(@v, N'''', N'''''') + N''' …'`. Inside a string within that string, the quotes must be doubled twice: `REPLACE(@v, N'''', REPLICATE(N'''', 4))`. `DYNSQL-CONCAT` still fires when they are doubled too few times.
- Any of these converted to a type that keeps the whole text: `CONVERT(nvarchar(max), N'SELECT 1 FROM ' + QUOTENAME(@t))`.
- A parameter passed to a procedure that quotes it.

**Dropped and renamed tables.** With a license key, `Q-FLOW-DROP-REF`, `Q-FLOW-RENAME-REF` and `Q-FLOW-COL-DROP` no longer fire on these reads:
- A read after a `ROLLBACK` that undoes the drop: `BEGIN; DROP TABLE t; ROLLBACK; SELECT id FROM t`. The rules still fire on Snowflake, where a `ROLLBACK` doesn't undo a `DROP`.
- A read that a drop can't reach, because the drop's branch ends in `RETURN`, `BREAK` or an error.
- A read behind a check that the table exists: `IF EXISTS (SELECT * FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 'v') SELECT id FROM dbo.v`.
- A read of a table that SQL text created again: `DROP TABLE staging`, `EXECUTE IMMEDIATE 'CREATE TABLE staging (id INT)'`, then `SELECT id FROM staging`.
- A read of a table on a linked server, such as `reports.sales.dbo.orders`, after `DROP TABLE dbo.orders`.
- A read of `orders` after MySQL's `DROP TEMPORARY TABLE IF EXISTS orders`, which drops only a temporary table.
- The query of a PostgreSQL or BigQuery `FOR` loop whose body drops the table, because the query runs once, before the loop. On Databricks this needs a catalog that says the table is a Delta table.
- With `--cross-script`, a read of a table that an earlier file renamed to the name it already had: `EXEC sp_rename N'dbo.Banners', N'Banners'`.

**Catalog.**
- `CAT-TBL-UNKNOWN` (medium) no longer fires on system views such as `sys.objects`, `INFORMATION_SCHEMA.TABLES`, `pg_class` and `msdb.dbo.sysjobs`, or on `inserted` and `deleted` in a SQL Server trigger.
- `CAT-COL-UNKNOWN` (medium) no longer fires on `float32` in `CONVERT(vector(4, float32), x)`, or on `c` in PostgreSQL's `to_jsonb(c)`.
- `Q-JOIN-FANOUT-CENH` (low) and `Q-JOIN-DISTINCT-MASK-CENH` (medium) fire only when the catalog or your files define both tables of the join.
- `Q-JOIN-FKVIOL-CENH` (medium) no longer fires on a join that follows a foreign key on a quoted column, such as `c."Parent Ref" = p."Parent Id"`.

**Temporary tables.**
- `TBL-DROP` (critical) no longer fires on `DROP TABLE #a, #b` when every table in the list is temporary.
- With a license key, `Q-NULL-NEQ` (low) and `Q-NULL-NOTIN` (high) use the columns a script declares for a SQL Server temporary table. After `CREATE TABLE #specs (option_id int NOT NULL)`, `WHERE option_id <> 4` raises nothing.

**Aggregates.** `Q-AGG-NOFILT` (low) fires only when the statement reads a table. `SELECT ARRAY_AGG(OBJECT_CONSTRUCT(*)) FROM TABLE(INFER_SCHEMA(…))` raises nothing. `Q-SCAN-1TBL` and `Q-AGG-NOFILT` don't fire on the rows a trigger or a Snowflake data metric function is given.

**Grants.** With a license key, `GRT-TO-USER` (low) no longer fires on a grant to a role that SQL text created: `EXEC (N'CREATE ROLE reader')`, then `GRANT SELECT ON dbo.t TO reader`.

**Tables your jobs empty and refill.** Two new lists, `rebuilt_schemas` and `rebuilt_tables`, are empty until you add names to them. `TBL-DROP`, `TBL-TRUNCATE`, `TBL-REPLACE`, `TBL-OVERWRITE`, `TBL-OVERWRITE-PARTITION`, `TBL-OVERWRITE-WHERE` and `DBX-LOAD-OVERWRITE` no longer fire on a table you list. `DML-WRITE-UNBOUNDED` no longer fires on a `DELETE` from one. For example, `rebuilt_schemas: { extend: { values: [STG] } }` stops them from firing on `TRUNCATE TABLE stg.orders`. They still fire when the statement also changes a table you didn't list.

### Rules with a new message

- `PRIV-ON-FUTURE`: "Grant expands to objects not yet created: ON FUTURE, or a database-level grant such as MySQL's ON shop.*."
- `TBL-RENAME`: starts "Table renamed."
- `Q-NULL-COUNT-CENH`: says that the catalog or the table's definition declares the column nullable.
- `PG-TRIG-CASCADE-DROP`: starts "Trigger dropped with CASCADE. Its function no longer runs on its events".
- `DYNSQL-PARAM-CLEAN`: says that a value written into the text may also be a number, a date or an id.

### New facts

**SQL text in a procedure.** `script_context.enclosing` now also lists the procedure, function, block or `IF` that runs the text. A custom rule that finds `DROP TABLE` in a procedure now also finds the `DROP TABLE` that `EXECUTE IMMEDIATE 'DROP TABLE t'` runs there. When that text runs more SQL text, `PROC-DYNSQL` (high) now fires on it where `DYNSQL-NO-PARAM` used to.

**Where a value comes from.** These facts need a license key. For `INSERT INTO report (contact) SELECT LOWER(email) FROM customers`:
- `query.written_columns[].sources` lists `customers.email`. Each entry of `query.scopes[].projections` has the same `sources`.
- `direct_sources` gives the column the statement itself reads, when that differs. When the `INSERT` reads the view `active_customers`, `direct_sources` gives `active_customers.email` and `sources` gives `customers.email`.
- `complete: false` marks a list where a source may be missing, for example when the value comes from a procedure's parameter, a loaded file or a function you wrote. A built-in function such as `LOWER` doesn't set it.
- `lineage` is filled for a column that is read unchanged. `base_table` and `base_column` give the table column, and `transitive_chain` gives the CTEs and derived tables between them.
- For a value from a variable or a subquery, `sources` also lists the columns that the subquery filters on. `(SELECT email FROM customers WHERE id = 1)` gives `customers.email` and `customers.id`.

**A column's type and whether it may be NULL.** Lexega now also takes a column's type from a `CREATE TABLE` or `ADD COLUMN` in your files. With a license key, it takes from there whether the column may be NULL. `data_type_from` and `nullability_from` say where they come from: `catalog` or `statement`.

**Type names.** `data_type.kind` is now right for a type written in quotes or with the schema of the database's own types. SQL Server's `[int]`, `"int"` and `[sys].[int]` have the kind `integer`, where they had `other`. So does PostgreSQL's `pg_catalog.int4`. `raw` still has the type as written.
- These types now have a kind too: `timetz`, `bytea`, `ntext`, `longtext`, `mediumtext`, `tinytext`, `longblob`, `mediumblob`, `tinyblob`, `varbyte`, `macaddr8`, and each other name your database documents for a type, such as Databricks' `short` and `dec`.
- SQL Server's `timestamp` now has the kind `other`, as `rowversion` has. It contains a row version, not a date.

**Tables with dates.** With a license key, `query.temporal_join_tables` also lists tables whose `CREATE TABLE` in your files declares a date or time column. `temporary` is true for a temporary table. `joined` is true when the statement joins the table to another one in the list.

**Functions and procedures.**
- `query.function_calls[].function`, `query.reads_function[].function` and `script_context.routine_calls[].routine` give the full name of a function or procedure you wrote. After `USE SCHEMA db.s`, the call `f(id)` has `function.canonical: DB.S.F`.
- `func_call.stages` lists each Snowflake stage passed to a function, with its `position`, `stage` and `path`: `get_presigned_url(@s/a, d.path)` gives the path `a`.
- `query.scopes[].table_functions[].over` gives the `partition_by` and `order_by` of `TABLE(f(t.a) OVER (PARTITION BY t.k ORDER BY t.d))`.

**Conditions.** The `query` facts of an `IF`, `WHILE`, `REPEAT`, `CASE` or `CALL` now show what its condition or arguments read. `IF EXISTS (SELECT 1 FROM dbo.t WHERE email = 'x')` has `dbo.t` in `query.reads_table`.

**Columns that an `ALTER TABLE` changes.** `ddl.table.added_columns`, `dropped_columns` and `renamed_columns` list them. MySQL's `CHANGE COLUMN a b INT` and SQL Server's `EXEC sp_rename 'dbo.t.a', 'b', 'COLUMN'` give a renamed column `from` `a` `to` `b`. This rule fires when a change drops `email`:

```yaml
rules:
  - id: EMAIL-DROPPED
    risk_level: high
    message: "The email column is dropped."
    triggers:
      ddl.table.dropped_columns:
        exists:
          normalized: { in: [email] }
```

**Triggers.**
- `ddl.create_trigger` is now filled for SQL Server and PostgreSQL too. `table` is the table the trigger is on. `events` lists every event, `update_columns` the columns of `UPDATE OF email`, `timing` is `before`, `after` or `instead_of`, and `for_each` is `row` or `statement`.
- A trigger on a database or a server has `scope` (`database` or `server`) and `named_events`, such as `ddl_command_start`.
- `ddl.trigger_state` says which triggers a statement turns on or off. `which` is `named`, `all` or `user`, `triggers` lists them, and `scope` is set for a trigger on a database or a server. `ddl.table.trigger_states` gives the same for each such action of an `ALTER TABLE` that has other actions.
- `ddl.trigger.table` is the table of PostgreSQL's `ALTER TRIGGER tr ON orders`.
- `ddl.drop_trigger.on` gives what a `DROP TRIGGER` writes after `ON`: `kind: table` with the `table` in PostgreSQL, or `kind: database` or `kind: server` for SQL Server's `ON DATABASE` and `ON ALL SERVER`.

**Column definitions.** Each entry of `ddl.table.columns` has these new facts:
- `default_value` is the expression of its `DEFAULT`. `ddl.table.columns: { exists: { default_value.kind: func_call } }` fires on `placed_at timestamptz DEFAULT now()`.
- `generation` is the expression of a generated or computed column, such as `round(amount * 0.2, 2)`.
- `collation` is the collation as written, such as `utf8mb4_bin` for `COLLATE utf8mb4_bin`.
- `identity_generation` is `always` or `by_default`. `identity_not_for_replication` is true for SQL Server's `IDENTITY(1, 1) NOT FOR REPLICATION`.
- `options` lists BigQuery's column `OPTIONS (…)`.
- `generated_period` says what a SQL Server `GENERATED ALWAYS AS … START` or `END` column contains: `row_start`, `row_end`, `transaction_id_start`, `transaction_id_end`, `sequence_number_start` or `sequence_number_end`.
- `data_type.xml_schema` is for SQL Server's typed `xml`. `collection` is the schema collection the values must match, and `content` is `document` for `XML (DOCUMENT sales.OrderSchema)` and `content` otherwise.

**Views.** `ddl.view` has these new facts:
- `comment` is the text of `COMMENT 'orders per region'`. A view column's BigQuery `OPTIONS (description = '…')` is that column's `comment`.
- A materialized view has `partition_by`, `cluster_by` and `location`, as a table has. On Redshift it also has `dist_style`, `dist_key_present`, `sort_key` and `backup`. `ddl.view.backup.kind: no` fires on `CREATE MATERIALIZED VIEW daily_totals BACKUP NO AS …`.
- `temporary` is true for a temporary view, including a Redshift view whose name starts with `#`. `global_temporary` is true for Databricks' `CREATE GLOBAL TEMPORARY VIEW`.
- `schema_mode` is `binding`, `compensation`, `type_evolution` or `evolution` for Databricks' `WITH SCHEMA …`. `nocopy` is true for `NOCOPY *`.
- `replica_of` is the materialized view in BigQuery's `AS REPLICA OF`.
- `metric` holds a Databricks metric view's YAML as written: its `source` and `filter`, its `joins` with `name`, `source` and `on`, and its `dimensions` and `measures` with `name` and `expr`. Lexega doesn't count a metric view's `source` among the tables the statement reads.

**Where a table gets its columns.** `ddl.table` has these new facts:
- `inherits` lists the tables of PostgreSQL's `INHERITS (…)`. `of_type` is the type of `CREATE TABLE t OF order_row`.
- `like_options` lists what a `LIKE` copies. `INCLUDING DEFAULTS` gives `{ including: true, property: DEFAULTS }`.
- `from_template` is true for Snowflake's `CREATE TABLE t USING TEMPLATE (query)`. The statement's `query` facts show what the template query reads, so a custom rule on `query` facts can now fire on it.
- `union_of` lists the tables of a MySQL `MERGE` table's `UNION = (…)`.
- `start_transaction` is true for MySQL's `CREATE TABLE … START TRANSACTION AS SELECT …`.

**Partitions.**
- `ddl.table.partition_of` has the `parent` of PostgreSQL's `PARTITION OF` and the partition's `bound`. The bound's `kind` is `in` with its `values`, `range` with `from` and `to`, `hash` with `modulus` and `remainder`, or `default`. `FOR VALUES IN ('emea')` gives `kind: in` with `values: [emea]`.
- `ddl.table.partitions` lists the partitions of a MySQL `PARTITION BY`, each with its `name` and `bound`. `VALUES LESS THAN (2026)` gives `kind: less_than` with `values: [2026]`. `partition_count` and `subpartition_count` give `PARTITIONS 8` and `SUBPARTITIONS 4`, and `subpartition_by` gives the keys of `SUBPARTITION BY`.

**How a table is stored.**
- `ddl.table.bucketing` has the `columns` and number of `buckets` of `CLUSTERED BY (customer_id) SORTED BY (id DESC) INTO 16 BUCKETS`. Each entry of its `sorted_by` has a `column` and `descending`.
- `ddl.table.row_format.kind` is `delimited` or `serde`. `delimited` lists its `delimiters`, such as `separates: fields` with `value: ","`. `serde` has a `class` and `properties`.
- `ddl.table.stored_as.kind` is `format` for `STORED AS TEXTFILE`, `input_output` for an input and an output format, or `handler` for `STORED BY`.
- `ddl.table.default_collation` and `ddl.view.default_collation` give the collation that text columns take when they don't write one. It comes from BigQuery's `DEFAULT COLLATE`, Databricks' `DEFAULT COLLATION`, MySQL's `COLLATE =`, or Snowflake's `DEFAULT_DDL_COLLATION` and `ICEBERG_DEFAULT_DDL_COLLATION`. For a view, only Databricks has one.
- `ddl.table.external` is true for `CREATE EXTERNAL TABLE`, and for a Databricks table with a `LOCATION`.

**Kinds of table.**
- `ddl.table.variant.kind` can be `file_table`, `node` or `edge`, for SQL Server's `AS FILETABLE`, `AS NODE` and `AS EDGE`.
- `ddl.table.periods` lists each `PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo)` with its `name`, `start` and `end`.
- `ddl.table.global_temporary` is true for a SQL Server `##` table. It isn't set for PostgreSQL's or Snowflake's `GLOBAL TEMPORARY`, which means the same as `TEMPORARY`.
- `ddl.table.read_only` is true for Snowflake's `CREATE READ ONLY TABLE … CLONE`. `ddl.table.replace_without_create` is true for Databricks' `REPLACE TABLE`, which also sets `ddl.options.or_replace`.
- Databricks' `COPY *` sets `ddl.options.copy_grants`, `copy_comments` and `copy_tags`.

**Snowflake objects.**
- `ddl.stream.source` is the table or view a stream follows: `CREATE STREAM st ON TABLE orders`. `ddl.synonym.stands_for` is the object behind a synonym, on SQL Server too: `CREATE SYNONYM dbo.o FOR srv.archive.dbo.orders`.
- `CREATE SNOWFLAKE.ML.FORECAST m (…)` has the new kind `create_class_instance`. `ddl.instance_of` gives the class, for the `DROP` too.
- A grantee of `TO SHARE IN APPLICATION PACKAGE p` has `application_package: true`.

**Other new facts.**
- `mssql_exec.args[].command_password_literals` lists each password written on a command line. Printed facts show it as `****`. Custom rules still see it.
- `dynamic_sql_calls[].argument_parameter` is no longer set when a script joins the text from pieces, as in `SET @s = N'DROP TABLE ' + @name`. It names a parameter only when the call runs that parameter's own text.
- `dynamic_sql_calls[].taint_splices[].quoting` can be `quotes_doubled`: the script doubled the value's quotes and wrote it inside a quoted string.
- `query.reads_table[].given_rows` is true for a name that stands for the rows a trigger or a Snowflake data metric function is given, such as `inserted`.
- `query.reads_table[].temporary` is also true for a table that an earlier statement made temporary. It was set only on a table that a statement writes.

### Changed facts

**Names.**
- SQL Server's `archive..orders` is `orders` in the database `archive`. It was in a schema named `archive`.
- A SQL Server temporary table such as `#work` is in `tempdb.dbo`, whatever database is in use. A PostgreSQL temporary table is in `pg_temp`.
- A table written without a schema is looked for in the schema of the SQL Server procedure, function, trigger or view that contains the statement, and then in `dbo`. In a Snowflake view, function or dynamic table, it is looked for in that object's own schema.
- For a MySQL trigger, `ddl.target` is now the trigger. Its table is in `ddl.create_trigger.table`.
- A trigger's name includes the schema of its table, and the database in use: `public.trg_a`, where it was `trg_a`. A Snowflake stream's name and a synonym's name include the database and schema in use.
- A MySQL `CREATE TRIGGER`'s `ddl.target` is the trigger, such as `shop.trg_ai`. It was the table the trigger is on.
- On Redshift, a name in double quotes is in lowercase: `public."Users"` is `public.users`. That is how Redshift reads names unless `enable_case_sensitive_identifier` is on. A quoted user name, such as `"Ana"`, keeps its case.
- A quoted column keeps its case in filters, joins and select items. Snowflake's `"email"` was `EMAIL` there. List both to match both: `{ in: [email, '"email"'] }`.
- A quote written twice in a quoted name counts once: `"a""b"` is `a"b`.
- `query.column_constraints` uses the table's column, not the name a CTE gives it. After `WITH c AS (SELECT id AS cid FROM a)`, a filter on `cid` is on `a.id`.
- `privilege.grantees[].name` holds the whole grantee: `'app'@'10.0.%'` for MySQL's `TO 'app'@'10.0.%'`, and `user:ana@example.com` for BigQuery's `TO "user:ana@example.com"`. It was only the part after the last dot.

**Kinds.**
- Every `DROP TRIGGER` has kind `drop_trigger`. `pg_drop_trigger` and `mssql_drop_trigger` are gone. `ddl.targets` lists each trigger of `DROP TRIGGER dbo.trg_a, dbo.trg_b`, where it listed only the first.
- `ALTER EVENT TRIGGER` has kind `pg_alter_event_trigger`, where it was `alter_event`. `DROP EVENT TRIGGER` has kind `drop_trigger`, where it was `drop_object`.
- `ALTER TABLE t DISABLE TRIGGER a, DROP COLUMN c` has kind `alter_table`. An `ALTER TABLE` that only turns a trigger on or off keeps kind `pg_alter_table_trigger_state`.
- SQL Server's `SELECT … INTO #t … UNION ALL …` has kind `create_table`, and `#t` holds the rows of every query. It had kind `set_select`.

**Values.**
- `nested_queries` is new. It lists the facts of each query nested in an expression of the statement, such as the `SELECT` in `EXISTS (SELECT …)`. In the output of `--explain-facts`, a subquery's `inner_facts` is now a number that says which query of the list it is, where 0 is the first. A rule's path through `inner_facts` works as before: `root.subquery.inner_facts.scopes`.
- `query.scopes` listed the scopes of a subquery in a join's `ON` twice, as in `JOIN plans p ON p.rank = (SELECT max(rank) FROM ranks)`. It now lists them once, so a custom rule that counts scopes can match less.
- A subquery's `inner_facts.references_column` lists only the columns that the subquery reads. It used to list the columns of the whole statement, so a custom rule on it can match less. For `SELECT id FROM orders o WHERE total > 5 AND EXISTS (SELECT 1 FROM refunds r WHERE r.order_id = o.id)`, the list no longer has `total`.
- `query.written_columns` lists the catalog's columns for an `INSERT` that has no column list. It also lists the columns that SQL Server's `OUTPUT … INTO` fills.
- `query.has_distinct`, `has_having`, `has_limit` and `has_qualify` now also describe the query of an `INSERT … SELECT`. They were false.
- `ddl.table.partition_by` holds the whole expression: `PARTITIONED BY (days(placed_at))` gives `days(placed_at)`, where it gave `days`.
- `ddl.table.properties` no longer lists `ALGORITHM` for MySQL's `PARTITION BY KEY ALGORITHM = 2 (id)`.
- A Snowflake property written in lowercase is its own entry. `alter account set min_data_retention_time_in_days = 1, data_retention_time_in_days = 0` gives two entries in `ddl.account.parameters_set`, where it gave one.
- `sp_rename` of a table sets `ddl.table.renamed`, and `ddl.table.renames` gives the old and the new name.
- A MySQL grant `ON shop.*` is on the database `shop`, with `privilege.on_all` and `privilege.on_future` true and no `target_plural_kind`. It was a grant on all tables that exist now.
- An expression has the same facts wherever a script writes it: in a query, a policy, a `CHECK`, a column default, a computed column, an expectation or the value of a SQL function. The next entries say what that changes.
- A string literal's `value` is the text without its quotes. For `region = 'US'` in a query, it was `'US'` with the quotes, and is now `US`. This also applies to the literals in `cross_scope_effects`, where a number is now a literal of kind `integer` or `float`.
- `DATE '2024-01-01'` is a literal of kind `date` with the value `2024-01-01`. `TIME '10:20:30'` has kind `time`, and a `TIMESTAMP` that gives a time zone offset has kind `timestamp`. They were of kind `other`, with the quotes doubled.
- `INTERVAL '30 days'` is a literal of kind `interval` with `days: 30`. In a query, it was a string.
- A cast's `target_type` has the type's `kind`, `length`, `precision` and `scale`. In a query, `CAST(total AS NUMERIC(10,2))` had kind `other`. Its `raw` is now the type as the script writes it. `SAFE_CAST` has the `cast_kind` `safe`, where a query had `try`.
- A function's `name.raw` is the name as the script writes it, such as `lower`. In a query, it was `LOWER` for a function Lexega knows. `name.normalized` is the same as before.
- In a policy, a `CHECK`, a default and a function's value, a call to `dbo.net_of(…)` has the name `net_of` and the schema `dbo`. It had the name `dbo.net_of`. `CURRENT_TIMESTAMP` is a function call there, where it was a column. `catalog_resolved`, `is_temporal` and `is_deterministic` now say what they say in a query.
- A subquery in a policy, a `CHECK` or a default is in the facts. A rule can go on through it, as in `policy.variant.using_predicate.body.subquery.inner_facts.reads_table`. The facts had only the text of the condition, of kind `opaque`.
- A column of a `VALUES` list without an alias has the name that the database gives it: `column1` in Snowflake and PostgreSQL, `col1` in Databricks, `column_0` in MySQL. The facts of a query that reads it now say what the list holds.
- `cross_scope_effects.upstream_constraint` is `not_equals_literal` or `not_in_set` when the inner query only says what a column isn't, as in `WHERE a <> 'y'`. It was `equals_literal` with an empty value.
- `ARRAY(SELECT …)` in PostgreSQL is no longer listed in `script_context.routine_calls`, and its `function_calls` entry has no `function`. It was listed as a function of the user's.
- In a subquery in a policy, a parameter's name is the parameter: `r` in `EXISTS (SELECT 1 FROM managers WHERE region = r)`. It was a column of `managers`. It is still the table's column when the catalog says that the table has it, or when the subquery itself writes it, as in `WHERE ac.id = id`.
- A name in a query with no `FROM`, such as `owner` in `SELECT owner`, has a `nullability` of kind `unknown`. It was `derived_nullable`.
- `DEFAULT` as a function's argument, as in `dbo.report_rows(DEFAULT, 1)`, is a literal of kind `default`. It was a column named `DEFAULT`.
- With a license key, a call inside a procedure that isn't called in the files you checked has `reading: walked` in `script_context.routine_calls`. It was `summarised`.

### Statements Lexega now reads

Lexega couldn't read these statements, or read only part of them. Rules now check them.
- A statement in a procedure's quoted body that holds an escaped quote: `DELETE FROM orders WHERE note = \'x\'` inside Snowflake's or PostgreSQL's `AS '…'`.
- A PL/pgSQL block with an empty `DECLARE`: `DECLARE BEGIN … END`.
- Every action of an `ALTER TABLE`: the second action in `ADD COLUMN c text, DISABLE ROW LEVEL SECURITY`, in `DISABLE TRIGGER a, DROP COLUMN c`, and in MySQL's `ADD COLUMN c INT, ALGORITHM=INPLACE`.
- T-SQL's `RESTORE HEADERONLY`, `FILELISTONLY`, `LABELONLY`, `VERIFYONLY` and `REWINDONLY`. They only read a backup, so no rule on `RESTORE DATABASE` fires on them.
- The body of a BigQuery `CREATE TABLE FUNCTION` and of a Snowflake `CREATE DATA METRIC FUNCTION`.
- Snowflake's `ALTER ICEBERG TABLE`, `OBJECT_CONSTRUCT(* EXCLUDE (ssn))`, `get_presigned_url(@s/a, d.path)`, `TABLE(f(t.a) OVER (PARTITION BY t.k))`, `response_format => TYPE OBJECT(a STRING)`, `CREATE TAG t ALLOWED_VALUES ('a', 'b')`, and queries on the stages `@~/x` and `@%t/2024/b.csv`.
- SQL text with a template value in it: `EXECUTE IMMEDIATE 'DROP TABLE {{ db }}.sales.orders'` now fires `TBL-DROP`. So does a `DROP TABLE` in a `$$` block that has `&{deployment_db}` anywhere in it.
- With a license key, SQL text that a `CASE` picks: `EXECUTE IMMEDIATE CASE WHEN … THEN 'DELETE FROM orders' ELSE 'SELECT 1' END`. Lexega checks each text.
- The text of `EXEC @p N'DELETE FROM dbo.orders'`, when `@p` holds `sp_executesql`.
- With a license key, SQL text built from a value the script set earlier. After `DECLARE @t sysname = N'orders'`, `EXEC (N'DELETE FROM dbo.' + QUOTENAME(@t))` deletes from `dbo.orders`. After `EXECUTE IMMEDIATE 'SET t = ''customers'''`, Snowflake's `EXECUTE IMMEDIATE 'DELETE FROM ' || $t` deletes from `customers`.

A SQL Server trigger written without `BEGIN … END` now has every statement up to `GO` as its body. Lexega used to treat all but the first as if the script ran them itself.

### Tables and sessions a script changes

- With a license key, after `ALTER COLUMN id SET NOT NULL`, SQL Server's `ALTER COLUMN id int NOT NULL` or MySQL's `MODIFY id int NOT NULL`, Lexega knows that `id` isn't NULL. After `DROP NOT NULL`, it knows that `id` may be NULL, unless `id` is in the primary key.
- With a license key, Lexega uses a matching `EXISTS` as proof that a column isn't NULL: after `WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = o.user_id)`, `o.user_id` isn't NULL.
- Changes made by SQL text now count for the statements after it. After PostgreSQL's `EXECUTE 'CREATE TEMPORARY TABLE staged (id int)'`, `TRUNCATE staged` no longer fires `TBL-TRUNCATE`. With a license key, after `EXECUTE IMMEDIATE 'ALTER TABLE t ALTER COLUMN id DROP NOT NULL'`, `WHERE id <> 8` treats `id` as nullable.
- With a license key, changes made by a procedure, function or trigger count from each call. After `CALL mk()`, whose body runs `CREATE TEMPORARY TABLE scratch (x int)`, `INSERT INTO scratch` writes a temporary table. Lexega used to list such a call as read in part. A SQL Server `#temp` table that a procedure or SQL text makes is gone after the call or the text ends.
- With a license key, Lexega checks a procedure's body against the tables as they are at each call. It used the tables as they were where the script defines the procedure.
- With a license key, a statement after an `IF` uses only what every branch leaves. A column counts as `NOT NULL`, and a table as temporary, only when that holds on each branch.
- With a license key, a `SET` or `USE` in SQL text holds for the statements after it. When a variable holds `CALL pa()` from either branch of a `CASE`, `EXECUTE IMMEDIATE $q` runs `pa`, and a `USE` in `pa` holds afterwards.
- With a license key, a SQL Server batch after one that ends in an uncaught error starts from what the error left. When a trigger's `ROLLBACK` undoes a `DROP TABLE`, the next batch can read the table.
- In a large script with many procedures, Lexega could stop working out what the later procedures do. It now reads every procedure's statements. If a script repeats so many loops and calls that Lexega follows them only in part, the report's coverage section says so.

### Other fixes

- A custom rule whose only `each:` is under `not:` or `none:` raised one finding for the whole file, without a line. It now raises one finding at each statement that matches.
- An exception with `objects` can now cover a statement that runs SQL text, when the objects in that text are all in its scope: `EXECUTE IMMEDIATE 'DELETE FROM lex.c.t1'` with `objects: ["lex.c.*"]`.
- `--explain-facts` and `--trace` use less memory on a file with many subqueries.
- `--explain-facts` listed each SQL Server `GO` line as a statement. It printed an error for a file that holds only comments, and with `--no-builtin` and no custom rules. It now lists the statements that run.
- `--explain-facts` lists each statement inside SQL text that the script runs, with `in_sql_text: true`.
- With `--cross-script`, migrations that drop a table and create it again are no longer reported as a circular dependency. `batch_summary.cross_script.read_after` lists the files that Lexega read later, in JSON. Lexega doesn't read a file later for a table that only a procedure's body uses.

## 3.4.0

### Changed facts

- `query.written_columns` lists the columns a write sets whether or not a catalog is attached. 3.3.0 said it lists the columns an `INSERT` lists. It listed them only when a catalog knew the table. Without a catalog, a rule such as `query.written_columns: { exists: { column.normalized: { in: [SALARY] } } }` now fires on `UPDATE staff SET salary = 0`. The tags on each entry still come from the catalog.
- `query.references_column` lists each column that an `UPDATE … SET`, a `MERGE` branch or an `INSERT` writes, as a column of the table written, whether or not a catalog is attached. `UPDATE orders AS o SET o.status = 'void'` gives `status` of `orders`.

### New facts

- `ddl.view.columns` lists each column a view's column list gives, in order, with `name`, `data_type`, `not_null`, `comment` and `mask`, as `ddl.table.columns` does for a table. `CREATE VIEW v (id, pay) AS SELECT id, salary FROM staff` gives `id` and `pay`.
- `query.target_rows` covers `INSERT TOP (n)` and `MERGE TOP (n)` as well. `query.target_rows.order_by` gives the keys of MySQL's `UPDATE … ORDER BY placed_at LIMIT 100`. `query.target_rows.current_of` gives the cursor of `WHERE CURRENT OF order_cursor`, with `global` for T-SQL's `GLOBAL`.
- `query.writes_table[].only` is true for PostgreSQL's `UPDATE ONLY t`, `DELETE FROM ONLY t` and `MERGE INTO ONLY t`. `query.writes_table[].partitions` lists the partitions of MySQL's `INSERT INTO t PARTITION (p2026)`, `UPDATE t PARTITION (…)` and `DELETE FROM t PARTITION (…)`. `query.writes_table[].partition_values` lists Databricks' `PARTITION (region = 'emea')`, each `column` with its `value`.
- A table written through `OPENQUERY(srv, …)` or `OPENROWSET(…)` has `unknown.cause: remote_query` and the `server`.
- `query.merge.branches[]` has `columns` (`listed`, `all_by_name`, `all_by_position` or `all_defaults`), `except` and `overriding`. `query.overriding` gives PostgreSQL's `INSERT … OVERRIDING SYSTEM VALUE`.
- `query.written_columns[]` has `fields` (`SET shipping.city = …`), `slice` (T-SQL's `.WRITE`), `method`, `default` and `value`, the expression written.
- `query.assigns_variables` lists the variables of T-SQL's `UPDATE … SET @v = …`. `script_context.routine_calls` lists the procedure of `INSERT … EXEC p`.
- `ddl.table.constraints` lists each primary key, unique key, foreign key, `CHECK`, PostgreSQL `EXCLUDE`, named `NOT NULL` or `DEFAULT`, and T-SQL edge constraint that a `CREATE TABLE` declares or an `ALTER TABLE … ADD CONSTRAINT` adds, in the order written. Each constraint has `kind`, `name` and `columns`. Its state as written is in `enforced`, `deferrable`, `initially_deferred`, `rely`, `enabled`, `validated`, `no_inherit`, `not_for_replication` and `comment`. A key also has `clustered`, `nulls_distinct`, `index_method` and Databricks' `timeseries`. A foreign key has `references`, with `table`, `columns`, `match_kind`, `on_delete` and `on_update`. `ddl.table.constraints: { exists: { references.on_delete: cascade } }` fires on `customer_id INT REFERENCES customers (id) ON DELETE CASCADE`. A `CHECK` has its `condition`, and an `EXCLUDE` its `exclusions`. `ddl.view.constraints` lists the constraints of a materialized view's column list.
- `ddl.table` and `ddl.view` have `row_access_policy`, `aggregation_policy` and `join_policy`, each with `policy` and `columns`. The columns are those of `ON (…)`, `ENTITY KEY (…)` and `ALLOWED JOIN KEYS (…)`. A Databricks row filter is a `row_access_policy`. Both also have `tags`, each with `name`, `tag` and `value`, from Snowflake's `WITH TAG` or BigQuery's `OPTIONS(tags = …)`, and `contacts`, each with `purpose` and `contact`.
- `ddl.table.labels` lists BigQuery labels. `ddl.table.connection` gives the remote server, database, table and user of a MySQL `FEDERATED` table.
- `ddl.view` has `data_metric_functions`, `encrypted` (T-SQL's `WITH ENCRYPTION`), `schema_binding` (`bound` or `unbound`) and BigQuery's `privacy_policy`. `ddl.options` has `copy_tags` and `copy_comments`.
- A column in `ddl.table.columns` or `ddl.view.columns` has `mask_using`: what its masking policy or mask is given besides the column, each a `column` or a `constant`. It also has `projection_policy`, `tags`, BigQuery's `data_policies`, `masked_with` (SQL Server's mask function), `encryption` (Always Encrypted's `key`, `kind` and `algorithm`) and `hidden`. `ddl.table.columns: { exists: { all_of: [ { hidden: true }, { name.normalized: { in: [SSN] } } ] } }` fires on a hidden `ssn` column.

### Changed rules

- `Q-FLOW-TAINT-WRITE` fires when the catalog tags the source column and doesn't list the column written: `INSERT INTO new_table (email) SELECT email FROM customers`, where the catalog doesn't list `new_table`. Its message says "the catalog does not show that tag on the column".
- `DIFF-SUBQ-PRED-CHG` no longer fires when a change only swaps the order of a subquery's conditions, such as `WHERE o.a = 1 AND o.b = 2` to `WHERE o.b = 2 AND o.a = 1`. It fired when the same change also edited another part of the statement, such as its select list.

## 3.3.0

**Added.** Seven new rules. Lexega now has 1,038 built-in rules: 103 critical, 100 high, 322 medium, 204 low and 309 info.

*Critical*
- `MSSQL-OLE-AUTOMATION`: `EXEC sp_OACreate 'WScript.Shell', @o OUT`. It also fires on `sp_OAMethod`, `sp_OAGetProperty` and `sp_OASetProperty`. A COM object such as `WScript.Shell` runs operating-system commands as the SQL Server service account.

*High*
- `DBX-TBL-HISTORY-TRUNC`: `ALTER TABLE t DROP FEATURE deletionVectors TRUNCATE HISTORY`, which removes the table's history older than 24 hours. It checks the new `ddl.table.history_truncated`.

*Medium*
- `DML-MERGE-WHEN-RANDOM`: `MERGE INTO t USING s ON t.id = s.id WHEN MATCHED AND rand() < 0.5 THEN DELETE`. The call is a `query.function_calls` entry at site `merge_when`.
- `DBX-RECIPIENT-OWNER-CHG` and `DBX-PROVIDER-OWNER-CHG`: ``ALTER RECIPIENT other_org SET OWNER TO `dana@partner.example` `` and the same `ALTER PROVIDER`. Both statements now give the new owner in `ddl.new_owner`.
- `DBX-REFRESH-FULL`: `REFRESH STREAMING TABLE st FULL`, and `REFRESH MATERIALIZED VIEW … FULL`. It checks `ddl.options.full_refresh`.

*Info*
- `INFO-DBX-VOL-UNDROP`: `UNDROP VOLUME v`.

**Changed.** These built-in rules fire on more or fewer statements than in 3.2, or say more.

**Subqueries.** `query.scopes` now lists the scope of every subquery in an expression. Its kind is `exists_subquery`, `in_subquery`, `scalar_subquery`, `quantified_subquery` (`x > ANY (SELECT …)`) or `function_input_subquery` (`ARRAY(SELECT …)`). A `LATERAL` subquery's scope is `lateral_subquery`, where it was `derived_table`. Every rule that checks `query.scopes` now checks these scopes too. `Q-JOIN-LEFT-FILT` now fires on `SELECT c.id FROM customers c WHERE EXISTS (SELECT 1 FROM orders o LEFT JOIN payments p ON p.order_id = o.id WHERE o.customer_id = c.id AND p.status = 'paid')`.
- `Q-NULL-NEQ`, `Q-NULL-EQ` and `Q-JOIN-CROSS-CENH` now report a comparison or join inside a subquery once. `SELECT c.id FROM customers c WHERE c.id IN (SELECT o.customer_id FROM orders o WHERE o.note = NULL)` raises `Q-NULL-EQ`.
- `DML-WRITE-LIMIT-UNORDERED` fires on a `LIMIT` without `ORDER BY` in a subquery of a write, as in `INSERT INTO picked SELECT id FROM s WHERE id IN (SELECT id FROM u LIMIT 10)`. It doesn't fire on a `LIMIT` inside an `EXISTS` subquery.
- `query.scopes[].joins` now lists a join with a `VALUES` list, with `right_source: values`, a new value. `Q-JOIN-DISTINCT-MASK` doesn't check such a join, so it fires on the same statements as before.

**Quantified subqueries.** `Q-SUBQ-CORR-WHERE` also fires on a correlated `ANY` or `ALL` subquery: `SELECT o.id FROM orders o WHERE o.amount > ANY (SELECT r.amount FROM refunds r WHERE r.customer_id = o.customer_id)`. An expression's `subquery.kind` has three new values: `any`, `all` and `function_input`.

**Clones and `SELECT … INTO`.** `CREATE TABLE … CLONE` is kind `clone_table`, where it was `create_table`. `SNW-TBL-RETENTION-ZERO`, `TBL-REPLACE`, `DBX-TBL-RETENTION-LOW`, `DBX-TBL-LOGRET-LOW`, `DBX-TBL-CLONE-SHALLOW` and `INFO-TBL-CLONE` check the new kind and fire as before. A Databricks `CLONE` with neither `SHALLOW` nor `DEEP` has `ddl.table.clone.kind: deep`, Databricks' default. PostgreSQL, Redshift and SQL Server `SELECT … INTO new_table` is kind `select`, where it was `create_table`. It lists the new table in `query.writes_table` with `access_kind: created`. `DML-WRITE-LIMIT-UNORDERED` now fires on `SELECT TOP 10 id INTO archive FROM dbo.orders`. A custom rule on `kind: create_table` needs `clone_table` or `select` added to match these statements.

**Multi-table inserts.** `TBL-OVERWRITE` fires on Snowflake's `INSERT OVERWRITE ALL INTO a INTO b SELECT id FROM s`. `DML-WRITE-MULTITBL` and `DML-WRITE-XSCHEMA` fire on kind `multi_insert` too. `query.multi_insert.mode` is `all` or `first`. Each of `query.multi_insert.branches` has its `kind` (`when`, `else`, `unconditional`) and `targets`. A branch's `WHEN` condition is a predicate at site `multi_insert_when`.

**Snowflake secrets.** `ddl.secret.properties` lists each property that `CREATE SECRET` or `ALTER SECRET … SET` sets, with its value. `CRED-PWD-LEAK` fires on a secret's `PASSWORD`, `CRED-APIKEY-LEAK` on its `SECRET_STRING` or `OAUTH_REFRESH_TOKEN`, and `CRED-DUMMY-VALUE` where one of them is a dummy value. `CREATE SECRET s TYPE = PASSWORD USERNAME = 'svc' PASSWORD = 'Hunter2!x'` raises `CRED-PWD-LEAK`.

**Connection tokens.** `CRED-APIKEY-LEAK` also fires on a Databricks `CREATE CONNECTION` or `ALTER CONNECTION` that sets `bearer_token` or `client_secret` to a literal in `ddl.connection.options`, as in `CREATE CONNECTION c TYPE HTTP OPTIONS (host 'https://api.example.com', bearer_token '…')`.

**Passwords set, not only written.** `MSSQL-LOGIN-PWD-CHG` and `SNW-USER-PWD-NO-CHANGE` now check `ddl.principal.password_set`, so they fire wherever a statement sets a password. `CREATE USER u PASSWORD = ? MUST_CHANGE_PASSWORD = FALSE` raises `SNW-USER-PWD-NO-CHANGE`. Before, they needed `ddl.principal.password_literal`, a password written in the statement. In a procedure, `ALTER LOGIN app_user WITH PASSWORD = @NewPwd` raises `MSSQL-LOGIN-PWD-CHG`.

**Agent job steps.** `MSSQL-AGENTJOB-CMDEXEC` also fires on a step whose subsystem is `PowerShell` or `ActiveScripting`: `EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @step_name = N's', @subsystem = N'PowerShell', @command = N'Get-Process'`.

**Database Mail.** `dynamic_sql_calls.surface` has a new value, `own_session_argument`. It marks SQL text that a routine runs at once in a session of its own, such as Database Mail's `@query`. `DYNSQL`, `DYNSQL-NO-PARAM`, `PROC-DYNSQL` and `UDF-DYNSQL` fire on it, as they do on `job_step`. In a procedure that runs `SELECT @q = body FROM dbo.jobs`, `EXEC msdb.dbo.sp_send_dbmail @recipients = N'ops@example.com', @query = @q` raises `PROC-DYNSQL`. `MSSQL-DBMAIL-EGRESS` now fires on `@file_attachments` passed by position, the tenth argument (`position: 9`). Before, it checked only from the twelfth argument on.

**Random order.** `DML-WRITE-LIMIT-UNORDERED` also fires where the scope with the `LIMIT` orders its rows by a random call, as in `INSERT INTO t SELECT * FROM s ORDER BY rand() LIMIT 10`. It fires on the same random functions as `DML-MERGE-ON-RANDOM`, such as `newid()`.

**Unknown write targets.** `DML-WRITE-TARGET-UNKNOWN`'s message now says why Lexega can't tell the table: a name computed when the statement runs, a name missing a part the session gives, or files written by path as a table, as in ``INSERT INTO delta.`/mnt/data/out` SELECT * FROM t``. It fires on the same statements as before.

**Predicates.** `Q-PRED-TAUTOLOGY` no longer fires on `(a = 1 AND x = 'v') OR (b = 2 AND x <> 'v')`. `Q-PRED-CONTRA` no longer fires on `k = 2 AND (k = 1 OR a = 1)`.

**C functions.** `MYSQL-UDF-SONAME` (critical) also fires on a PostgreSQL `LANGUAGE C` function, which runs a shared library's code inside the server, as `CREATE FUNCTION add_one(integer) RETURNS integer AS 'add_one_lib', 'add_one' LANGUAGE C` does. Its message names both forms. `ddl.function.loadable_library` gives the object file. The new `ddl.function.link_symbol` gives the symbol, where the statement writes one.

**Removed.** `Q-NONDET` (medium). `Q-AGG-NONDET` and `Q-WIN-NONDET` (medium) now report a non-deterministic aggregate or window function inside a subquery, once. `SELECT c.id, (SELECT MAX(RANDOM()) FROM orders o) AS r FROM customers c` raises `Q-AGG-NONDET`. A policy entry for `Q-NONDET` stops the run with `P010`. An exception for it no longer applies.

**Routine calls.** `script_context.routine_calls` lists each call to a procedure, or to a function that may run statements, with its `name` and `definition`. `definition` is `this_file`, `another_file` (another file you checked with `--cross-script`, which Lexega read first), `read_text` (SQL text the script runs) or `not_found`. With a license key, `reading` says how Lexega read the call: `walked` where it followed the body into the call, `past_depth` or `past_budget` where the call nests too deep or the script is too large to follow, `summarised` where it didn't follow the body, such as for a procedure in another file, `not_run` where the routine runs nothing for the arguments, `body_not_read` where the body is in a language Lexega doesn't read, and `not_found`. Calls to SQL Server's own functions, such as `SERVERPROPERTY('ProductVersion')`, are not listed. Calls to an `xml` value's methods, such as `x.value('.', 'int')`, and to functions written with `sys.`, such as `sys.dm_exec_sql_text(@h)`, are still listed, with `definition: not_found`. This file reports every call to a routine that Lexega doesn't find:

```yaml
rules:
  - id: CALL-OUTSIDE
    risk_level: low
    message: "Calls a procedure defined outside this file."
    triggers:
      script_context.routine_calls:
        exists:
          definition: not_found
```

**Names in MySQL and BigQuery.** Lexega now compares table, view and database names with their case, as both databases do. `sales.Orders` and `sales.orders` are two tables. A rule that compares a `normalized` name with a literal keeps the case too, so `table.name.normalized: orders` no longer matches `Orders` in these dialects. Column names still match in any case.

**New facts on writes.**
- `query.conflict`: what an `INSERT` does with a row that conflicts with an existing one. `action` is `update_row` for PostgreSQL `ON CONFLICT … DO UPDATE` and MySQL `ON DUPLICATE KEY UPDATE`, `skip_row` for `INSERT IGNORE`, and `replace_row` for `REPLACE INTO`. `target_columns` and `target_constraint` give the conflict target of PostgreSQL's `ON CONFLICT`. `row_alias` gives the name MySQL's `INSERT … AS new` gives the new row. The `WHERE` of `DO UPDATE` is a predicate at site `conflict_update_where`.
- `query.returns_rows`: true where a write returns rows, with `RETURNING` or with an `OUTPUT` that has no `INTO`.
- A T-SQL `OUTPUT … INTO` lists its table in `query.writes_table` as `inserted_into`. So `DELETE FROM dbo.orders OUTPUT DELETED.id INTO dbo.audit_ids WHERE id = 1` writes two tables. `query.schemas_touched` counts that table and a created table too.
- `query.writes_table[].alias` and `query.reads_table[].alias`: the alias a statement gives the table.
- `query.merge.remove_duplicates`: Redshift's `MERGE … REMOVE DUPLICATES`.
- `query.written_columns` lists the columns an `INSERT` lists. With a license key, each has the tags of the source column at its position. `Q-FLOW-TAINT-WRITE` now fires on `INSERT INTO t (email) SELECT email FROM …` where the target column lacks the source's tag.
- `query.insert_schema_evolution`: true for Databricks `INSERT WITH SCHEMA EVOLUTION INTO t …` and for a `COPY INTO` with `COPY_OPTIONS ('mergeSchema' = 'true')`.

**New facts on definitions and expressions.**
- `ddl.type_definition.properties`: the settings a PostgreSQL base type is defined with, such as its `INPUT` and `OUTPUT` functions in `CREATE TYPE t (INPUT = t_in, OUTPUT = t_out)`.
- An expression of kind `slice_access` is an array slice, `a[1:2]`, with its `collection`, `lower` and `upper`.

**New facts on tables and views.**
- `ddl.table.on_commit` (`preserve_rows`, `delete_rows`, `drop`): `CREATE TEMP TABLE scratch (id int) ON COMMIT DROP` has `drop`.
- `ddl.table.unlogged`, `ddl.table.with_no_data`, `ddl.view.with_no_data`, `ddl.table.durability`, `ddl.table.history_table`, `ddl.table.history_retention`, `ddl.table.row_retention`, `ddl.table.storage_lifecycle_policy`, `ddl.table.rows_moved_remote` and `ddl.table.ignore_duplicate_keys`. A SQL Server table `WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.hist_history, HISTORY_RETENTION_PERIOD = 6 MONTHS))` has `history_table` `dbo.hist_history` and `history_retention` `6 MONTHS`.
- A column's `data_type` gives its `precision`, `scale`, `length`, `element_type`, `key_type` and `fields`. `numeric(10,2)` has `precision: 10` and `scale: 2`. `data_type.kind` has a new value, `xml`.
- `ddl.table.columns[].not_null` is also true for a primary-key column and an identity column.
- `ddl.table.properties` and `ddl.view.properties` list the options a vendor writes as `key = value`, such as Snowflake's `CHANGE_TRACKING = TRUE`, BigQuery's `OPTIONS (…)` and MySQL's `ENCRYPTION = 'Y'`. A BigQuery `description` option also sets the comment. Lexega keeps a value as written. A typed literal keeps its type keyword. An interval, in any written form, sets `value_hours`.
- `ddl.options.if_not_exists` is now true wherever `CREATE TABLE`, `CREATE TABLE … AS`, `CREATE VIEW` or `CREATE MATERIALIZED VIEW` writes `IF NOT EXISTS`.
- `ddl.options.cascade` is true where a `DROP` also drops what depends on the table. A bare Snowflake or Databricks `DROP TABLE` has `cascade: true`. `ddl.options.restrict` is true where the database refuses the `DROP` while anything depends on the table. That is where `RESTRICT` is written, and on a bare PostgreSQL or Redshift `DROP TABLE`, their default. A MySQL `DROP` has neither.
- `ddl.options.like_source`: the table `CREATE TABLE … LIKE` copies.
- `ddl.view.properties`: the entries of a view's `TBLPROPERTIES (…)` and of `ALTER [MATERIALIZED] VIEW … SET` or `UNSET TBLPROPERTIES`. `DBX-TBL-RETENTION-LOW` and `DBX-TBL-LOGRET-LOW` also fire on `CREATE MATERIALIZED VIEW` and `ALTER MATERIALIZED VIEW`. `DBX-TBL-RESET-ALLOWED` also fires on `ALTER MATERIALIZED VIEW`. `ddl.view.action` has two new values, `set_tbl_properties` and `unset_tbl_properties`.

**New facts on queries.**
- On each `query.reads_table` entry: `time_travel`, `changes`, `sample`, `resample`, `only`, `partitions`, `options`, `streaming`, `stage` (`path`, `file_format`, `pattern`) and `semantic` for a `SEMANTIC_VIEW`. `SELECT * FROM orders AT (OFFSET => -3600)` has `time_travel.position: at` and `time_travel.point: offset`.
- On each `query.scopes` entry: `locking`, `result_format`, `select_as`, `privacy`, `modifiers`, `partitioning`, `grouping_sets`, `pivots`, `unpivots`, `match_recognize`, `connect_by`, `limit.percent` and `limit.with_ties`. `SELECT id FROM orders WHERE id = 1 FOR UPDATE NOWAIT` has a `locking` entry with `strength: update` and `wait: nowait`.
- A CTE's scope kind has `columns`, `materialized`, `search`, `cycle` and `max_recursion`.
- On each join: `directed`, `read_first`, `hint`, `nearest`, `using_alias` and `keeps_unmatched_left`.
- On each star: `excluded`, `replacements`, `renames` and `ilike`. `SELECT * EXCLUDE (secret) RENAME (id AS order_id) FROM orders` fills `excluded` and `renames`.
- On each set operation: `by_name` and `column_mode`.
- On the statement: `query.assigns_variables`, `query.query_hints` (T-SQL `OPTION (MAXRECURSION 10)`), `query.index_hints` (MySQL `FORCE INDEX (ix_date)`), `query.hints` (optimizer hints written `/*+ … */`) and `query.xml_namespaces`.
- In expressions: `binary_op.escape` is the `ESCAPE` of a `LIKE`. `binary_op.op` has four regex operators: `matches_regex`, `matches_regex_insensitive` (PostgreSQL's `~*`), `not_matches_regex` and `not_matches_regex_insensitive`. `LIKE ANY (…)` is a `quantified_cmp` with `op: like`. `full_text_search` is SQL Server's `CONTAINS` or `FREETEXT`. A row constructor `(a, b)` is a `tuple`, where it was a `func_call`.
- On each aggregate: `order_by`, `limit`, `ignore_nulls`, `having_max`, `having_min` and `approximate`. `string_agg(name, ',' ORDER BY name)` has an `order_by`.
- On each table function: `with_offset`, `with_ordinality`, `columns` and `rows_from`.

**Facts that were wrong.** An aggregate or window function in a select list is a projection of kind `aggregate` or `window`, where it was `column`. `LIMIT ALL` sets no `has_limit`, and neither does an `OFFSET` alone. `ORDER BY 3` refers to the third column of the select list. MySQL's `CROSS JOIN … ON` is an inner join. PostgreSQL's `DISTINCT ON` no longer sets a scope's `has_distinct`, or `query.has_distinct`. A Snowflake or SQL Server CTE is `recursive` only where its body refers to itself.

**New statement kinds.** `drop_routine` is PostgreSQL's `DROP ROUTINE`. `FUNC-DROP` fires on it, and `PROC-DROP` doesn't. `create_statistics`, `alter_statistics` and `drop_statistics` are the statistics statements, with the table in `ddl.statistics.on`. SQL Server's `UPDATE STATISTICS` is `analyze_stmt`. `mssql_receive` is T-SQL `RECEIVE`, `async` is a Snowflake `ASYNC (…)` statement and `pg_create_event_trigger` is PostgreSQL `CREATE EVENT TRIGGER`. `ALTER EXTENSION e DROP TABLE t` is `pg_alter_extension`, no longer `drop_table`.

**Cursors.** A cursor declaration, such as `DECLARE c CURSOR FOR SELECT id FROM orders`, is now kind `declare_cursor`, where it was `select`. It has its query's facts. SQL Server's `SET @c = CURSOR … FOR query` is a cursor declaration too. `declare.cursor` gives the cursor's `name`. Its `held_by` is `variable` for `SET @c = CURSOR`, and `name` otherwise. `options` lists the cursor's options, such as `global`, `scroll_locks` or PostgreSQL's `with_hold`. `updatability` is `read_only`, or `update` with the `columns` of `FOR UPDATE OF`. `INFO-Q-PRED-TEMPORAL` and the SQL Server hint rules `MSSQL-HINT-DIRTYREAD`, `MSSQL-HINT-XLOCK`, `MSSQL-HINT-INDEX`, `MSSQL-HINT-FORCESCAN`, `MSSQL-HINT-FORCESEEK` and `INFO-MSSQL-HINT` check `declare_cursor` too, so they still fire on a cursor's query. `DECLARE c CURSOR FOR SELECT id FROM orders WITH (NOLOCK)` raises `MSSQL-HINT-DIRTYREAD`. A custom rule on `kind: select` needs `declare_cursor` added to check a cursor's query.

**Handlers.** A handler written as one statement, as in `DECLARE EXIT HANDLER FOR SQLEXCEPTION SET x = 2`, is kind `set`, an assignment to the block's variable. It was `set_parameter`.

**DDL actions.** `ddl.action` has a new value, `lock`, for `LOCK TABLE`, which was `configure`. `REINDEX` is now `maintenance`, and `ALTER SYSTEM` is `alter`. `CREATE PUBLICATION` and `CREATE SUBSCRIPTION` are now `create`, where they were `configure`. `DROP PUBLICATION` and `DROP SUBSCRIPTION` are now `drop`, where they were `alter`. Snowflake `LIST @stage` is `inspect`, as `SHOW` is. No built-in rule checks `ddl.action`, but a custom rule that does may need its values updated.

**Stages and paths.** A query that reads from a stage now gives the stage's name. `SELECT $1 FROM @db.s.stg/path` has a `query.reads_table` entry `db.s.stg` with `unknown.cause: stage` and `stage.path: path`. Before, the entry was a table named `@db.s.stg/path`. `locations` lists each storage URL or path a statement writes or reads. `ddl.stage.source_stage` is the named stage a `COPY INTO <table>` loads from. `ddl.also_changes` lists what a statement changes besides its targets: a rename's new name, a swap's partner and an append's source.

**Patterns and functions.** A `matches:` pattern now takes `?` for any one character. A pattern that contains `[` or `]` now stops the run with an error that names the rule. Before, it loaded and never matched. `sha2`, `md5` and the other hash functions are now deterministic, so a rule on `is_deterministic: false` no longer fires on `sha2(email, 256)`.

## 3.2.0

**Added.** Sixty-three new rules. The corpus now has 102 critical, 99 high, 319 medium, 204 low and 308 info rules.

**SQL a routine runs.** `dynamic_sql_calls.surface` has two new values: `routine_argument`, an argument a routine of the dialect runs as SQL text in the session (`sp_execute_external_script`'s `@input_data_1`, PostgreSQL's `query_to_xml`), and `job_step`, a SQL Server Agent job step's T-SQL (`EXEC sp_add_jobstep … @command = @cmd`). `DYNSQL`, `DYNSQL-NO-PARAM`, `PROC-DYNSQL` and `UDF-DYNSQL` list both among the surfaces that run SQL text, so a step's command built from a variable raises `DYNSQL` at the top level and `PROC-DYNSQL` in a procedure.

**Materialized view expectations.** `DBX-EXPECT-DROP-ROW` and `DBX-EXPECT-ALWAYS-TRUE` also fire on a pipeline materialized view's expectations, which `ddl.view.expectations` holds as `ddl.table.expectations` holds a streaming table's: `CREATE OR REFRESH MATERIALIZED VIEW spend (CONSTRAINT spend_nonneg EXPECT (spend >= 0) ON VIOLATION DROP ROW) AS …` raises `DBX-EXPECT-DROP-ROW`.

**Message slots with a fallback.** A message slot can give the text to print where its value is missing or empty, in double quotes after a `|`: `{witness.head|"not set"}`. Text in braces that has no quotes after the `|`, such as `{ OLD | NEW }`, still prints as written.

**Where models build and what sources read.** `DIFF-MODEL-TARGET-CHG` (medium) fires on a dbt model whose relation moves between the versions, as with `{{ config(schema='archive') }}` added: `diff.events` holds a `model_relation_changed` with the `baseline` and `head` relations. `DIFF-SOURCE-TARGET-CHG` (medium) fires on each model reading a source table that the versions declare in different relations, as when `sources.yml` gives `payments` an `identifier: payments_v2`: a `source_relation_changed` with the `source` (`shop.payments`), `baseline` and `head`.

**Model builds.** `DIFF-MODEL-BUILD-CHG` also fires when a dbt model's `partition_by` or `incremental_predicates` changes, and when a snapshot's `strategy`, `check_cols`, `updated_at`, `hard_deletes` or `invalidate_hard_deletes` changes. A snapshot's `unique_key` counts too. Its message reads `was …, now not set` for a key one side doesn't set.

**Messages.** `DIFF-AGG-ARG-SHAPE-CHG` said a column had been wrapped in a function when any part of the expression changed shape, as when `payment_status = 'success'` inside `sum(case …)` became `payment_status in ('success', 'pending')`. It now says the expression changed shape, with that example and the wrapping one. `Q-JOIN-CROSS-CENH` on a cross join inside a `WHERE EXISTS (…)` subquery printed `Cross join between  and  on a catalog-attested cartesian product of  rows`: its witness was the `WHERE` predicate, which names no tables. The cross join is now the witness on both arms, so the message names both tables and the estimate.

**Retention set earlier in the script.** `DBX-VACUUM-LOWRET` also fires on a `VACUUM` with no `RETAIN` when a statement before it at the top level of the script set the table's `delta.deletedFileRetentionDuration` under 168 hours: `ALTER TABLE orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 24 hours'); VACUUM orders;`. A rule reads those properties in `script_context.target_properties`, the last value of each key the script's earlier statements set on the table a `VACUUM`, `OPTIMIZE`, `RESTORE` or other maintenance statement acts on. A retention written in months or years never counts as short.

**`AND` and `OR`.** Every `AND` and `OR` in the facts is a `logical_chain`, in every statement and clause, so `Q-NULL-NOTIN` no longer has its `root.binary_op` arm. Its `logical_chain` arm now matches the `NOT IN` in `DELETE FROM t WHERE a = 1 AND b NOT IN (SELECT c FROM u)`, and the rule fires on the same statements as before.

**Functions a statement reads rows from.** `query.reads_function` lists each table function a statement reads, at any depth: in its `FROM`, a CTE, or a subquery in an expression. Each has its `name` and its `origin`, `built_in` for a function Lexega's function catalog holds and `user` for any other, such as `read_files` in `DELETE FROM t WHERE id IN (SELECT id FROM read_files('/raw'))`.

**New statement kind.** `drop_object` is a DROP of an object whose kind has no statement kind of its own, such as `DROP DBT PROJECT p`. A rule names what it drops with `ddl.object_kind` (`dbt_project`) and `ddl.target`.

**New fact value.** A `quantified_cmp` has a new `rhs.kind`, `array`, for comparisons with an array, such as PostgreSQL's `id = ANY (ids)` and BigQuery's `id IN UNNEST(ids)`. Its `rhs.array` is the array. `IN UNNEST` has `op: eq` and `quantifier: any`, and `NOT IN UNNEST` also has `negated: true`. It isn't a `list`: Lexega doesn't know which values the array holds, even for `ARRAY[1, 2]`.

**Session parameters and `REFRESH`.** `set_parameter`, `reset_parameter` and `show_parameter` are Snowflake's `ALTER SESSION SET` and `UNSET`, and `SET` and `RESET` in every other dialect. Each parameter is in `ddl.session_parameter.parameters`, a setting with its `key`, `value_literal` and `value_normalized`, and `ddl.session_parameter.all` is set by `RESET ALL`. A key is compared as the dialect compares a name, so `key: search_path` matches Snowflake's `SEARCH_PATH`. `refresh` is every `REFRESH`, with what it refreshes in `ddl.object_kind`. A rule may still name `alter_session`, `pg_set` or `pg_refresh_matview`: each stands for the new kinds it covers. A rule on `ddl.session` or `ddl.pg_session` stops with an error when it loads.

*Critical*
- `DBX-LOAD-OVERWRITE`: `LOAD DATA INPATH '/data/p' OVERWRITE INTO TABLE t`, which replaces the table's rows with the files'. `ddl.options.overwrite` is set by `OVERWRITE`.
- `DBX-POLICY-DROP`: `DROP POLICY ssn_mask ON CATALOG employees`. A row filter or column mask policy stops protecting every table it covers.
- `DBX-GRT-TO-RECIPIENT`: `GRANT SELECT ON SHARE customer_share TO RECIPIENT other_org`, which gives an organization outside the account read access to the share. A grantee written `RECIPIENT r` is `privilege.grantees[].kind: recipient`.
- `DIFF-GRT-WIDEN`: a change that grants a privilege to every user, such as ``GRANT SELECT ON TABLE customers TO `crm-sync` `` changed to ``TO `account users` ``, or `TO ROLE analyst` changed to `TO ROLE PUBLIC`. It reads the same names as `GRT-TO-PUBLIC` and fires once for each privilege, object and grantee. The `diff` events `privilege_granted` and `privilege_revoked` now name the privilege, the object and the grantee: one event for each privilege on each object that the new `GRANT` gives a grantee and the old one doesn't, and the other way round. They used to hold no names.
- `GRT-OWNER-TO-PUBLIC`: an owner change to every user, such as ``ALTER TABLE orders OWNER TO `account users` ``. Every user then has all privileges on the object, including `DROP`. It reads the same names as `GRT-TO-PUBLIC`.

*High*
- `PG-FILE-READ`: a call of PostgreSQL's `pg_read_file`, `pg_read_binary_file`, `pg_stat_file` or `pg_ls_dir`, such as `SELECT pg_read_file('/etc/passwd')`. A superuser, or a role granted `pg_read_server_files`, can read any file the server process can.
- `DBX-SHARE-OBJ-ADD`: `ALTER SHARE partner_share ADD TABLE prod.gold.customers`, which every recipient of the share can then read. It fires once for each object, and on `ADD SCHEMA`, `ADD VIEW`, `ADD MATERIALIZED VIEW`, `ADD VOLUME` and `ADD MODEL`. A rule can read a share's objects in `ddl.share.objects_added` and `objects_removed`: each has a `kind`, a `name`, the `shared_as` name, `partitioned` and `history` (`with` or `without`).
- `TBL-OVERWRITE-PARTITION`: an `INSERT OVERWRITE` with a `PARTITION` clause, such as `INSERT OVERWRITE orders PARTITION (dt) SELECT …`. `TBL-OVERWRITE` still reports an `INSERT OVERWRITE` with no `PARTITION` clause.
- `TBL-OVERWRITE-WHERE`: a Databricks `INSERT` with `REPLACE WHERE`, `REPLACE USING` or `REPLACE ON`, such as `INSERT INTO orders REPLACE WHERE dt = '2026-01-01' SELECT …` or `INSERT INTO orders REPLACE USING (region) SELECT …`. A rule can test for it with `query.overwrite: matching_rows`. A `REPLACE WHERE` whose condition holds for every row, such as `REPLACE WHERE true` or `REPLACE WHERE 1 = 1`, replaces the whole table: `query.overwrite` is then `table`, and `TBL-OVERWRITE` (critical) fires in place of `TBL-OVERWRITE-WHERE`. Its message now names both forms.

- `DBX-TBL-RETENTION-LOW`: a table property that sets `delta.deletedFileRetentionDuration` under 7 days, such as `ALTER TABLE orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 1 hours')`. It fires on `CREATE TABLE … TBLPROPERTIES (…)` too.

- `DBX-GRT-OBJ-MANAGE`: `GRANT MANAGE` on a table, view, function or other object below a schema, such as `GRANT MANAGE ON TABLE prod.gold.revenue TO analysts`. The catalog, schema and volume rules still report `MANAGE` there.
- `DBX-GRT-CAT-CREATE`, `DBX-GRT-CONN-CREATE`, `DBX-GRT-SVCCRED-CREATE` and `DBX-GRT-ALLOWLIST-MANAGE`: `GRANT CREATE CATALOG`, `CREATE CONNECTION`, `CREATE SERVICE CREDENTIAL` and `MANAGE ALLOWLIST` on the metastore.
- `DBX-GRT-ANY-FILE`: a grant on `ANY FILE` or `ANONYMOUS FUNCTION`, such as `GRANT SELECT ON ANY FILE TO analysts`. A rule reads them as `privilege.target.kind: any_file` and `anonymous_function`; the target has no name.
- `DBX-FN-HTTP-REQUEST`: a call to `http_request`, which sends its arguments to an external service.
- `DML-WRITE-TARGET-UNKNOWN`: a write to a table the check doesn't know, one finding per such table. It fires on `DELETE FROM IDENTIFIER(:tbl) WHERE id = 7` with no value given for `:tbl`. It also fires in the agent gate on `DELETE FROM scratch.events` when an earlier call changed the catalog with `USE` and the policy doesn't say whether the server keeps a `USE`. Its message tells the user to write the table's full name and to send the value of any `IDENTIFIER` parameter. A rule can test a table for it with `unknown.cause`, as in `query.writes_table[].table` and `query.reads_table[].table`: `named_at_run_time` for a name computed when the statement runs, which has no schema or database, and `session_part_unknown` for a name that leaves out a catalog or schema the check doesn't know, listed in `unknown.parts` (`database`, `schema`).
- `GRT-WITH-ADMIN-OPT`: a role grant with `WITH ADMIN OPTION`, such as `GRANT analyst TO bob WITH ADMIN OPTION` on PostgreSQL or MySQL. The grantee can then grant the role to others. A rule can test for it with `privilege.role_options`.

*Medium*
- `TBL-OWNER-CHG`, `VIEW-OWNER-CHG`, `FUNC-OWNER-CHG` and `SHARE-OWNER-CHG`: an owner change on a table, a view or materialized view, a function or a share, such as ``ALTER TABLE orders SET OWNER TO `dana@partner.example` ``. Each message names the new owner. On PostgreSQL, the table, view and function rules also fire on `OWNER TO CURRENT_USER`, `CURRENT_ROLE` and `SESSION_USER`, and `ddl.new_owner` has that word as its name.
- `DBX-TBL-CDF-OFF`: `ALTER TABLE orders SET TBLPROPERTIES ('delta.enableChangeDataFeed' = false)` or `UNSET TBLPROPERTIES ('delta.enableChangeDataFeed')`. The table stops recording its row changes, and readers of its change data feed get none for that time.
- `DIFF-EXPECT-RELAX` (medium) and `DIFF-EXPECT-RMV` (medium): a pipeline expectation that a change relaxes, such as `ON VIOLATION FAIL UPDATE` made `DROP ROW`, or removes.
- `DIFF-FLOW-SRC-CHG` (medium): a pipeline flow that reads another source after the change, such as `FROM STREAM(orders_cdc)` changed to `FROM STREAM(orders_cdc_v2)` in a `CREATE FLOW` or a streaming table's `FLOW` clause. `DIFF-FLOW-RMV` (medium): a `CREATE FLOW` the change removes, or a streaming table's `FLOW` clause it removes. A `CREATE FLOW` has `ddl.object_kind: flow`, and the `statement_removed` event of a removed one has `statement_kind: create_flow`. A flow that writes another table raises `DIFF-WRITE-TARGET-CHG`. The `diff` events `flow_source_changed` and `flow_removed` say what changed.
- `DBX-GRT-SVCCRED-ACCESS`: `GRANT ACCESS ON SERVICE CREDENTIAL`.
- `DBX-GRT-CAT-SELECT`: `GRANT SELECT ON CATALOG`, which every table in the catalog inherits.
- `DBX-FN-AI-MODEL`: a call to `ai_query` or another `ai_` function, which sends its arguments to a model serving endpoint.
- `DBX-FN-REMOTE-QUERY`: a call to `remote_query`, which runs a query on an external database.
- `DBX-CAT-FOREIGN-NEW`: `CREATE FOREIGN CATALOG`. The info rule `DBX-CAT-NEW` still reports it too.
- `DBX-FLOW-APPLY-TRUNCATE`: a change flow with `APPLY AS TRUNCATE WHEN`, where one source row can empty the target. It fires on `CREATE FLOW`, `APPLY CHANGES INTO` and a streaming table's `FLOW AUTO CDC` clause. The table a change flow reads, such as `orders_cdc` in `FROM STREAM(orders_cdc)`, is in `query.reads_table`. A rule can read a flow in `ddl.flow`: its `mode` (`auto_cdc`, `apply_changes`, `insert`), `target`, `source`, `keys`, `sequence_by`, `scd_type`, `once`, `apply_as_delete`, `apply_as_truncate` and `ignore_null_updates`.
- `DIFF-MERGE-ON-CHG` (medium), `DIFF-MERGE-BRANCH-RMV` (low), `DIFF-MERGE-BRANCH-ADD` (info): a change to a `MERGE`'s `ON` condition, and a branch removed or added, such as a `WHEN MATCHED … THEN DELETE` the change removes. Swapping two `WHEN MATCHED` branches raises `DIFF-WHERE-COND-CHG`, because the first branch whose condition holds takes the row.
- `DBX-POLICY-GRANT` (medium): a Databricks `CREATE POLICY … GRANT EXECUTE FOR MODEL SERVICES`, which grants on every matching object, including objects made later. `DBX-POLICY-EXCEPT` (low): a row filter or column mask policy with `EXCEPT`. A rule can read a policy in `ddl.abac_policy`: its `kind` (`row_filter`, `column_mask`, `grant`), `securable`, `securable_name`, `function`, `principals`, `except` and `privileges`.
- `DBX-ADD-JAR` (medium): `ADD JAR /tmp/udf.jar`, whose code the session can run. `DBX-FN-USING-JAR` (medium): `CREATE FUNCTION f AS 'com.example.Udf' USING JAR '/tmp/udf.jar'`. A function's files are in `ddl.function.resources`, each with its `kind` (`jar`, `file`, `archive`) and `uri`.
- `DBX-RECIPIENT-OPEN` (medium): `CREATE RECIPIENT other_org` with no `USING ID`, an open-sharing recipient that reads its shares with a token. `ddl.recipient.using_id` is set by `USING ID '<sharing id>'`.
- `DBX-SET-RETENTION-CHECK-OFF` (medium): `SET spark.databricks.delta.retentionDurationCheck.enabled = false`, which lets a later `VACUUM` delete files newer than 7 days. A rule can read any setting in `ddl.session_parameter.parameters`.
- `DBX-EXTLOC-BUCKET-ROOT` (medium): `CREATE EXTERNAL LOCATION raw URL 's3://my-bucket'`, an external location over a whole bucket.
- `DML-MERGE-ON-RANDOM` (medium): `MERGE … ON t.id = s.id AND rand() < 0.5`, whose matches change each run.
- `DML-WRITE-LIMIT-UNORDERED` (low): `INSERT INTO t SELECT … LIMIT 10` with no `ORDER BY`, which can write different rows each run.
- `DBX-READ-PATH`: a query that reads files by path, with `read_files('s3://…')` or ``csv.`s3://…` ``.
- `DBX-INSERT-DIRECTORY`: `INSERT OVERWRITE [LOCAL] DIRECTORY …`, which writes a query's rows as files to a path.
- `DBX-TBL-LOGRET-LOW`: `delta.logRetentionDuration` set under 30 days.
- `DBX-TBL-APPENDONLY-OFF`: `delta.appendOnly` set to `false` or removed with `UNSET TBLPROPERTIES`.
- `DBX-TBL-RESET-ALLOWED`: `pipelines.reset.allowed` set to `true` or removed.
- `PROC-OWNER-CHG`: PostgreSQL's `ALTER PROCEDURE close_period(int) OWNER TO finance_admin`. The new owner has all privileges on the procedure. It is the procedure counterpart of `FUNC-OWNER-CHG`.

*Low*
- `DBX-EXPECT-ALWAYS-TRUE`: an expectation whose condition holds for every row, such as `CONSTRAINT any_row EXPECT (1 = 1)`, so it checks nothing. Each expectation's condition is in `ddl.table.expectations[].condition`, the literal `true` where it always holds.
- `DBX-GRT-APPLY-TAG`: `GRANT APPLY TAG`.
- `DBX-EXPECT-DROP-ROW`: a pipeline expectation with `ON VIOLATION DROP ROW`, such as `CONSTRAINT positive_amount EXPECT (amount > 0) ON VIOLATION DROP ROW`. It raises one finding per expectation. A rule can read a table's expectations in `ddl.table.expectations`: each has a `name` and an `on_violation` of `warn`, `drop_row` or `fail_update`.
- `GRT-TO-USER`: privileges granted to a single user, such as ``GRANT SELECT ON TABLE t TO `alice@example.com` `` on Databricks or `GRANT SELECT ON t TO alice` on Redshift. A role granted to a user doesn't raise it. A grantee's `kind` is `user`, `group` or `service_principal` on Databricks, told apart by how the name is written.
- `FUNC-EXECAS-OWNER`: a function that runs as its owner: PostgreSQL's `ALTER FUNCTION f(int) SECURITY DEFINER`, MySQL's `SQL SECURITY DEFINER`, or SQL Server's `CREATE FUNCTION … WITH EXECUTE AS OWNER`. Callers run it with the owner's privileges.
- `FUNC-EXECAS-USER`: a SQL Server function with `WITH EXECUTE AS 'report_reader'` or `WITH EXECUTE AS SELF`. Callers run it with that user's permissions.
- `PROC-EXECAS-USER`: a SQL Server procedure with `WITH EXECUTE AS 'dbo'` or `WITH EXECUTE AS SELF`.

*Info*
- `INFO-GRT-REVOKE-PRINCIPAL`: a `REVOKE` from a user, a group or a service principal on a schema, table, view, volume or function.
- `FUNC-EXECAS-CALLER`: a function that runs as its caller, such as `ALTER FUNCTION f(int) SECURITY INVOKER` or `WITH EXECUTE AS CALLER`.

**Messages.** Every owner rule now names the new owner, as in "OWNER TO makes `dana@partner.example` the owner of the schema.": `DBX-CAT-OWNER-CHG`, `DBX-SCHEMA-OWNER-CHG`, `DBX-VOL-OWNER-CHG`, `DBX-EXTLOC-OWNER-CHG`, `DBX-CONN-OWNER-CHG` and `DBX-CRED-OWNER-CHG`. A rule can read the new owner of any object in `ddl.new_owner`: its `kind` is `user` for an e-mail address, `service_principal` for an application id and `group` for any other name, as for a grantee.

**External tables.** `EXTTBL-NEW` and `EXTTBL-EXTSTORE` now fire on a Databricks `CREATE TABLE … LOCATION '…'`, which makes an external table. `EXTTBL-EXTSTORE` reads the location's cloud from `ddl.table.location.cloud_scheme` (`aws` for `s3://`, `google_cloud` for `gs://`, `azure` for `abfss://`). `EXTTBL-NEW`'s message no longer calls the table a federated data source.

**New facts.** `ddl.options.private` is set by Databricks' `CREATE PRIVATE MATERIALIZED VIEW` and `CREATE PRIVATE STREAMING TABLE`. `ddl.flow` is also filled by a streaming table's `FLOW` clause, such as `CREATE STREAMING TABLE customers FLOW AUTO CDC FROM STREAM(customers_cdc) KEYS (id) SEQUENCE BY ts`: its `target` is the table. `ddl.flow.name` is the name `CREATE FLOW` gives. `query.insert_columns` says how an insert matches its query's columns to the table's: `by_name` for Databricks' `INSERT INTO t BY NAME SELECT …`, `listed` for a column list, and `by_position` for neither. `ddl.table.location_credential` names the storage credential of `CREATE TABLE … LOCATION '…' WITH (CREDENTIAL partner_cred)`.

A rule can read `ddl.catalog.retain_dropped_days` (`RETAIN DROPPED FOR 7 DAYS`), and `ddl.schema.managed_location_present` is now also set by `ALTER SCHEMA … SET MANAGED LOCATION`. `ddl.options.cascade` is set by `DROP STORAGE CREDENTIAL … FORCE`, and `ddl.options.if_exists` by its `IF EXISTS`, which the facts used to leave out. `UNDROP VOLUME` is `kind: undrop_volume`.

A rule can read what a `CREATE TABLE` declares: `ddl.table.comment`, `location` (its `text`, `scheme`, `host`, `path_depth` and `cloud_scheme`), `cluster_by`, `partition_by`, and `columns`, each column with its `name`, `data_type`, `not_null`, `has_default`, `generated`, `identity`, `mask` and `comment`. `ddl.table.cluster_by` also holds the keys of `ALTER TABLE … CLUSTER BY`, and `ddl.table.appended_from` the table a Redshift `APPEND FROM` empties.

A rule can read the properties a statement sets or removes in `ddl.table.properties`, each a setting with a `key`, `unset`, and a `value_literal`, `value_normalized`, `value_number` or `value_hours` for the value. `DBX-TBL-PROPS-CHG` and `DBX-TBL-PROPS-RMV` still report every property change.

**Renamed.** Nine rules fire on more than one platform, so their ids no longer name one. A policy, an exception or a rule-file entry that uses an old id still works. Reports show the new id.

- `SNW-SHARE-NEW` is now `SHARE-NEW`, and `SNW-SHARE-DROP` is now `SHARE-DROP`. Both also fire on Databricks `CREATE SHARE` and `DROP SHARE`.
- `SNW-STAGE-GET` is now `STAGE-GET`, `SNW-STAGE-REMOVE` is now `STAGE-REMOVE`, `INFO-SNW-STAGE-PUT` is now `INFO-STAGE-PUT`, and `INFO-SNW-STAGE-LIST` is now `INFO-STAGE-LIST`. All four also fire on Databricks volume commands, such as `GET '/Volumes/main/raw/a.csv' TO '/tmp/a.csv'`.
- `INFO-PG-MAINT-VACUUM` is now `INFO-MAINT-VACUUM`, and `INFO-PG-MAINT-ANALYZE` is now `INFO-MAINT-ANALYZE`. Both also fire on Databricks `VACUUM` and `ANALYZE TABLE`.
- `BQ-EXTTBL-EXTSTORE` is now `EXTTBL-EXTSTORE`. It fires on an external table in any dialect whose location is an `s3://`, `gs://`, `gcs://`, `azure://`, `abfss://`, `abfs://`, `wasbs://` or `wasb://` URI, such as Databricks' `CREATE EXTERNAL TABLE events LOCATION 'abfss://landing@lake.dfs.core.windows.net/events'`, and its message no longer names BigQuery. `cloud_scheme` is `azure` for the `abfss://`, `abfs://`, `wasbs://` and `wasb://` schemes Databricks uses for Azure storage, in every fact that has it, so `MYSQL-LOAD-DATA-EXTERNAL-STORAGE`, `BQ-LOAD-EXTSTORE` and `BQ-MODEL-EXPORT-EXTSTORE` read them too. `ddl.bq_options` holds the options and storage clauses of every external table, as it always did; its description now says so.

**Reports more.** `CRED-PWD-LEAK` now fires on a password written in a Databricks connection's options, `CREATE CONNECTION pg TYPE postgresql OPTIONS (host 'db', user 'svc', password 'S3cret!')` or `ALTER CONNECTION pg OPTIONS (password 'N3w!Secret')`; a rule can read the options in `ddl.connection.options`. `CRED-AWS-LEAK` now fires on a Databricks `COPY INTO … WITH (CREDENTIAL (AWS_ACCESS_KEY = 'AKIA…', AWS_SECRET_KEY = '…', AWS_SESSION_TOKEN = '…'))`, `CRED-APIKEY-LEAK` on its `AZURE_SAS_TOKEN`, and `CRED-DUMMY-VALUE` on a placeholder there: those credentials are in `ddl.stage.credentials`, and `CRED-AWS-LEAK` and `CRED-DUMMY-VALUE` list the keys `AWS_ACCESS_KEY` and `AWS_SESSION_TOKEN`. `CRED-INLINE-AUTH` fires on such a `COPY INTO` too, and its message now names Databricks' form and its storage credentials.

**Reports more.** `PG-IDX-DROP` now fires on Databricks' `DROP BLOOMFILTER INDEX ON orders FOR COLUMNS (order_id)`, which is `kind: pg_drop_index`, the kind of every dialect's `DROP INDEX`, with `ddl.object_kind: index` and no `ddl.target`, as `CREATE BLOOMFILTER INDEX` has none.

**One setting shape.** Every list of `<key> = <value>` entries a rule reads holds settings: `key` (compared as the dialect compares a name), `value_literal` (as written, without quotes), `value_normalized` (upper-cased), `value_kind` (`string`, `number`, `boolean`, `null`, `name`, `other`), `value_number`, `value_hours`, `unset` and `settings` (a list's entries). Account parameters (`ddl.account.parameters_set`, `parameters_unset`) and integration properties used `name` and `value`, and an integration's list `properties`; the rules that read them now read `key`, `value_normalized` and `settings`, and fire on the same statements. A rule on the old fields stops with an error when it loads.

**`emission` default, documented.** The custom rules schema said that a rule without `emission` raises one finding per statement. Lexega has always raised one finding at each item an `each:` matches, and the schema now says so. For example, `query.scopes: each: window_functions: each: …` raises a finding at each window function. A rule that sets `emission: once` raises one finding per statement, and so does a rule without `each:`.

**Merged.** `INFO-SNW-SESSION-PARAM-SET` and `PG-SESSION-SET` are now one rule, `SESSION-PARAM-SET`, and `INFO-SNW-SESSION-PARAM-UNSET` is now `SESSION-PARAM-RESET`. Both fire in every dialect, but not on the role, the session authorization or the search path, which other rules report. A policy, an exception or a rule-file entry that uses an old id still works.

**Reports more.** `MSSQL-EXECAS-LOGIN` and `MSSQL-EXECAS-USER` now fire on a dynamic `EXEC (…) AS LOGIN = '…'` or `AS USER = '…'`, such as `EXEC ('SELECT 1') AS LOGIN = 'sa'`. Such an `EXEC` is kind `mssql_exec`, with the principal in `impersonation`, as `EXECUTE AS` has it. Their messages now name both forms.

**New fact values.** `ddl.procedure.runs_as` and `ddl.procedure.body.execute_as_mode` have two new values for SQL Server: `self` for `WITH EXECUTE AS SELF`, and `user` for `WITH EXECUTE AS 'dbo'`. `ddl.procedure.runs_as_user` and `ddl.procedure.body.execute_as_user` hold the user's name as written. The `PROC-EXECAS-*` rules don't read the new values.

**Reports more.** `TBL-MASK-ADD` now fires on SQL Server dynamic data masking: `ALTER TABLE dbo.customers ALTER COLUMN email ADD MASKED WITH (FUNCTION = 'email()')`, and a column added with `MASKED WITH (…)`. `TBL-MASK-RMV` already fired on `DROP MASKED`. `TBL-MASK-ADD` also fires on a column added with a masking policy, such as Snowflake's `ALTER TABLE t ADD COLUMN c STRING WITH MASKING POLICY p`. `ddl.table.masking_policy_added` is also set by a `CREATE TABLE` that declares a column `MASKED WITH (…)`, as it was for one with a masking policy. `TBL-MASK-ADD` still reads `ALTER TABLE` only.

**Reports more.** `MSSQL-AGENTJOB-CMDEXEC` now fires when the subsystem is passed by position, as in `EXEC msdb.dbo.sp_add_jobstep NULL, N'nightly', 1, N'export', N'CmdExec', N'export.cmd'`, and on `sp_update_jobstep`. It reads `mssql_exec.args[].parameter`, the parameter each argument is given to, by name or by its place in the procedure's documented order.

**Reports more.** `MSSQL-GRT-CONTROL-DATABASE` now fires on `GRANT CONTROL TO app_admin`, with no `ON`. On SQL Server such a permission is on the database the statement runs in, so `privilege.target.kind` is `database`, named as the script's last `USE` names it. A server permission written without `ON`, such as `GRANT CONTROL SERVER TO l`, still has no target.

**Reports more.** `GRT-TO-USER` and `INFO-GRT-REVOKE-PRINCIPAL` now fire on SQL Server. A SQL Server grantee is written by name alone, so its kind in `privilege.grantees[].kind` is the kind of the user, role or application role a `CREATE` earlier in the script makes of that name, or `unknown` when the script shows none. Both rules read `unknown` as possibly a user, so `GRANT SELECT ON OBJECT::dbo.orders TO reporting` raises `GRT-TO-USER` unless the script runs `CREATE ROLE reporting` before it. Their messages now say "or to a principal whose kind the script does not show".

**Reports more.** `MSSQL-DB-TRUSTWORTHY-ON` and `MSSQL-DB-CHAINING-ON` now also fire on SQL Server's `CREATE DATABASE`, as in `CREATE DATABASE Shop WITH TRUSTWORTHY ON, DB_CHAINING ON`, and on a database attached with them, as in `… FOR ATTACH WITH TRUSTWORTHY ON`. They read the options in `ddl.database.properties.switches`. Their messages now name both statements. `ddl.database.create_origin.kind` has four new values: `attach`, `snapshot` and `copy` on SQL Server, and `from_datashare` on Redshift. `CREATE DATABASE` used to be `standard` for all of them.

**Reports more.** `DB-NAME-CHG` now fires on SQL Server's `ALTER DATABASE Shop MODIFY NAME = ShopArchive`, where `DB-PROPS-CHG` fired. `ddl.database.actions[].kind` is `rename_to` for it; it was `opaque`.

**Changed.** SQL Server's `ALTER SCHEMA archive TRANSFER dbo.orders` now has the kind `transfer` in `ddl.schema.actions[].kind`. It was `opaque`. `SCHEMA-PROPS-CHG` lists `transfer`, so it fires as before. The new fact `ddl.schema.transferred` says what moves. Its `entity` is `object`, `type` or `xml_schema_collection`, and `object` when the statement writes none. Its `securable` is the name, and `securable.schema` is the schema it leaves. The schema it enters is `ddl.target`. `TBL-RENAME` doesn't fire on a transfer, because the statement doesn't say whether the object is a table.

**Changed.** In `COMMENT ON TRIGGER audit ON orders IS '…'`, `ddl.target` is now the trigger, `audit`. It was the table, `orders`. The same goes for a policy, a rule and a constraint. In `COMMENT ON OPERATOR CLASS region_ops USING btree IS '…'`, it is now the operator class. It was `btree`. For a transform, such as `COMMENT ON TRANSFORM FOR hstore LANGUAGE plpython3u IS '…'`, there is no `ddl.target`. It was the language. Snowflake's `COMMENT IF EXISTS ON TABLE orders IS '…'` now has `table` as its `comment.target_kind`, where it was `other`, and it sets `ddl.options.if_exists`.

**New kinds.** SQL Server's `CREATE EVENT SESSION`, `ALTER EVENT SESSION` and `CREATE EVENT NOTIFICATION` have the kinds `mssql_create_event_session`, `mssql_alter_event_session` and `mssql_create_event_notification`. `ddl.target` is the session or notification. No built-in rule matches them. `INFO-MYSQL-EVENT-ALTER` no longer fires on `ALTER EVENT SESSION track_logins ON SERVER STATE = STOP`.

**Changed.** A SQL Server grantee written by name alone now takes the kind of SQL Server's built-in principal of that name when the script doesn't create one: `public` and the fixed database and server roles (`db_datareader`, `sysadmin`, …) are `role`, and `dbo`, `guest`, `INFORMATION_SCHEMA` and `sys` are `user`. So `GRT-TO-USER` no longer fires on `GRANT SELECT ON OBJECT::dbo.orders TO public`, and `INFO-GRT-REVOKE-PRINCIPAL` no longer fires on a `REVOKE` from `public`. A grant of a server permission, or the new owner of a database, is read among logins and server roles: a login the script creates has the new kind `login`, as in `CREATE LOGIN etl WITH PASSWORD = …` followed by `GRANT VIEW SERVER STATE TO etl`. `GRT-TO-USER` reads `login` as it reads `user`, so it still fires there, and its message now says "a single user or login". Run with `--cross-script`, a grantee takes the kind a `CREATE` in another file of the run gives its name; a name two files create with different kinds stays `unknown`. The principal `AS` names, in `privilege.as_principal`, takes its kind the same way; it was always `role`.

**Reports more.** On MySQL, a grantee such as `'app'@'%'` and the account `AS` names are now `unknown`: MySQL writes a user and a role alike. They were `role`. `GRT-TO-USER` now fires on `GRANT SELECT ON shop.orders TO 'app'@'%'`, and `INFO-GRT-REVOKE-PRINCIPAL` on `REVOKE SELECT ON shop.orders FROM 'app'@'%'`. A role granted to an account, as in `GRANT 'reporting' TO 'app'@'%'`, still doesn't raise `GRT-TO-USER`.

**Reports more.** `CRED-PWD-LEAK` now fires on a password written in a data source's options: `CREATE TABLE t USING jdbc OPTIONS (url '…', password '…')`, and the same options of `CREATE TEMPORARY VIEW v USING jdbc OPTIONS (…)`.

`GRT-WITH-OPT` now fires on a Snowflake role grant with `WITH GRANT OPTION`, such as `GRANT ROLE analyst TO ROLE data_steward WITH GRANT OPTION`, which Lexega used to skip. `GRT-WITH-ADMIN-OPT` now fires on Redshift `GRANT ROLE analyst TO bob WITH ADMIN OPTION`. A rule can read when a grant of a role to a user ends in `privilege.expiration`: its `kind` (`for_interval` or `until`), the `interval` and its length in `hours`, or the `timestamp`. `privilege.reset_expiration` is set by `RESET EXPIRATION`.

`CRED-APIKEY-LEAK` now fires on an OAuth client secret or bearer token written in a Snowflake catalog integration, such as `CREATE CATALOG INTEGRATION c … REST_AUTHENTICATION = ( TYPE = BEARER BEARER_TOKEN = '…' )`, and on an OAuth client secret in an API integration's `API_USER_AUTHENTICATION = ( … )`, written in `CREATE API INTEGRATION` or in `ALTER API INTEGRATION … SET`. A rule can read a catalog integration's settings in `integration.variant.set_properties`, each with the `settings` of a list, and an API integration's in `integration.variant.user_authentication`.

**Changed.** `SNW-EXTACC-OWNER-CHG` now matches `privilege.target.kind: integration`, the kind a grant `ON INTEGRATION` now has. It fires on the same statements.

`PG-SESSION-CHG` fires on setting or resetting `search_path`, on resetting the role or the session authorization, and on `RESET ALL`, in every dialect. Snowflake's `ALTER SESSION SET SEARCH_PATH = …` now raises it, and PostgreSQL's `RESET work_mem` raises `SESSION-PARAM-RESET` (info) in its place. `PG-ROLE-SET` now also fires on `SET role = 'admin'` and `SET session_authorization TO 'bob'`. `PG-MATVIEW-REFRESH` now also fires on Databricks' `REFRESH MATERIALIZED VIEW`.

The grant rules now see PostgreSQL and MySQL role grants, such as `GRANT analyst TO bob` and `REVOKE analyst FROM bob`. `GRT-TO-PUBLIC` now fires on `GRANT analyst TO PUBLIC`. A role grant's roles are in `privilege.targets`, its grantees in `privilege.grantees`, and the role named by `GRANTED BY` in `privilege.as_principal`. Each option of its `WITH` list is in `privilege.role_options`, with its `option` (`admin`, `inherit` or `set`) and `value`: `WITH INHERIT FALSE` gives `inherit` false. `privilege.revoked_option` names the option a REVOKE takes away when the grantee keeps the privilege or role: `grant` for `REVOKE GRANT OPTION FOR SELECT ON t FROM bob`, `admin` for `REVOKE ADMIN OPTION FOR analyst FROM bob`.

`PG-SESSION-SET` (info) now also appears on a Databricks `SET key = value`. A `SET <key>` that only shows a value is `ddl.pg_session.action.kind: show` and raises nothing.

`TBL-TAG-ADD` and `TBL-TAG-RMV` now fire on Databricks' `ALTER TABLE t SET TAGS (…)`, `UNSET TAGS (…)`, `ALTER COLUMN c SET TAGS (…)` / `UNSET TAGS (…)` and on `SET TAG ON <object> …` / `UNSET TAG ON <object> …`, which have the kinds `dbx_set_tag` and `dbx_unset_tag`.

**Reports more.** `TBL-RAP-ADD`, `TBL-RAP-RMV`, `TBL-TAG-ADD` and `TBL-TAG-RMV` now fire on Snowflake `ALTER EXTERNAL TABLE`, such as `ALTER EXTERNAL TABLE events DROP ROW ACCESS POLICY rap`. Lexega used to skip the statement. A rule can tell an external table by `ddl.object_kind: external_table`, and match `ddl.table.actions` kinds `refresh_files`, `add_files` and `remove_files`.

**Reports more.** `SNW-DB-RETENTION-ZERO` and `SNW-SCHEMA-RETENTION-ZERO` now also fire on `CREATE DATABASE` and `CREATE SCHEMA` with `DATA_RETENTION_TIME_IN_DAYS = 0`, such as `CREATE SCHEMA staging DATA_RETENTION_TIME_IN_DAYS = 0`. A `TRANSIENT` database or schema doesn't raise them, as with `SNW-TBL-RETENTION-ZERO`. Their messages now say "Database set with" and "Schema set with" instead of naming `ALTER`.

**Reports less.** The credential leak rules (`CRED-PWD-LEAK`, `CRED-APIKEY-LEAK`, `CRED-AWS-LEAK` and the others that read `credential_dummies`) no longer fire on a placeholder written in angle brackets, such as `OAUTH_CLIENT_SECRET = '<oauth_client_secret>'` copied from the docs. Lexega treats it as it treats `REPLACE_ME`: where `CRED-DUMMY-VALUE` (medium) reports a placeholder, it reports this one. `credential_dummies` now has the pattern `<*>`. Any other value in that place still fires.

**Encryption keys in `COPY INTO` and `ALTER STAGE`.** `ddl.stage.credentials` now lists the `MASTER_KEY` of Snowflake's `ENCRYPTION = (TYPE = 'AWS_CSE' MASTER_KEY = '…')` in both statements, and of Databricks' `COPY INTO … WITH (ENCRYPTION (TYPE = 'AWS_SSE_C', MASTER_KEY = '…'))`. Reports print the key as `****`. `CRED-INLINE-AUTH` and `SNW-STG-CRED-CHG` don't fire on it, because the key encrypts files and doesn't sign anyone in. A custom rule can find one by its key, `MASTER_KEY` in Snowflake and `master_key` in Databricks.

**Reports more.** Databricks `CREATE EXTERNAL TABLE … USING …` now has the kind `create_table`, and Lexega reads it the way it reads `CREATE TABLE`. Its options reach the facts, so `CRED-PWD-LEAK` now fires on a password in its `OPTIONS`. Without a `LOCATION`, it no longer raises `EXTTBL-NEW`; Databricks requires a location for an external table. The Hive format, `CREATE EXTERNAL TABLE … STORED AS …`, keeps the kind `create_external_table`.

**Reports less.** `GRT-TO-PUBLIC` no longer fires on ``GRANT BROWSE ON CATALOG prod TO `account users` ``. `BROWSE` shows that an object exists and gives no data, and Databricks recommends that grant. Any other privilege granted to `account users` is still reported.

**Changed.** `TBL-DROP` and `TBL-TRUNCATE` no longer say the data is "permanently deleted". They now say where a dropped table or truncated rows can be brought back: Snowflake Time Travel, Databricks `UNDROP` and Delta `RESTORE`. Their levels are unchanged. The row access and masking rules (`TBL-RAP-ADD`, `TBL-RAP-RMV`, `TBL-MASK-ADD`, `TBL-MASK-RMV`) now also name Databricks row filters and column masks. `GRT-TO-PUBLIC`, `INFO-TBL-CLONE` and `INFO-MAINT-VACUUM` are reworded to be right on Databricks.

`CAT-COL-UNKNOWN` now also fires on a column a CTE or subquery doesn't have, where its body lists every column of tables the catalog or the script lists, as in `WITH c AS (SELECT * FROM a JOIN b USING (id)) SELECT nosuch FROM c`. It also fires on a column missing from a table the script creates over such a query (`CREATE TABLE t2 AS SELECT * FROM a JOIN b USING (id)`). Its message now says the column may be left out of the CTE or subquery it is read through.

The messages of the four stage rules now say "a stage or volume". `STAGE-GET`'s message no longer names Snowflake. The messages of `SHARE-NEW` and `SHARE-DROP` no longer use Snowflake's terms.

**Changed.** The rules that test `query.has_where` treat a `UNION`, `INTERSECT`, `EXCEPT` or `MINUS` as filtered only when every query in it has a `WHERE`. They used to treat every set operation as unfiltered. So `Q-AGG-NOFILT` no longer fires on `SELECT region, COUNT(*) FROM orders WHERE dt > '2026-01-01' GROUP BY region UNION ALL SELECT region, COUNT(*) FROM returns WHERE dt > '2026-01-01' GROUP BY region`. The same holds for `Q-SCAN-NOFILT`, `Q-AGG-MANYDIM`, `Q-AGG-NOFILT-CENH`, `Q-AGG-EXPLODE-CENH`, `Q-TBL-UNBOUNDED-CENH`, `Q-WIN-NOPART-CENH` and the disabled `Q-SCAN-1TBL`. A window without `PARTITION BY` in such a query over a table of 1M rows or more now raises `Q-WIN-NOPART` in place of `Q-WIN-NOPART-CENH`, as it does in a single filtered `SELECT`. `query.has_tautology_where` is true when the `WHERE` of any query in a set operation matches every row.

**Reports more.** `DIFF-WHERE-RMV` now fires when one query of a set operation loses its `WHERE` while the others keep theirs. `DIFF-WHERE-ADD` fires when the last query without a `WHERE` gains one, and `DIFF-WHERE-COND-CHG` when a `WHERE` changes while every query has one. None of them fired on a set operation before.

**Reports less.** `INFO-MAINT-VACUUM` no longer appears on a `VACUUM` that keeps less than 168 hours, such as `VACUUM orders RETAIN 0 HOURS`. Its "Routine maintenance operation" line used to sit beside the critical `DBX-VACUUM-ZERO` on the same statement. `DBX-VACUUM-ZERO` and `DBX-VACUUM-LOWRET` still report those statements.

**Changed.** `DIFF-XSCHEMA-ADD` fires when the changed query reads tables of two or more schemas and one of those schemas is new. Adding `JOIN finance.ledger l ON l.order_id = o.id` to `SELECT o.id FROM sales.orders o` raises it, and its message names `sales` and `finance`. It used to fire on every comma join a change added, even when the query read one schema, and not on a new schema joined with `JOIN`.

**Reports more.** `Q-NULL-EQ` fires on `x = NULL` even when the same condition also compares `x` with `<>`, as in `WHERE x = NULL AND x <> 1`. It now reads `null_effects[].null_literal_operators`, the operator of each comparison of the column with `NULL`, and no longer reads `inequality_compared`. `x <> NULL` still raises `Q-NULL-NEQ`, not `Q-NULL-EQ`.

**Reports more.** `Q-NULL-NEQ` now fires on `NOT IN` over a list, such as `WHERE status NOT IN ('active', 'pending')` on a column that can be NULL. It already fired on `<>`, `!=`, `<> ANY`, `<> ALL` and `NOT IN` over a subquery.

**Reports more.** In a dbt model that reads two or more models, a column written without its table's name now belongs to the model whose output has a column of that name. Rules that check the column see that model's column, with its tags and whether it can be NULL. `Q-JOIN-LEFT-FILT` now fires on `WHERE supplier_name = 'Acme'` after `LEFT JOIN {{ ref('stg_suppliers') }} s USING (supplier_id)`. `CAT-COL-AMBIGUOUS` now also fires when two of the models have the column.

**Reports more.** A column written without its table's name now belongs to the one table in the query that could have it, when every other table is known not to: a CTE or subquery that lists its columns without it, a `VALUES` list whose columns all have names, or `LATERAL FLATTEN`. Rules that check the column, such as `Q-JOIN-LEFT-FILT` on `WHERE carrier = 'UPS'` after `base LEFT JOIN shipments s ON …`, now see the table's column.

**Reports less.** `Q-NULL-NEQ` no longer fires on the column an inner `JOIN … USING` or `NATURAL JOIN` merges, as in `SELECT a.x FROM a JOIN b USING (id) WHERE id <> 5`. The inner join keeps only rows where `id` matches on both sides, so `id` can't be NULL there. After a `LEFT`, `RIGHT` or `FULL` join the merged column can still be NULL.

**Reports more.** `CAT-COL-AMBIGUOUS` now fires without a catalog when two of the query's tables are known to have the column, such as two models a dbt model reads, or two tables whose aliases list their columns, as in `FROM orders AS o (id, total)`. It used to fire only with `--catalog`, and any catalog made it fire. A `VALUES` list, a CTE or a subquery that lists the column now counts as a table that has it, so `SELECT id FROM (VALUES (1)) AS a (id), (VALUES (2)) AS b (id)` raises it.

**Reports less.** `CAT-COL-AMBIGUOUS` no longer fires on `SELECT a.id FROM a JOIN b ON a.k = b.k ORDER BY id`. `ORDER BY id` sorts by the `id` the query returns, which is `a.id`.

**Changed.** `CAT-COL-AMBIGUOUS`'s message no longer says the attached catalog makes the column ambiguous. Since the rule also fires when two models that a dbt model reads both have the column, the message now says that two or more of the query's tables are known to have it.

**Changed.** `Q-NULL-COUNT-CENH`'s message began `COUNT() on confirmed nullable column`, with nothing between the parentheses. It now begins `COUNT on a confirmed nullable column`. The finding still points at the `COUNT` call.

**Reports more.** `DIFF-GROUPBY-COL-ADD` and `DIFF-GROUPBY-COL-RMV` now fire on a key that is an expression, such as `GROUP BY region, DATE_TRUNC('month', ts)`, and on a change to the `GROUP BY` of the `SELECT` an `INSERT` runs. `DIFF-ORDERBY-CHG` now fires on an `ORDER BY` inside a CTE, and on a key that is an expression, such as `ORDER BY amt * 2 DESC`. Each message names the key, as in `GROUP BY column channel added.`

**Changed.** The messages of `INFO-MSSQL-KEY-MANAGEMENT`, `MSSQL-KEY-BACKUP-INLINE-PASSWORD` and `MSSQL-SERVICE-MASTER-KEY-INLINE-PASSWORD` now print whole. The text they write in braces, such as `{ ENCRYPTION | DECRYPTION }` and `WITH { OLD | NEW }_PASSWORD`, used to be left out with its braces.

**A value a field never holds stops a rule from loading.** Some fields hold only the values their type lists in the rules schema, such as `privilege.target.kind`. A rule that compares one with any other value now stops with an error when it loads, because the comparison could never match. `GRT-TO-USER` listed `database_role` among the target kinds it skips. A granted database role has the kind `role`, so the rule now lists `role` alone and fires on the same statements.

**Reports more.** `SNW-NETRULE-INGRESS-ANY` now fires on `ALTER NETWORK RULE r SET VALUE_LIST = ('0.0.0.0/0')` when the rule is an ingress rule or its `MODE` is unknown. It reads `ddl.network_rule.mode_in_effect`: `mode` is the rule's `MODE`, and `known_from` says where Lexega found it. The values are `written` (the statement writes it), `default` (a `CREATE` that writes none, which Snowflake makes `INGRESS`), `earlier_statement` (a `CREATE NETWORK RULE` earlier in the script) or `unknown`. So the rule also fires on `CREATE NETWORK RULE r TYPE = IPV4 VALUE_LIST = ('0.0.0.0/0')` with no `MODE`. After `CREATE NETWORK RULE r … MODE = EGRESS`, the `ALTER` raises nothing.

**Reports more.** `SNW-LISTING-PUBLISH` now fires on `ALTER LISTING l PUBLISH` and on `ALTER LISTING l AS '<manifest>' PUBLISH = TRUE`. `ddl.listing.actions` has the kinds `publish` and `unpublish`, and `ddl.listing.publish` is set by the `PUBLISH = TRUE` after `AS '<manifest>'`. Its message now says "PUBLISH, or PUBLISH = TRUE".

**Reports less.** `DBX-VACUUM-ZERO` and `DBX-VACUUM-LOWRET` no longer fire on a dry run, such as `VACUUM orders RETAIN 0 HOURS DRY RUN`, which lists the files a vacuum would delete and deletes none. The new fact `ddl.table_maintenance.vacuum.dry_run` is set by `DRY RUN`.

**Reports more.** `GRT-TO-USER` (low) now fires on a grant to a Databricks service principal, such as ``GRANT SELECT ON TABLE orders TO `3f2a9c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b` ``. Its message now says "a single user, login or service principal".

**Reports more.** `DIFF-JOIN-NARROW` now fires on a `LEFT SEMI JOIN` or `LEFT ANTI JOIN` changed to `JOIN`. A change event's `baseline_kind` is `semi` or `anti` for them. It used to be `inner`.

**Reports more.** `PROC-EXECAS-OWNER` and `PROC-EXECAS-CALLER` now fire on a procedure's `SQL SECURITY DEFINER` and `SQL SECURITY INVOKER`, on Databricks and MySQL. `ddl.procedure.runs_as` is `owner` or `caller` for them.

**Rights set by `ALTER`.** `ddl.function.runs_as` and `ddl.procedure.runs_as` now hold the rights an `ALTER` sets, such as PostgreSQL's `ALTER PROCEDURE p(int) SECURITY INVOKER`, MySQL's `ALTER PROCEDURE p SQL SECURITY DEFINER` and Snowflake's `ALTER PROCEDURE p() EXECUTE AS CALLER`. `PROC-EXECAS-CALLER` and `PROC-EXECAS-RESTRICT` now read `ddl.procedure.runs_as` in place of `ddl.procedure.body.execute_as_mode`, so they fire on these too; on a `CREATE` the two fields agree. The `ALTER` has the new action kind `set_characteristics`. PostgreSQL's `SET SCHEMA` and `[NO] DEPENDS ON EXTENSION` are the action kinds `set_schema` and `depends_on_extension`, and a procedure's `OWNER TO` is `owner_to`, with the owner in `ddl.new_owner`.

**Reports more.** `MYSQL-VIEW-DEFINER` and `MYSQL-VIEW-SQL-SECURITY-DEFINER` now fire on MySQL's `ALTER DEFINER = 'report_admin'@'%' SQL SECURITY DEFINER VIEW v AS …`, as on `CREATE VIEW`. `PG-VIEW-SECINV-OFF` now fires on PostgreSQL's `ALTER VIEW v SET (security_invoker = false)`. `ddl.view.security_invoker`, `security_barrier` and `check_option` now hold what an `ALTER VIEW … SET (…)` sets.

**New statement kind.** `alter_routine` is PostgreSQL's `ALTER ROUTINE`, which alters a function, a procedure or an aggregate. Its facts are in `ddl.function`, and `ddl.object_kind` is `routine`. `FUNC-EXECAS-OWNER`, `FUNC-EXECAS-CALLER` and `FUNC-OWNER-CHG` fire on it, and their messages say that `ALTER ROUTINE` can name a procedure.

**New kinds.** `create_materialized_view` and `drop_materialized_view` are `CREATE MATERIALIZED VIEW` and `DROP MATERIALIZED VIEW` in every dialect. They were `create_view` and `drop_view`. `VIEW-REPLACE`, `VIEW-DROP` and `VIEW-CASCADE-DROP` now list both kinds, so they fire on the same statements. Databricks' `LIST JAR`, `LIST FILE` and `LIST ARCHIVE` have the new kinds `dbx_list_jar`, `dbx_list_file` and `dbx_list_archive`, so `INFO-STAGE-LIST` no longer fires on them. Databricks' `CREATE BLOOMFILTER INDEX` is kind `create_index`, which `INFO-PG-IDX-NEW` reports.

**Changed.** On Databricks, `CREATE`, `ALTER` and `DROP DATABASE` have the kinds `create_schema`, `alter_schema` and `drop_schema`, so the schema rules fire on them and the `DB-*` rules don't. `ALTER DATABASE sales OWNER TO admins` raises `DBX-SCHEMA-OWNER-CHG`. `ALTER MATERIALIZED VIEW mv SET ROW FILTER f ON (region)`, `… ALTER COLUMN email SET MASK m` and `… ALTER COLUMN email DROP MASK` set `ddl.view.row_access_policy_added`, `masking_policy_added` and `masking_policy_removed`, so `VIEW-RAP-ADD`, `VIEW-MASK-ADD` and `VIEW-MASK-RMV` fire.

**Changed.** `DBX-SET-RETENTION-CHECK-OFF` lists `FALSE` alone in its `value_normalized` list. `value_normalized` is always upper case, so `false` and `False` never matched. It fires on the same statements.

**Reports more.** `DML-WRITE-UNBOUNDED` fires on a write whose `WHERE` Lexega can't read whole, such as `DELETE FROM orders WHERE coalesce(id, 1 +) = 5`, and on a `MERGE` whose `ON` it can't read whole. A rule tests the same thing with `query.where_unparsed`. An `UPDATE` whose `WHERE` Lexega can't read at all is now not parsed, so the rule no longer fires on it. On SQL Server, it no longer fires on a delete or update through a CTE that caps or filters its rows, such as `WITH t AS (SELECT TOP (10) * FROM orders ORDER BY placed_on) DELETE FROM t`, when a default schema is set.

**Reports less.** `SNW-WH-SUSPEND` and the other rules on a `SUSPEND`, `RESUME` or `REFRESH` of a warehouse, task or pipe no longer fire on an action Lexega doesn't read, such as `ALTER WAREHOUSE w FROBNICATE`. `PROC-NEW` no longer fires on a procedure with no body.

**Reports more.** `MYSQL-EVENT-BODY-CHANGED` fires on an `ALTER EVENT … DO` whose body Lexega can't parse, such as `ALTER EVENT purge DO UPDATE orders SET WHERE id = 1`.

**Reports less.** `DIFF-JOIN-ADD` and `DIFF-JOIN-RMV` no longer fire beside `DIFF-TVF-ADD` and `DIFF-TVF-RMV` when a change adds or removes a table function, such as `LATERAL FLATTEN(input => o.tags) f`. A table function is not a join.

**Reports more.** `SNW-NETRULE-CHG` fires on `ALTER NETWORK RULE r SET COMMENT = '…'`, as it did on `UNSET COMMENT`.

**Reports more.** With a catalog, `GRT-SYSROLE-EXP`, `GRT-ACCESS-EXP` and `GRT-ACCESS-EXP-HI` find a role whose name is quoted, such as `GRANT ROLE "ACCOUNT ADMINS" TO ROLE analyst`, by its exact name. A catalog from `catalog pull` marks each Snowflake role and user created quoted, and a hand-written one writes it as `{"name": "Data Eng", "case_sensitive": true}`.

**Filters in a CTE.** `query.has_where` and `query.has_tautology_where` count the `WHERE` of a CTE or derived table the query's rows come through unchanged: one read through an inner join, or on the kept side of an outer join, whose body only filters, selects or sorts rows. So `Q-SCAN-NOFILT` and `Q-AGG-NOFILT` no longer fire on `WITH completed AS (SELECT … FROM orders WHERE status = 'completed') SELECT … FROM completed`, and `DIFF-WHERE-RMV` no longer fires when a change moves the filter into such a CTE. A filter moved into a CTE on the outer side of a `LEFT JOIN`, or into one that aggregates, still raises `DIFF-WHERE-RMV`.

**Reports less.** `Q-AGG-HICARD` judges a `GROUP BY` key by the columns its value is made from, not by the name a CTE or subquery gives it, and its message names those columns. `WITH c AS (SELECT amount AS amount_key FROM sales) SELECT amount_key, COUNT(*) FROM c GROUP BY 1` no longer raises it. With `GROUP BY ALL`, a select item that applies a window function to an aggregate, such as `LAG(COUNT(*)) OVER (…)`, is no longer a key.

**Reports less.** `Q-SUBQ-REPEAT` compares each column together with its table, so `(SELECT COUNT(*) FROM payments x WHERE x.id = o.id)` and the same subquery over `p.id` are two subqueries when `o` is `orders` and `p` is `payments`.

**Reports more.** `Q-SUBQ-SCALAR` fires on a scalar subquery inside an aggregate or window function in the select list, such as `SUM(amount * (SELECT rate FROM fx WHERE ccy = 'EUR'))`. Such a subquery's `position` is `projection`, or `having` or `qualify` when only that clause uses the function. It used to be `other`.

**Reports less.** `Q-PRED-TAUTOLOGY` no longer fires on a Databricks widget, as in `WHERE o.region = ${region}`. A `${…}` with no value is a value Lexega doesn't know, as `:region` is.

**Messages.** The `DIFF-*` findings name a column, an alias and a `GROUP BY` or `ORDER BY` key as the SQL writes them, as in `GROUP BY column channel added.` A key or output column written as an expression is masked as the statement's preview masks it, as in `New column CASE WHEN password = '****' THEN 1 ELSE 0 END added to output.`

**New facts.** These facts are new for custom rules:
- `ddl.table.data_source`: the data source of `CREATE TABLE … USING`, such as `DELTA` or `org.apache.spark.sql.jdbc` on Databricks, or a PostgreSQL access method such as `heap`. `ddl.table.source_options` lists its `OPTIONS (…)`. `ddl.view.data_source` and `ddl.view.source_options` do the same for `CREATE TEMPORARY VIEW v USING CSV OPTIONS (path '…')`.
- `ddl.external_location.url`: the `text`, `scheme`, `host` and `path_depth` of `CREATE EXTERNAL LOCATION raw URL 's3://my-bucket/raw'`, so a rule can require a prefix.
- `query.function_calls[].site`: where a call is written, such as `where`, `join_on`, `merge_on` or `update_where`, named as a predicate's site is.
- `ddl.function.body`: for a Databricks SQL function such as `CREATE FUNCTION mask_ssn(ssn STRING) RETURN CASE … END`, its `arguments`, the expression it `returns`, every value it can return in `terminal_returns`, and whether each value is a parameter returned unchanged. A table function's `RETURN SELECT …` is checked as a query. No built-in rule reads these yet, because Lexega doesn't link a function to the mask or row filter that uses it.
- `column.table`: the table each column in a select list, a `WHERE`, a join condition or an aggregate comes from, as `query.references_column` already had it. A column of a dbt model names the model's relation, and a column of a CTE, a subquery or an expression names none. For example, `column.table.name.normalized: CUSTOMERS` under `query.scopes[].where_predicates[].null_effects`.
- `kind: any_dml` matches every query and write, and `kind: any_grant` every `GRANT`, `REVOKE` and `DENY`.
- `script_context.enclosing` names the pipe of `CREATE PIPE p AS COPY INTO raw.orders FROM @landing`, whose `COPY` every `COPY` rule now checks. A task's `WHEN` condition is an expression, as an alert's is.
- `ddl.view.action: definition` is an `ALTER VIEW open_orders AS SELECT …` in MySQL, SQL Server or Databricks, whose query is checked as `CREATE VIEW`'s is.
- `query.reads_table[].credential`: the credential a read names, as in ``SELECT * FROM delta.`s3://bucket/hr` WITH (CREDENTIAL my_cred)``.
- `ddl.table.not_null_dropped`, `columns_replaced` and `location_set`: `ALTER TABLE t ALTER COLUMN c DROP NOT NULL`, `REPLACE COLUMNS (…)` and `SET LOCATION '…'`. `ddl.stage.copy_options` lists a Databricks `COPY INTO … COPY_OPTIONS ('force' = 'true')`.
- `query.writes_table` lists the table of `CREATE TABLE t AS SELECT …` with the access kind `created`.
- A column `MASK` or a `WITH ROW FILTER` written in a Databricks `CREATE TABLE` sets `ddl.table.masking_policy_added` and `row_access_policy_added`, as an `ALTER TABLE` that attaches one does.
- `ddl.options.or_refresh` (`CREATE OR REFRESH STREAMING TABLE`, `MATERIALIZED VIEW` or `FLOW`) and `ddl.options.or_alter` (Snowflake `CREATE OR ALTER`, T-SQL `CREATE OR ALTER EXTERNAL DATA SOURCE`). `ddl.function.secure` and `ddl.procedure.secure` mark `CREATE SECURE FUNCTION` and `CREATE SECURE PROCEDURE`. `ddl.options.transient` is set by `CREATE TRANSIENT SCHEMA`.
- `ddl.function.language`: `python`, `javascript`, `sql` or `c`, as in PostgreSQL's `CREATE FUNCTION add_one(int) RETURNS int AS 'shop_math', 'add_one' LANGUAGE C`.
- `ddl.schema.data_retention_days`: the retention of `CREATE SCHEMA s WITH MANAGED ACCESS DATA_RETENTION_TIME_IN_DAYS = 0`. `ddl.database.properties` holds what `CREATE DATABASE d DATA_RETENTION_TIME_IN_DAYS = 0` sets.
- `privilege.table_variant` and `ddl.table.variant`: the kind of a Snowflake iceberg, hybrid or event table in a grant or a `DESCRIBE`, as in `GRANT SELECT ON ALL EVENT TABLES IN DATABASE d TO ROLE r`.
- `ddl.procedure.resources` and `ddl.function.resources`, with the `handler` and `packages` beside them: the staged files of `CREATE PROCEDURE p(n INT) RETURNS STRING LANGUAGE JAVA IMPORTS = ('@jars/app.jar') HANDLER = 'App.run'`. `ddl.resources` lists the files of `ADD JAR`, `ADD FILE` and `ADD ARCHIVE`.
- `ddl.cortex_search_service.actions[].scope`: `INDEXING` or `SERVING` in `ALTER CORTEX SEARCH SERVICE s SUSPEND INDEXING`.
- `ddl.mcp_server` and `ddl.external_mcp_server`: the tools a Snowflake `CREATE MCP SERVER` specification lists, such as a `SYSTEM_EXECUTE_SQL` tool, and an external server's URL.
- `policy.variant` of a session policy: its lifespans, secondary roles and agent scope, as in `ALTER SESSION POLICY p SET SESSION_MAX_LIFESPAN_MINS = 480`.
- `ddl.options.clone_source` and `ddl.options.at_or_before`: the source and point in time of a Snowflake `CLONE`, such as `CREATE TABLE t2 CLONE t AT (OFFSET => -3600)`, for a table, dynamic table, schema, database, task or stage.
- `ddl.options.copy_grants`: Snowflake's `CREATE OR REPLACE VIEW v COPY GRANTS AS SELECT …`, and `COPY GRANTS` on a table, materialized view, dynamic table, stream or external table. Nothing set it before.
- `ddl.schema.owner`: the owner in `CREATE SCHEMA etl AUTHORIZATION dbo`.
- `ddl.recipient.actions` and `ddl.provider.actions`: what an `ALTER RECIPIENT` or `ALTER PROVIDER` does, such as `OWNER TO`.
- `privilege.on_all` and `privilege.on_default`: Redshift's `GRANT ASSUMEROLE ON ALL` and `ON default`.
- `query.tables_used` and `query.reads_table` list the tables a policy's subquery reads, as in `CREATE ROW ACCESS POLICY p AS (cid NUMBER) RETURNS BOOLEAN -> EXISTS (SELECT 1 FROM map_t m WHERE m.id = cid)`.
- Scripting statements have their own kinds, such as `break`, `continue` and `assign`, where they were `opaque`. `DROP TEMPORARY VARIABLE v` is `drop_variable`, and MySQL's `DROP TEMPORARY TABLE t` is `drop_table` with `ddl.table.temporary`. Snowflake's snapshot and contact statements are `create_snapshot`, `alter_snapshot`, `drop_snapshot`, `create_contact`, `alter_contact` and `drop_contact`.

**Changed facts.** A rule on a field that changed stops with an error when it loads, or matches other statements:
- `ddl.table.or_replace` is gone. Read `ddl.options.or_replace`, which every `CREATE OR REPLACE` sets.
- `ddl.alter_changes` is gone. It was always empty. Read `ddl.table.actions` and the `ddl.table` flags, such as `column_dropped`.
- A rule on `binary_op.op: and` or `or` matches nothing. Match `logical_chain.op: and` (or `or`) and read the conditions from `logical_chain.operands`. `(a AND b) AND c` is one chain of three, `x BETWEEN 1 AND 10` is the chain of `x >= 1` and `x <= 10`, and MySQL's `||` is an `or` chain where it was `op: concat`.
- A COPY option's `value.normalized` is now `value_normalized`, as in every other setting.
- A Redshift grantee written with no keyword, such as `alice` in `GRANT SELECT ON t TO alice`, is `privilege.grantees[].kind: user`. It was `role`. A group is `group`, where it was an `other` kind.
- A grant or statement on a Snowflake secret, notebook or workspace has the kind `secret`, `notebook` or `workspace`, where it was `generic`. A grant `ON INTEGRATION` is `integration`, not `api_integration`. `GRANT USAGE ON TYPE mood TO app` is `pg_type`, as `DROP TYPE` is.
- A MySQL grant on one table, such as `GRANT SELECT ON shop.orders TO 'bob'@'%'`, has the kind `table`, where it was `generic`. A grant `ON shop.*` names the database `shop` as its target, not an object `*` in a schema `shop`.
- A Databricks select item that calls a generator, such as `SELECT id, explode(tags) AS tag FROM t`, is listed in `query.scopes[].joins` as a lateral join of `t`.
- A bitwise XOR written `^`, as in MySQL's `a ^ b`, is `bit_xor`, where it was `pow`. PostgreSQL's `a ^ b` is still `pow`, and its `a # b` is `bit_xor`.

## 3.1.0

**Added.** Thirteen new rules. The corpus now has 97 critical, 85 high, 288 medium, 194 low and 306 info rules.

*Critical*
- `DB-REPLACE` and `SCHEMA-REPLACE`: `CREATE OR REPLACE DATABASE` and `CREATE OR REPLACE SCHEMA`, which drop everything the old database or schema held.
- `TBL-SWAP`: `ALTER TABLE … SWAP WITH`.
- `GRT-UNMASK`: SQL Server's `GRANT UNMASK`, on the database, a schema, a table or its columns.
- `MSSQL-XP-REGISTRY-WRITE`: `xp_regwrite`, `xp_regdeletekey`, `xp_regdeletevalue`, the multi-string procedures and their `xp_instance_` forms.
- `MYSQL-GRT-SUPER`: `GRANT SUPER`.

*High*
- `MSSQL-XP-REGISTRY-READ`: `xp_regread`, `xp_regenumkeys`, `xp_regenumvalues` and their `xp_instance_` forms.
- `MSSQL-XP-FILESYSTEM`: `xp_dirtree`, `xp_fileexist` and `xp_subdirs`.
- `MSSQL-STARTUP-PROC`: `sp_procoption`, except when it sets the option to `off` or `false`.
- `MYSQL-GRT-FILE`: `GRANT FILE`.
- `MYSQL-LOAD-FILE`: a call of `LOAD_FILE()` anywhere in a statement.

*Medium*
- `MSSQL-DBMAIL-EGRESS`: `sp_send_dbmail` with `@query` or `@file_attachments`.
- `MYSQL-GRT-PROCESS`: `GRANT PROCESS`.

Each SQL Server rule catches its procedure however the name is qualified, quoted or capitalized.

**Changed.** `TBL-REPLACE`'s message now says that `CREATE OR REPLACE TABLE` drops every row the old table held. `DML-WRITE-UNBOUNDED`'s message now says that `id = id` leaves out only the rows where `id` is NULL.

**Catches more.**
- `DML-WRITE-UNBOUNDED` catches a `WHERE` made only of constants that is always true, such as `WHERE 1 + 1 = 2` or MySQL's `WHERE 1`.
- `DML-WRITE-UNBOUNDED` catches `LIMIT 18446744073709551615`, MySQL's way of writing "no limit".
- `DML-WRITE-UNBOUNDED` catches `WHERE id = id`, which matches every row that has an `id`. It also catches conditions that cover every value of a column, such as `WHERE x >= 5 OR x < 5`. It used to catch these only on a column the catalog marks `NOT NULL`. `WHERE x IS NOT NULL` still counts as a filter.
- `TBL-MASK-RMV` catches SQL Server's `ALTER COLUMN … DROP MASKED`.
- `GRT-TO-PUBLIC` and the other grant rules catch column-level grants, such as `GRANT SELECT (a, b) ON t TO PUBLIC`. Lexega used to read these grants only in part.

## 3.0.0

Levels are retuned, a cause is reported by one rule, and rule files can hold lists. A policy or exception that names a rule should be checked against the sections below; the rule reference lists every rule at its level.

**Levels are retuned.** 544 of the 927 rules that v2.0.0 also has change level. 209 leave the default `--min-severity high` view and 9 enter it. 205 move to `info`, and an info rule reports context, not findings. The rules now number 91 critical, 80 high, 286 medium, 194 low and 306 info. 77 messages are rewritten to say what the statement does, and the 54 that ended in "Positive … signal" drop that phrase.

**Removed.** `SNW-PWDPOL-EXPIRY-STALE`, `SNW-PWDPOL-LOCKOUT-WEAK` and `MSSQL-EXTMDL-RMT` matched the same statements as `SNW-PWDPOL-EXPIRY-LONG`, `SNW-PWDPOL-LOCKOUT-SHORT` and `MSSQL-EXTMDL-NEW`. Each remaining rule lists the removed id in `former_ids`, so a policy, an exception or a rule-file entry that names it still applies.

### Rule files

- A file can hold `lists:` next to `rules:`: named lists of `values` and `*` `patterns`. `in_list` and `not_in_list` test a string field against one, ignoring ASCII case. A file can define a list, or `extend` or `replace` a built-in one.
- Two lists are built in. `credential_dummies` holds `""`, `REPLACE_ME`, `CHANGEME`, `CHANGE_ME`, `PLACEHOLDER`, `TODO`, `DUMMY`, `XXX` and `TBD`. `credential_references` holds `${*}`, `{{*}}`, `$(*)`, `vault:*`, `arn:aws:secretsmanager:*` and `arn:aws:ssm:*`.
- `all_in_field` holds when every item of a list is also in another list field of the same element.

### One finding per cause

These rules no longer match what a more specific rule reports for the same cause. A policy that names one should also name the rule that covers it.

- **Dynamic SQL.** A call that is not a literal, fully quoted or bound raises one rule, at the statement that runs the SQL and never at the routine's `CREATE`:
  - `DYNSQL-CONCAT` for a concatenated or `FORMAT` argument;
  - `DYNSQL-PARAM-TEXT` (new) for a routine's parameter run as written;
  - for any other argument, `PROC-DYNSQL` in a procedure body and `UDF-DYNSQL` in a function body, else `DYNSQL-NO-PARAM` where the call can bind and `DYNSQL` where it cannot.

  `DYNSQL-QUOTE-MISMATCH`, `DYNSQL-LITERAL-QUOTER-IDENT` and `DYNSQL-CROSS-SERVER` also report at the call. `DYNSQL-PARAM-CLEAN` (info) reports a text built only from literals, quoted values and variables the script only ever sets to its own literals; the statements such a text holds are analyzed and reported where it runs.
- `DIFF-WHERE-RMV` is covered by `DIFF-WRITE-WHERE-RMV`; `DIFF-LIMIT-RMV` and `DIFF-QUALIFY-RMV` by their `-MULTI` rules.
- `Q-NONDET` by `Q-AGG-NONDET` and `Q-WIN-NONDET`; `Q-SUBQ-SCALAR` by `Q-SUBQ-CORR-SEL` for a correlated subquery.
- `Q-JOIN-DISTINCT-MASK` by `Q-JOIN-DISTINCT-MASK-CENH`; `Q-JOIN-TEMPORAL-CENH` by `Q-MULTI-TEMPORAL-CENH`.
- A window without `PARTITION BY` is reported by the first that applies of `Q-WIN-UNBOUNDED-CENH`, `Q-WIN-NOPART-CENH` and `Q-WIN-NOPART`.
- An aggregate with no effective `WHERE` is reported by the first that applies of `Q-AGG-EXPLODE-CENH`, `Q-AGG-NOFILT-CENH` and `Q-AGG-NOFILT`; `Q-TBL-UNBOUNDED-CENH` keeps the large unfiltered queries that aggregate nothing.
- `BQ-MODEL-EXPORT` by `BQ-MODEL-EXPORT-EXTSTORE` for a cloud storage URI.
- `DIFF-TBL-ADD` and `DIFF-TBL-RMV` no longer match table functions (`DIFF-TVF-ADD`, `DIFF-TVF-RMV`). `DB-DROP` no longer matches `DROP DATABASE ENCRYPTION KEY` (`MSSQL-DEK-DROP`). `DBX-EXTLOC-URL-CHG` no longer matches a rename (`DBX-EXTLOC-NAME-CHG`).

### New rules

**Critical**
- `TBL-OVERWRITE`: an `INSERT OVERWRITE` that names no partition replaces every row of its table.
- `DYNSQL-PARAM-TEXT`: a procedure or function runs one of its parameters, written alone, as SQL.
- `PG-LO-FILE-ACCESS`: a query calls `lo_export` or `lo_import`.
- `MYSQL-UDF-SONAME`: `CREATE FUNCTION … SONAME 'lib'`.
- `VIEW-RAP-RMV`, `VIEW-RAP-RMV-ALL`, `VIEW-MASK-RMV`, `VIEW-AGGPOL-RMV`: an `ALTER VIEW` or `ALTER MATERIALIZED VIEW` drops a row access policy or all of them, unsets a column's masking or projection policy, or unsets an aggregation or join policy.

**High**
- `SNW-USER-NETPOL-UNSET`: `ALTER USER … UNSET NETWORK_POLICY`.
- `MSSQL-DEK-DROP`: `DROP DATABASE ENCRYPTION KEY`.
- `RS-UNLOAD-CLASSIFIED`: a Redshift `UNLOAD` writes a classified column to S3. `SNW-EXPORT-CLASSIFIED` and `SNW-EXPORT-UNBOUNDED` stay `COPY INTO <location>` rules.

**Medium**
- `SCHEMA-DROP-RESTRICT`: a `DROP SCHEMA` that is refused while the schema holds any object. `SCHEMA-DROP` (critical) now matches only a drop that removes the schema's objects.
- `PG-RLS-ROLE-ALL-ROWS`: a PostgreSQL policy that is always true for the roles it names. `RAP-ALLOW-ALL` and `PG-RLS-WEAK-CHECK` (critical) match such a policy only when it names no role or `PUBLIC`.
- `Q-FLOW-TAINT-WRITE`: a write puts a tagged value into a column without that tag.
- `RS-UNLOAD-UNBOUNDED`: a Redshift `UNLOAD` whose query reads a table with no `WHERE`.
- `SNW-USER-KEY-SET`, `SNW-USER-ENABLE`: `ALTER USER` sets an RSA public key, or `DISABLED = FALSE`.
- `VIEW-SECURE-RMV`: an `ALTER VIEW` removes `SECURE`.
- `DIFF-TRIG-RMV`, `DIFF-TVF-ARG-CHG`, `DIFF-MODEL-BUILD-CHG`, `DIFF-WRITE-TARGET-CHG`: a change removes a trigger, changes a table function's arguments, changes how a dbt model is built, or makes a statement write another object.

**Low**
- `USER-PWD-SET`: `ALTER USER` or `ALTER ROLE` sets a password, whatever the value.
- `DBX-EXTLOC-NAME-CHG`: `ALTER EXTERNAL LOCATION … RENAME TO`.
- `DIFF-COL-RENAME`: a change renames an output column that keeps its value.

**Info**
- `VIEW-RAP-ADD`, `VIEW-MASK-ADD`, `DIFF-TVF-ADD`, `DIFF-TVF-RMV`, `DIFF-QUALIFY-CHG`.

`DIFF-NULL-EXPANSION`, `DIFF-LINEAGE-LOSS`, `DIFF-TAINT-PROPAGATION` and `DIFF-CONSTRAINT-RELAX` never matched in v2.0.0 and now fire, comparing each side's output columns by name.

### Changed rules

**Credentials.**
- The leak rules (`CRED-AWS-LEAK`, `CRED-PWD-LEAK`, `CRED-APIKEY-LEAK`, the BigQuery leak rules, `MSSQL-LINKEDSRV-LOGIN-CRED`, the T-SQL `*-INLINE-PASSWORD` rules) skip a value either built-in list matches.
- `CRED-DUMMY-VALUE` moves from info to medium, matches a dummy in any casing, and covers T-SQL key statements, BigQuery `OPTIONS`, storage credentials and `sp_addlinkedsrvlogin`.
- `CRED-PWD-LEAK`, `CRED-CONNSTR-LEAK`, `BQ-{EXPORT,LOAD,EXTTBL,MODEL}-PWD-LEAK` and `BQ-{EXPORT,LOAD,EXTTBL,MODEL}-CONNSTR-LEAK` read the password of a URL's user information. `MSSQL-OPENROWSET-INLINE-CRED` and `MSSQL-OPENDATASOURCE-INLINE-CRED` read a connection string's password entry. A URL whose user information holds no password no longer matches.
- `CRED-INLINE-AUTH` skips a role the cluster assumes (`iam_role`, `aws_iam_role`).

**Grants and policies.**
- `GRT-SYSROLE-EXP` matches a grant that gives an admin role to another role; `GRANT ROLE custom TO ROLE SYSADMIN` no longer matches.
- `GRT-TO-PUBLIC` matches a grant to Databricks' `account users`, and its message names no account.
- `GRT-ALL-PRIV` skips a grant on a function or procedure, and `PG-DEFAULT-PRIV-ALL` one on functions, routines or types.
- `PG-RLS-DROP` and `PG-RLS-CASCADE-DROP` are high.
- `SNW-AUTHPOL-MFA-OFF` matches a policy that allows password authentication without MFA.
- `SNW-AGGPOL-NOCONST`, `SNW-AGGPOL-NOCONST-CHG`, `SNW-JOINPOL-PERMISSIVE` and `SNW-PROJPOL-ENFORCE-OFF` match a body whose default result removes the constraint; a `CASE` that exempts one role and constrains the rest does not match.
- `PROC-EXECAS-OWNER` also matches a procedure that runs as its owner by the dialect's default, such as a Snowflake procedure created without `EXECUTE AS`.

**Tables and writes.**
- `DML-WRITE-UNBOUNDED` skips a write that a join, a row cap or the query it writes through bounds, and a write to a temporary table or a table variable.
- `TBL-DROP` and `TBL-TRUNCATE` skip a temporary table. `TBL-REPLACE` skips a temporary table and a Databricks `CREATE OR REFRESH` pipeline declaration. `SNW-TBL-RETENTION-ZERO` skips a transient table.
- `CAT-TBL-UNKNOWN` reports each missing table once per statement, the targets it writes included.

**Queries.**
- `Q-JOIN-LEFT-FILT` also matches a later join that drops the rows an outer join padded.
- `Q-AGG-EXPLODE-CENH` fires only where the catalog shows the join keys have no unique constraint.
- `Q-NULL-NOTIN` matches a `NOT IN` subquery that is one of several `AND`ed conditions.
- `Q-JOIN-FANOUT-CENH` no longer matches a semi or anti join. `Q-JOIN-DISTINCT-MASK`, its `-CENH` rule and `Q-JOIN-TEMPORAL-CENH` skip a query whose per-row calls are all built-ins.

**SQL Server, PostgreSQL and routines.**
- `MSSQL-SPCONFIG-XPCMDSHELL`, `MSSQL-SPCONFIG-OLE-AUTOMATION`, `MSSQL-SPCONFIG-ADHOC-QUERIES`, `MSSQL-SPCONFIG-XDB-CHAINING` and `MSSQL-SPCONFIG-CLR` match an `sp_configure` call that turns the option on, not one that displays it.
- `PG-COPY-TO` matches a `COPY … TO` a server file; `COPY … TO STDOUT` no longer matches, and `COPY … TO PROGRAM` is `PG-COPY-PROGRAM`.
- The procedure, function and `DYNSQL` rules match T-SQL `ALTER PROCEDURE` / `ALTER FUNCTION` and a T-SQL or MySQL trigger's body. `TRIG-NEW`, `PG-TRIG-OFF` and `INFO-PG-TRIG-ON` match T-SQL's trigger statements.
- `DYNSQL-CROSS-SERVER` also matches `OPENQUERY`, `OPENROWSET`, `dblink_send_query` and `dblink_open`.

**Diff.**
- `DIFF-PROJ-CHG` also covers the value a write puts in a column, and no longer fires on the columns after one that was inserted, removed or reordered.
- `DIFF-AGG-ARG-*` raise one finding per changed aggregate input. `VIEW-CHG` also matches `ALTER MATERIALIZED VIEW`. `TRIG-DROP` matches a `DROP TRIGGER` in `diff`.

**Messages.** The `DIFF-*` messages name the column, join, table or function they are about. `CAT-TBL-UNKNOWN` names the table as written and where it was looked for, and `CAT-COL-UNKNOWN` and `CAT-COL-AMBIGUOUS` name the column. The messages of `Q-NULL-NEQ`, `Q-PROP-CONTRA`, `Q-SUBQ-CORR-SEL`, `Q-SUBQ-SCALAR`, `Q-FLOW-DROP-REF`, `Q-FLOW-RENAME-REF` and `Q-FLOW-COL-DROP` are reworded.

## 2.0.0

First published version.
