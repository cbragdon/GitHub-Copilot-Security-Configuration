/*
  Find why Copilot has more access than it should
  Status: PROOF OF CONCEPT troubleshooting. Non-production only.

  Use it when script 06 reports FAIL for "Database access". For each database it shows which
  permission gives the access, and who holds it. It reads permissions and object names only.
  It reads no table data and changes nothing.

  Run as sysadmin. Results:
    1. Summary: one row per permission that reaches Copilot, with who holds it and where it applies.
    2. History tables: whether the "writable" count comes from temporal history tables.
    3. Linked servers that sign everyone in with one stored account.

  Result 1 lists what is granted. Script 05 denies most of it to Copilot's user, and the grants
  stay in the list because they still apply to everyone else. Script 06 shows what Copilot can
  really do.

  Result 2: SQL Server can report history tables as writable, but it blocks direct changes to
  them while versioning is on. Script 06 leaves them out of its writable count.
*/
USE [DBAdmin];
GO
SET NOCOUNT ON;
IF ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) <> 1
BEGIN
    RAISERROR(N'[BLOCKED] Run this as sysadmin, so it can see every permission.', 16, 1);
    RETURN;
END;
DECLARE @Sid varbinary(85) = SUSER_SID(N'GHCP_Diagnostics');
IF @Sid IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] The GHCP_Diagnostics login does not exist here.', 16, 1);
    RETURN;
END;

IF OBJECT_ID(N'tempdb..#Grants') IS NOT NULL DROP TABLE #Grants;
IF OBJECT_ID(N'tempdb..#History') IS NOT NULL DROP TABLE #History;
CREATE TABLE #Grants (DatabaseName sysname NOT NULL, HeldBy sysname NOT NULL, PermissionName nvarchar(128) NOT NULL,
                      AppliesTo nvarchar(300) NOT NULL, Items int NOT NULL, Example nvarchar(520) NULL);
CREATE TABLE #History (DatabaseName sysname NOT NULL, HistoryTables int NOT NULL, ShownAsWritable int NULL, OtherTablesShownAsWritable int NULL);

DECLARE @Db sysname, @Proc nvarchar(300), @Err nvarchar(2048);
DECLARE DbCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR
    SELECT name FROM sys.databases
    WHERE state = 0 AND HAS_DBACCESS(name) = 1 AND name NOT IN (N'master', N'model', N'msdb', N'tempdb', N'DBAdmin')
    ORDER BY name;
OPEN DbCursor;
FETCH NEXT FROM DbCursor INTO @Db;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @Proc = QUOTENAME(@Db) + N'.sys.sp_executesql';
    BEGIN TRY
        EXEC @Proc N'
;WITH Who AS       -- the Copilot user, public, and every role the user belongs to
(
    SELECT principal_id FROM sys.database_principals WHERE sid = @s OR name = N''public''
    UNION ALL
    SELECT rm.role_principal_id FROM sys.database_role_members rm JOIN Who w ON w.principal_id = rm.member_principal_id
)
INSERT #Grants (DatabaseName, HeldBy, PermissionName, AppliesTo, Items, Example)
SELECT DB_NAME(), USER_NAME(dp.grantee_principal_id), dp.permission_name,
       CASE dp.class WHEN 0 THEN N''The whole database'' WHEN 3 THEN N''Schema '' + SCHEMA_NAME(dp.major_id)
                     ELSE CASE o.type WHEN ''U'' THEN N''Tables'' WHEN ''V'' THEN N''Views'' ELSE N''Procedures'' END END,
       COUNT(*), MIN(CASE WHEN dp.class = 1 THEN SCHEMA_NAME(o.schema_id) + N''.'' + o.name END)
FROM sys.database_permissions dp
LEFT JOIN sys.objects o ON dp.class = 1 AND o.object_id = dp.major_id
WHERE dp.state IN (''G'', ''W'') AND dp.grantee_principal_id IN (SELECT principal_id FROM Who)
  AND dp.permission_name IN (N''SELECT'', N''INSERT'', N''UPDATE'', N''DELETE'', N''EXECUTE'', N''CONTROL'', N''ALTER'',
                             N''CREATE TABLE'', N''CREATE PROCEDURE'', N''TAKE OWNERSHIP'')
  AND (dp.class IN (0, 3) OR (dp.class = 1 AND o.is_ms_shipped = 0 AND o.type IN (''U'', ''V'', ''P'', ''PC'')))
GROUP BY dp.grantee_principal_id, dp.permission_name,
       CASE dp.class WHEN 0 THEN N''The whole database'' WHEN 3 THEN N''Schema '' + SCHEMA_NAME(dp.major_id)
                     ELSE CASE o.type WHEN ''U'' THEN N''Tables'' WHEN ''V'' THEN N''Views'' ELSE N''Procedures'' END END;

INSERT #Grants (DatabaseName, HeldBy, PermissionName, AppliesTo, Items)
SELECT DB_NAME(), r.name, N''Role membership'', N''The Copilot user is a member of this role'', 1
FROM sys.database_role_members rm
JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals u ON u.principal_id = rm.member_principal_id
WHERE u.sid = @s;', N'@s varbinary(85)', @s = @Sid;

        EXEC @Proc N'
IF EXISTS (SELECT 1 FROM sys.tables WHERE temporal_type = 1)
    INSERT #History (DatabaseName, HistoryTables) SELECT DB_NAME(), COUNT(*) FROM sys.tables WHERE temporal_type = 1;';
    END TRY
    BEGIN CATCH
        SET @Err = ERROR_MESSAGE();
        RAISERROR(N'[WARNING] %s could not be checked: %s', 10, 1, @Db, @Err) WITH NOWAIT;
    END CATCH;
    FETCH NEXT FROM DbCursor INTO @Db;
END;
CLOSE DbCursor; DEALLOCATE DbCursor;

-- Ask SQL Server the same question script 06 asks, separately for history tables and all others
DECLARE @H int, @O int;
DECLARE @Names TABLE (DatabaseName sysname);
INSERT @Names SELECT DatabaseName FROM #History;
DECLARE HCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR SELECT DatabaseName FROM @Names;
OPEN HCursor;
FETCH NEXT FROM HCursor INTO @Db;
WHILE @@FETCH_STATUS = 0
BEGIN
    SELECT @H = NULL, @O = NULL, @Proc = QUOTENAME(@Db) + N'.sys.sp_executesql';
    BEGIN TRY
        EXECUTE AS USER = N'GHCP_Diagnostics';
        EXEC @Proc N'
SELECT @h = ISNULL(SUM(CASE WHEN x.IsHistory = 1 THEN x.W END), 0), @o = ISNULL(SUM(CASE WHEN x.IsHistory = 0 THEN x.W END), 0)
FROM (SELECT CASE WHEN t.temporal_type = 1 THEN 1 ELSE 0 END AS IsHistory,
             CASE WHEN 1 IN (HAS_PERMS_BY_NAME(n.FullName, ''OBJECT'', ''INSERT''), HAS_PERMS_BY_NAME(n.FullName, ''OBJECT'', ''UPDATE''),
                             HAS_PERMS_BY_NAME(n.FullName, ''OBJECT'', ''DELETE'')) THEN 1 ELSE 0 END AS W
      FROM sys.tables t
      CROSS APPLY (SELECT QUOTENAME(SCHEMA_NAME(t.schema_id)) + N''.'' + QUOTENAME(t.name) AS FullName) n
      WHERE t.is_ms_shipped = 0) x;', N'@h int OUTPUT, @o int OUTPUT', @h = @H OUTPUT, @o = @O OUTPUT;
        REVERT;
    END TRY
    BEGIN CATCH
        SET @Err = ERROR_MESSAGE();
        IF SUSER_SNAME() = N'GHCP_Diagnostics' REVERT;
        RAISERROR(N'[WARNING] History tables in %s could not be checked: %s', 10, 1, @Db, @Err) WITH NOWAIT;
    END CATCH;
    UPDATE #History SET ShownAsWritable = @H, OtherTablesShownAsWritable = @O WHERE DatabaseName = @Db;
    FETCH NEXT FROM HCursor INTO @Db;
END;
CLOSE HCursor; DEALLOCATE HCursor;

SELECT N'1. Permissions' AS Result, DatabaseName, HeldBy, PermissionName, AppliesTo, Items, Example
FROM #Grants ORDER BY DatabaseName, HeldBy, PermissionName, AppliesTo;
SELECT N'2. History tables' AS Result, DatabaseName, HistoryTables, ShownAsWritable, OtherTablesShownAsWritable FROM #History ORDER BY DatabaseName;
SELECT N'3. Linked servers' AS Result, s.name AS LinkedServer, l.remote_name AS StoredAccount, s.is_rpc_out_enabled AS CanRunProcedures, s.is_data_access_enabled AS CanQuery
FROM sys.linked_logins l JOIN sys.servers s ON s.server_id = l.server_id
WHERE s.is_linked = 1 AND l.local_principal_id = 0 AND l.uses_self_credential = 0 AND l.remote_name IS NOT NULL;
DROP TABLE #Grants; DROP TABLE #History;
GO
