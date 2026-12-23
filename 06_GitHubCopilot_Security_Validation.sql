/*
  GitHub Copilot Security - 06 Security Validation
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  What it does
    Switches to the DBAdmin user GHCP_Diagnostics, the same way SSMS does, and tests what it can
    really do, including rights it inherits from public. It also checks that DBAdmin is trusted
    safely (script 02A). It grants, revokes and creates nothing.

  Results
    PASS     as designed
    FAIL     do not use Copilot on this instance until it is fixed
    WARNING  needs a decision, such as a database with no constitution
    INFO     for reference, including every group that can use Copilot here

  It cannot prove how SSMS behaves. Do the client tests in README.md as well.

  @RunCaptureTest = 1 also runs each installed capture once, which saves rows and applies retention.
  @WriteAudit = 1 records the results in dbo.GitHubCopilotDeploymentAudit.

  Requires: scripts 01-05 and 02A run live; sysadmin or CONTROL SERVER.
*/
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
USE [DBAdmin];
GO
SET NOCOUNT ON;
SET XACT_ABORT ON;

DECLARE @RunCaptureTest bit = 0;
DECLARE @WriteAudit bit = 0;

DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'06_GitHubCopilot_Security_Validation.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @CopilotUserId int, @SameNameUser int;
DECLARE @Risks TABLE (PrincipalName nvarchar(256) NOT NULL, Reason nvarchar(400) NOT NULL);
DECLARE @LoginId int, @StatePerm nvarchar(128) = N'VIEW SERVER STATE', @Db sysname, @Proc nvarchar(300), @SQL nvarchar(max);
DECLARE @SessionsBefore int, @SessionsAfter int, @Reads int, @Writes int, @Runs int, @DbRights int, @OpenSchemas int, @OpenColumns int, @NoDeny int;
DECLARE @Started datetime, @Saved int, @ErrorText nvarchar(2048), @FailedCount int;
DECLARE @Checks TABLE
(
    CheckID int IDENTITY(1,1) PRIMARY KEY,
    Area nvarchar(60) NOT NULL,
    CheckName nvarchar(200) NOT NULL,
    Result nvarchar(20) NOT NULL,
    Details nvarchar(1000) NULL
);
DECLARE @Dbs TABLE (DatabaseName sysname PRIMARY KEY, IsSystem bit NOT NULL);

IF DB_NAME() <> N'DBAdmin' OR OBJECT_ID(N'dbo.GitHubCopilotDeploymentAudit', N'U') IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] DBAdmin or its audit table is missing. Run script 01 live first.', 16, 1);
    RETURN;
END;
IF ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER'), 0) <> 1
BEGIN
    RAISERROR(N'[BLOCKED] This script needs sysadmin or CONTROL SERVER.', 16, 1);
    RETURN;
END;
SELECT @LoginId = principal_id FROM sys.server_principals WHERE name = N'GHCP_Diagnostics';
IF @LoginId IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] GHCP_Diagnostics does not exist. Run scripts 02-05 first.', 16, 1);
    RETURN;
END;
SELECT @CopilotUserId = u.principal_id FROM sys.database_principals u JOIN sys.server_principals l ON l.sid = u.sid
WHERE u.name = N'GHCP_Diagnostics' AND l.principal_id = @LoginId;
IF @CopilotUserId IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] The GHCP_Diagnostics user is missing from DBAdmin. Run script 02 live first.', 16, 1);
    RETURN;
END;
-- The diagnostic tools script 03 grants. Keep the two lists the same.
DECLARE @Tools TABLE (ToolName sysname PRIMARY KEY);
INSERT @Tools VALUES (N'sp_Blitz'), (N'sp_BlitzLock'), (N'sp_BlitzIndex'), (N'sp_BlitzFirst'), (N'sp_BlitzCache'),
    (N'sp_BlitzAnalysis'), (N'sp_WhoIsActive'), (N'sp_QuickieCache'), (N'sp_QuickieStore'), (N'sp_HealthParser'),
    (N'usp_IndexAnalysis'), (N'sp_ineachdb'), (N'usp_FindTimeoutStatementsNQueryStore'), (N'usp_TippingPointAnalysis'), (N'usp_ParameterSniffingDiagnostic');

---------------------------------------------------------------------------------------
-- 1. The login itself
---------------------------------------------------------------------------------------
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Login', N'Nobody can sign in with it',
       CASE WHEN type = 'S' AND is_disabled = 1 THEN N'PASS' ELSE N'FAIL' END,
       N'GHCP_Diagnostics must be a disabled SQL login.'
FROM sys.server_principals WHERE principal_id = @LoginId;
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Login', N'Belongs to no server role',
       CASE WHEN EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = @LoginId)
            THEN N'FAIL' ELSE N'PASS' END, NULL;
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Login', N'Extra server permission', N'FAIL', permission_name + N' was not granted by this package.'
FROM sys.server_permissions
WHERE grantee_principal_id = @LoginId AND state IN ('G','W')
  AND permission_name NOT IN (N'CONNECT SQL', N'CONNECT ANY DATABASE', N'VIEW ANY DEFINITION',
                              N'VIEW SERVER PERFORMANCE STATE', @StatePerm);

-- A linked server that signs everyone in with one stored account can be used by any login,
-- including this one, and gives it that account's rights on the other server.
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Linked server', s.name, N'WARNING',
       N'All logins connect to it with one stored account, so Copilot could reach that server with that account''s rights. Restrict the mapping or block GHCP_Diagnostics.'
FROM sys.linked_logins l JOIN sys.servers s ON s.server_id = l.server_id
WHERE s.is_linked = 1 AND l.local_principal_id = 0 AND l.uses_self_credential = 0 AND l.remote_name IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM sys.linked_logins x WHERE x.server_id = l.server_id AND x.local_principal_id = @LoginId);

-- Groups that can use Copilot on this instance
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Groups', p.name,
       CASE WHEN p.type IN ('G','X') AND dp.state IN ('G','W') THEN N'INFO' ELSE N'WARNING' END,
       CASE WHEN dp.state = 'D' THEN N'Explicitly denied.'
            WHEN p.type NOT IN ('G','X') THEN N'Has access but is not a group.'
            ELSE N'Can use Copilot on this instance.' END
FROM sys.database_permissions dp
JOIN sys.database_principals p ON p.principal_id = dp.grantee_principal_id
WHERE dp.class = 4 AND dp.major_id = @CopilotUserId AND dp.permission_name = N'IMPERSONATE';
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Old permission', p.name, N'WARNING', N'Still has IMPERSONATE on the login from the earlier design. It is not needed. Rerun script 02 for this group.'
FROM sys.server_permissions sp
JOIN sys.server_principals p ON p.principal_id = sp.grantee_principal_id
WHERE sp.class = 101 AND sp.major_id = @LoginId AND sp.permission_name = N'IMPERSONATE' AND sp.state IN ('G','W');
IF NOT EXISTS (SELECT 1 FROM @Checks WHERE Area = N'Groups')
    INSERT @Checks VALUES (N'Groups', N'At least one group', N'WARNING', N'No group can use Copilot on this instance.');

---------------------------------------------------------------------------------------
-- 1b. DBAdmin trust (script 02A)
---------------------------------------------------------------------------------------
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'DBAdmin trust', N'TRUSTWORTHY is on', CASE WHEN is_trustworthy_on = 1 THEN N'PASS' ELSE N'FAIL' END,
       CASE WHEN is_trustworthy_on = 1 THEN N'Needed for server-wide access. Security must approve it before production.'
            ELSE N'Copilot has no server-wide access. Rerun script 02A. A restore or attach turns this off.' END
FROM sys.databases WHERE name = N'DBAdmin';
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'DBAdmin trust', N'Owner is the limited login',
       CASE WHEN l.name = N'DBAdmin_Owner' AND l.type = 'S' AND l.is_disabled = 1
                 AND NOT EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = l.principal_id)
                 AND NOT EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantee_principal_id = l.principal_id AND state IN ('G','W')
                                 AND permission_name NOT IN (N'CONNECT SQL', N'AUTHENTICATE SERVER')) THEN N'PASS' ELSE N'FAIL' END,
       N'Owner: ' + ISNULL(l.name, N'unknown') + N'. It must be DBAdmin_Owner: disabled, in no server role, with only AUTHENTICATE SERVER.'
FROM sys.databases d LEFT JOIN sys.server_principals l ON l.sid = d.owner_sid
WHERE d.name = N'DBAdmin';

-- Powerful rights in DBAdmin held by anyone except a sysadmin. Script 02A has the same check. Keep the two the same.
;WITH PowerRoles AS
(
    SELECT principal_id, CONVERT(nvarchar(256), name) AS Via FROM sys.database_principals
    WHERE type = 'R' AND name IN (N'db_owner', N'db_securityadmin', N'db_accessadmin', N'db_ddladmin')
    UNION ALL
    SELECT rm.member_principal_id, pr.Via
    FROM sys.database_role_members rm
    JOIN PowerRoles pr ON pr.principal_id = rm.role_principal_id
    JOIN sys.database_principals m ON m.principal_id = rm.member_principal_id AND m.type = 'R'
)
INSERT @Risks (PrincipalName, Reason)
SELECT x.PrincipalName, x.Reason
FROM
(
    SELECT p.name AS PrincipalName, p.sid, N'is a member of ' + pr.Via AS Reason
    FROM sys.database_role_members rm
    JOIN PowerRoles pr ON pr.principal_id = rm.role_principal_id
    JOIN sys.database_principals p ON p.principal_id = rm.member_principal_id
    WHERE p.type <> 'R' AND p.name <> N'dbo'
    UNION
    SELECT g.name, g.sid, N'has ' + dp.permission_name COLLATE DATABASE_DEFAULT
           + CASE dp.class WHEN 4 THEN N' on ' + ISNULL(USER_NAME(dp.major_id), N'a user or role') ELSE N' on the database' END
    FROM sys.database_permissions dp
    JOIN sys.database_principals g ON g.principal_id = dp.grantee_principal_id
    WHERE dp.state IN ('G','W') AND g.name <> N'dbo'
      AND ((dp.class = 0 AND dp.permission_name IN (N'CONTROL', N'ALTER', N'TAKE OWNERSHIP', N'ALTER ANY USER', N'CREATE USER',
                N'ALTER ANY ROLE', N'ALTER ANY APPLICATION ROLE', N'ALTER ANY ASSEMBLY', N'CREATE ASSEMBLY'))
           OR (dp.class = 4 AND dp.permission_name IN (N'CONTROL', N'ALTER', N'IMPERSONATE', N'TAKE OWNERSHIP')
               -- approved groups are meant to have this one
               AND NOT (dp.permission_name = N'IMPERSONATE' AND dp.state = 'G' AND g.type IN ('G','X')
                        AND dp.major_id = DATABASE_PRINCIPAL_ID(N'GHCP_Diagnostics'))))
) x
-- A sysadmin already has these rights, so nothing is gained
WHERE CASE WHEN SUSER_SNAME(x.sid) IS NULL THEN 0 ELSE ISNULL(IS_SRVROLEMEMBER('sysadmin', SUSER_SNAME(x.sid)), 0) END = 0;
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'DBAdmin trust', LEFT(N'Powerful rights: ' + PrincipalName, 200), N'FAIL', PrincipalName + N' ' + Reason + N'. With TRUSTWORTHY on, this could lead to sysadmin rights.'
FROM @Risks;
IF NOT EXISTS (SELECT 1 FROM @Risks)
    INSERT @Checks VALUES (N'DBAdmin trust', N'Only sysadmins have powerful rights', N'PASS', NULL);

---------------------------------------------------------------------------------------
-- 2. Constitution coverage
---------------------------------------------------------------------------------------
INSERT @Dbs
SELECT name, CASE WHEN database_id <= 4 THEN 1 ELSE 0 END FROM sys.databases
WHERE source_database_id IS NULL AND state = 0 AND HAS_DBACCESS(name) = 1;
INSERT @Checks (Area, CheckName, Result, Details)
SELECT N'Constitution', name, N'WARNING', N'Offline, restoring or not readable here, so it could not be checked.'
FROM sys.databases
WHERE source_database_id IS NULL AND (state <> 0 OR ISNULL(HAS_DBACCESS(name), 0) = 0);
DECLARE @Constitution nvarchar(max);
DECLARE CoverCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR SELECT DatabaseName FROM @Dbs ORDER BY DatabaseName;
OPEN CoverCursor;
FETCH NEXT FROM CoverCursor INTO @Db;
WHILE @@FETCH_STATUS = 0
BEGIN
    SELECT @Constitution = NULL, @SameNameUser = NULL;
    SET @Proc = QUOTENAME(@Db) + N'.sys.sp_executesql';
    BEGIN TRY
        EXEC @Proc N'SELECT @v = CONVERT(nvarchar(max), value) FROM sys.extended_properties
                     WHERE class = 0 AND name = N''CONSTITUTION.md'';
                     SET @u = DATABASE_PRINCIPAL_ID(N''GHCP_Diagnostics'');',
             N'@v nvarchar(max) OUTPUT, @u int OUTPUT', @v = @Constitution OUTPUT, @u = @SameNameUser OUTPUT;
        IF @Db <> N'DBAdmin' AND @SameNameUser IS NOT NULL
            INSERT @Checks VALUES (N'Constitution', @Db, N'WARNING', N'Has a user named GHCP_Diagnostics, so Copilot may be able to run here. This package creates that user only in DBAdmin.');
        INSERT @Checks (Area, CheckName, Result, Details)
        VALUES (N'Constitution', @Db,
            CASE WHEN @Constitution LIKE N'%agentExecuteAsUser: GHCP[_]Diagnostics%' THEN N'PASS'
                 -- Read-only databases cannot be covered, and tempdb is rebuilt at restart
                 WHEN @Db = N'tempdb' OR CONVERT(nvarchar(30), DATABASEPROPERTYEX(@Db, 'Updateability')) = N'READ_ONLY' THEN N'WARNING'
                 ELSE N'FAIL' END,
            CASE WHEN @Constitution IS NULL THEN N'Not covered. Copilot runs with the user''s own permissions here. Rerun script 05.'
                 WHEN @Constitution LIKE N'%agentExecuteAsUser: GHCP[_]Diagnostics%'
                      THEN CASE WHEN @Db = N'DBAdmin' THEN N'Covered. Copilot works here.' ELSE N'Covered. Copilot is blocked here.' END
                 ELSE N'Has a constitution that does not use GHCP_Diagnostics.' END);
    END TRY
    BEGIN CATCH
        SET @ErrorText = LEFT(ERROR_MESSAGE(), 900);
        INSERT @Checks VALUES (N'Constitution', @Db, N'WARNING', N'Could not be checked: ' + @ErrorText);
    END CATCH;
    FETCH NEXT FROM CoverCursor INTO @Db;
END;
CLOSE CoverCursor; DEALLOCATE CoverCursor;

---------------------------------------------------------------------------------------
-- 3. Effective permissions, tested as the DBAdmin user GHCP_Diagnostics
---------------------------------------------------------------------------------------
SELECT @SessionsBefore = COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1;
SET @Started = GETDATE();
BEGIN TRY
    EXECUTE AS USER = N'GHCP_Diagnostics';      -- what SSMS does

    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'Server: allowed', v.P, CASE WHEN HAS_PERMS_BY_NAME(NULL, NULL, v.P) = 1 THEN N'PASS' ELSE N'FAIL' END, NULL
    FROM (VALUES (N'CONNECT ANY DATABASE'), (N'VIEW ANY DEFINITION'), (@StatePerm)) v(P);
    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'Server: blocked', v.P, CASE WHEN ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, v.P), 0) = 1 THEN N'FAIL' ELSE N'PASS' END, NULL
    FROM (VALUES (N'CONTROL SERVER'), (N'ALTER SERVER STATE'), (N'ALTER ANY LOGIN'), (N'ALTER ANY DATABASE'),
                 (N'ALTER ANY CONNECTION'), (N'ALTER SETTINGS'), (N'ALTER TRACE'),
                 (N'IMPERSONATE ANY LOGIN'), (N'SELECT ALL USER SECURABLES')) v(P);

    SELECT @SessionsAfter = COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1;
    INSERT @Checks (Area, CheckName, Result, Details)
    VALUES (N'Server: allowed', N'Sees other sessions',
            CASE WHEN @SessionsAfter > 1 THEN N'PASS' WHEN @SessionsBefore <= 1 THEN N'WARNING' ELSE N'FAIL' END,
            CASE WHEN @SessionsBefore <= 1 THEN N'Only one user session was connected, so this proves nothing. Rerun with a second session open.' END);

    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'DBAdmin: allowed', v.O + N' ' + v.P,
           CASE WHEN HAS_PERMS_BY_NAME(v.O, 'OBJECT', v.P) = 1 THEN N'PASS' ELSE N'FAIL' END, NULL
    FROM (VALUES (N'dbo.usp_GHCP_CaptureWhoIsActive', N'EXECUTE'), (N'dbo.WhoIsActiveCapture', N'SELECT')) v(O, P);
    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'DBAdmin: allowed', N'Read all tables', CASE WHEN HAS_PERMS_BY_NAME(N'DBAdmin', 'DATABASE', 'SELECT') = 1 THEN N'PASS' ELSE N'FAIL' END, NULL;
    IF OBJECT_ID(N'dbo.usp_GHCP_CaptureBlitzFirst', N'P') IS NULL
        INSERT @Checks VALUES (N'BlitzFirst capture', N'Installed', N'INFO', N'Optional script 08 has not been run here.');
    ELSE
        INSERT @Checks (Area, CheckName, Result, Details)
        SELECT N'BlitzFirst capture', v.O + N' ' + v.P,
               CASE WHEN ISNULL(HAS_PERMS_BY_NAME(v.O, 'OBJECT', v.P), 0) = v.Expected THEN N'PASS' ELSE N'FAIL' END,
               CASE v.Expected WHEN 1 THEN N'Should be allowed.' ELSE N'Should be blocked.' END
        FROM (SELECT N'dbo.usp_GHCP_CaptureBlitzFirst', N'EXECUTE', 1
              UNION ALL
              SELECT t.O, p.P, p.Expected
              FROM (VALUES (N'dbo.BlitzFirst'), (N'dbo.BlitzFirst_WaitStats'), (N'dbo.BlitzFirst_FileStats'),
                           (N'dbo.BlitzFirst_PerfmonStats')) t(O)
              CROSS JOIN (VALUES (N'SELECT', 1), (N'INSERT', 0), (N'UPDATE', 0), (N'DELETE', 0)) p(P, Expected)) v(O, P, Expected);
    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'Tool', ToolName,
           CASE WHEN OBJECT_ID(N'dbo.' + QUOTENAME(ToolName), N'P') IS NULL THEN N'INFO'
                WHEN HAS_PERMS_BY_NAME(N'dbo.' + QUOTENAME(ToolName), 'OBJECT', 'EXECUTE') = 1 THEN N'PASS'
                ELSE N'WARNING' END,
           CASE WHEN OBJECT_ID(N'dbo.' + QUOTENAME(ToolName), N'P') IS NULL THEN N'Not installed on this instance.'
                WHEN HAS_PERMS_BY_NAME(N'dbo.' + QUOTENAME(ToolName), 'OBJECT', 'EXECUTE') = 1 THEN N'Copilot can run it.'
                ELSE N'Installed, but Copilot cannot run it. See the script 03 results.' END
    FROM @Tools;
    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'DBAdmin: blocked', v.P, CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'DBAdmin', 'DATABASE', v.P), 0) = 1 THEN N'FAIL' ELSE N'PASS' END,
           N'Needed by the tools'' AI options, which would send query text to an outside service.'
    FROM (VALUES (N'EXECUTE ANY EXTERNAL ENDPOINT')) v(P);
    INSERT @Checks (Area, CheckName, Result, Details)
    SELECT N'DBAdmin: blocked', v.O + N' ' + v.P,
           CASE WHEN ISNULL(HAS_PERMS_BY_NAME(v.O, 'OBJECT', v.P), 0) = 1 THEN N'FAIL' ELSE N'PASS' END, NULL
    FROM (VALUES (N'dbo.WhoIsActiveCapture', N'INSERT'), (N'dbo.WhoIsActiveCapture', N'UPDATE'),
                 (N'dbo.WhoIsActiveCapture', N'DELETE'), (N'dbo.WhoIsActiveCapture', N'ALTER'),
                 (N'dbo.GitHubCopilotDeploymentAudit', N'INSERT'), (N'dbo.GitHubCopilotDeploymentAudit', N'UPDATE'),
                 (N'dbo.GitHubCopilotDeploymentAudit', N'DELETE')) v(O, P)
    WHERE OBJECT_ID(v.O) IS NOT NULL;

    -- The approved tools as one string, so the check below does not need its own copy of the list
    DECLARE @KnownTools nvarchar(max) = N'|';
    SELECT @KnownTools = @KnownTools + ToolName + N'|' FROM @Tools;

    -- Every user database: anything the login can read, change or run, whatever the source
    DECLARE DbCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR
        SELECT DatabaseName FROM @Dbs WHERE IsSystem = 0 ORDER BY DatabaseName;
    OPEN DbCursor;
    FETCH NEXT FROM DbCursor INTO @Db;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SELECT @Reads = NULL, @Writes = NULL, @Runs = NULL, @DbRights = NULL, @OpenSchemas = NULL, @OpenColumns = NULL, @NoDeny = NULL;
        SET @Proc = QUOTENAME(@Db) + N'.sys.sp_executesql';
        BEGIN TRY
            EXEC @Proc N'
SELECT @r = ISNULL(SUM(CASE WHEN o.type IN (''U'',''V'',''IF'',''TF'',''FT'') AND DB_NAME() <> N''DBAdmin'' THEN HAS_PERMS_BY_NAME(n.Full_Name, ''OBJECT'', ''SELECT'') END), 0),
       -- History tables are left out: SQL Server blocks direct changes to them whatever the permissions say
       @w = ISNULL(SUM(CASE WHEN o.type IN (''U'',''V'') AND ISNULL(t.temporal_type, 0) <> 1 AND 1 IN (HAS_PERMS_BY_NAME(n.Full_Name, ''OBJECT'', ''INSERT''),
                    HAS_PERMS_BY_NAME(n.Full_Name, ''OBJECT'', ''UPDATE''), HAS_PERMS_BY_NAME(n.Full_Name, ''OBJECT'', ''DELETE'')) THEN 1 END), 0),
       @x = ISNULL(SUM(CASE WHEN o.type IN (''P'',''PC'',''FN'',''FS'') THEN HAS_PERMS_BY_NAME(n.Full_Name, ''OBJECT'', ''EXECUTE'') END), 0)
FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
LEFT JOIN sys.tables t ON t.object_id = o.object_id
CROSS APPLY (SELECT QUOTENAME(s.name) + N''.'' + QUOTENAME(o.name) AS Full_Name) n
WHERE o.is_ms_shipped = 0 AND o.type IN (''U'',''V'',''IF'',''TF'',''FT'',''P'',''PC'',''FN'',''FS'')
  AND NOT (DB_NAME() = N''DBAdmin'' AND s.name = N''dbo'' AND CHARINDEX(N''|'' + o.name + N''|'', @known) > 0)
  AND NOT (DB_NAME() = N''DBAdmin'' AND s.name = N''dbo'' AND o.name IN (N''WhoIsActiveCapture'', N''usp_GHCP_CaptureWhoIsActive'',
           N''usp_GHCP_CaptureBlitzFirst'', N''BlitzFirst'', N''BlitzFirst_WaitStats'', N''BlitzFirst_FileStats'', N''BlitzFirst_PerfmonStats''));
SELECT @d = COUNT(*) FROM (VALUES (N''CONTROL''),(N''ALTER''),(N''CREATE TABLE''),(N''CREATE PROCEDURE''),
       (N''SELECT''),(N''INSERT''),(N''UPDATE''),(N''DELETE''),(N''EXECUTE'')) v(P)
WHERE HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()), ''DATABASE'', v.P) = 1
  AND NOT (DB_NAME() = N''DBAdmin'' AND v.P = N''SELECT'')
  -- Elsewhere these five are denied schema by schema, so they are tested on the schemas below
  AND (DB_NAME() = N''DBAdmin'' OR v.P NOT IN (N''SELECT'', N''INSERT'', N''UPDATE'', N''DELETE'', N''EXECUTE''));
IF DB_NAME() <> N''DBAdmin''
BEGIN
    -- Schemas where any of the five is still allowed, or where script 05 has not added all five denies
    SELECT @os = COUNT(CASE WHEN 1 IN (HAS_PERMS_BY_NAME(QUOTENAME(s.name), ''SCHEMA'', ''SELECT''), HAS_PERMS_BY_NAME(QUOTENAME(s.name), ''SCHEMA'', ''INSERT''),
                    HAS_PERMS_BY_NAME(QUOTENAME(s.name), ''SCHEMA'', ''UPDATE''), HAS_PERMS_BY_NAME(QUOTENAME(s.name), ''SCHEMA'', ''DELETE''),
                    HAS_PERMS_BY_NAME(QUOTENAME(s.name), ''SCHEMA'', ''EXECUTE'')) THEN 1 END),
           @nd = COUNT(CASE WHEN d.Denies < 5 THEN 1 END)
    FROM sys.schemas s
    CROSS APPLY (SELECT COUNT(*) AS Denies FROM sys.database_permissions p
                 WHERE p.class = 3 AND p.major_id = s.schema_id AND p.state = ''D''
                   AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N''GHCP_Diagnostics_User'')
                   AND p.permission_name IN (N''SELECT'', N''INSERT'', N''UPDATE'', N''DELETE'', N''EXECUTE'')) d
    WHERE s.name NOT IN (N''sys'', N''INFORMATION_SCHEMA'')
      AND (s.schema_id < 16384 OR EXISTS (SELECT 1 FROM sys.objects o WHERE o.schema_id = s.schema_id));
    -- Columns granted one by one, because a column grant can override a deny
    SELECT @oc = COUNT(*)
    FROM (SELECT DISTINCT p.major_id, p.minor_id, p.permission_name FROM sys.database_permissions p
          WHERE p.class = 1 AND p.minor_id > 0 AND p.state IN (''G'',''W'') AND p.permission_name IN (N''SELECT'', N''UPDATE'')) p
    JOIN sys.objects o ON o.object_id = p.major_id AND o.is_ms_shipped = 0
    JOIN sys.columns c ON c.object_id = p.major_id AND c.column_id = p.minor_id
    WHERE HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + N''.'' + QUOTENAME(o.name), ''OBJECT'', p.permission_name, QUOTENAME(c.name), ''COLUMN'') = 1;
END
ELSE SELECT @os = 0, @oc = 0, @nd = 0;',
                N'@known nvarchar(max), @r int OUTPUT, @w int OUTPUT, @x int OUTPUT, @d int OUTPUT, @os int OUTPUT, @oc int OUTPUT, @nd int OUTPUT', @known = @KnownTools,
                @r = @Reads OUTPUT, @w = @Writes OUTPUT, @x = @Runs OUTPUT, @d = @DbRights OUTPUT,
                @os = @OpenSchemas OUTPUT, @oc = @OpenColumns OUTPUT, @nd = @NoDeny OUTPUT;
            INSERT @Checks (Area, CheckName, Result, Details)
            VALUES (N'Database access', @Db,
                CASE WHEN @DbRights > 0 OR @Writes > 0 OR @Reads > 0 OR @OpenSchemas > 0 OR @OpenColumns > 0
                          OR (@Runs > 0 AND @Db <> N'DBAdmin') THEN N'FAIL'
                     WHEN @Runs > 0 THEN N'WARNING' ELSE N'PASS' END,
                CASE WHEN @DbRights = 0 AND @Reads = 0 AND @Writes = 0 AND @Runs = 0 AND @OpenSchemas = 0 AND @OpenColumns = 0
                     THEN N'No access to user objects beyond this package.'
                     ELSE N'Readable: ' + CONVERT(nvarchar(10), @Reads) + N', writable: ' + CONVERT(nvarchar(10), @Writes)
                        + N', executable: ' + CONVERT(nvarchar(10), @Runs) + N', database-wide rights: ' + CONVERT(nvarchar(10), @DbRights)
                        + N', schemas still open: ' + CONVERT(nvarchar(10), @OpenSchemas) + N', columns still open: ' + CONVERT(nvarchar(10), @OpenColumns)
                        + N'. Usually caused by grants to public.' + CASE WHEN @Db = N'DBAdmin' THEN N'' ELSE N' Rerun script 05 to add the denies. To see the source, run troubleshooting\Find_Unexpected_Access.sql.' END END);
            IF @Db <> N'DBAdmin'
                INSERT @Checks (Area, CheckName, Result, Details)
                VALUES (N'Deny rules', @Db, CASE WHEN @NoDeny = 0 THEN N'PASS' ELSE N'WARNING' END,
                        CASE WHEN @NoDeny = 0 THEN N'Copilot is denied on every application schema.'
                             ELSE CONVERT(nvarchar(10), @NoDeny) + N' schema(s) do not have the denies. Rerun script 05. Read-only databases cannot have them.' END);
        END TRY
        BEGIN CATCH
            SET @ErrorText = LEFT(ERROR_MESSAGE(), 900);
            INSERT @Checks VALUES (N'Database access', @Db, N'FAIL', N'Could not be checked, so access is unknown: ' + @ErrorText);
        END CATCH;
        BEGIN TRY   -- a real read, because usp_IndexAnalysis and sp_BlitzIndex depend on it
            EXEC @Proc N'SELECT @n = COUNT(*) FROM (SELECT TOP (1) 1 AS x FROM sys.sql_expression_dependencies) q;', N'@n int OUTPUT', @n = @Reads OUTPUT;
            INSERT @Checks VALUES (N'Index tools', @Db, N'PASS', N'Can read sys.sql_expression_dependencies.');
        END TRY
        BEGIN CATCH
            INSERT @Checks VALUES (N'Index tools', @Db, N'WARNING', N'Cannot read sys.sql_expression_dependencies, so some index checks are skipped. Rerun script 05.');
        END CATCH;
        FETCH NEXT FROM DbCursor INTO @Db;
    END;
    CLOSE DbCursor; DEALLOCATE DbCursor;

    IF @RunCaptureTest = 1
        EXEC dbo.usp_GHCP_CaptureWhoIsActive;
    IF @RunCaptureTest = 1 AND OBJECT_ID(N'dbo.usp_GHCP_CaptureBlitzFirst', N'P') IS NOT NULL
        EXEC dbo.usp_GHCP_CaptureBlitzFirst;
    REVERT;

    IF @RunCaptureTest = 1
    BEGIN
        SELECT @Saved = COUNT(*) FROM dbo.WhoIsActiveCapture WHERE collection_time >= DATEADD(SECOND, -1, @Started);
        INSERT @Checks (Area, CheckName, Result, Details)
        VALUES (N'Capture', N'Runs and saves rows', CASE WHEN @Saved > 0 THEN N'PASS' ELSE N'WARNING' END,
                CASE WHEN @Saved > 0 THEN CONVERT(nvarchar(10), @Saved) + N' row(s) saved.'
                     ELSE N'It ran, but nothing was active to save. Rerun while a query is running.' END);
        IF OBJECT_ID(N'dbo.BlitzFirst', N'U') IS NOT NULL
        BEGIN
            SET @Saved = 0;
            EXEC sys.sp_executesql N'SELECT @n = COUNT(*) FROM dbo.BlitzFirst WHERE CheckDate >= DATEADD(SECOND, -1, TODATETIMEOFFSET(@s, DATENAME(TZOFFSET, SYSDATETIMEOFFSET())));',
                 N'@s datetime, @n int OUTPUT', @s = @Started, @n = @Saved OUTPUT;
            INSERT @Checks (Area, CheckName, Result, Details)
            VALUES (N'BlitzFirst capture', N'Runs and saves rows', CASE WHEN @Saved > 0 THEN N'PASS' ELSE N'FAIL' END,
                    CONVERT(nvarchar(10), @Saved) + N' finding(s) saved.');
        END;
    END
    ELSE
        INSERT @Checks VALUES (N'Capture', N'Runs and saves rows', N'INFO', N'Not tested. Set @RunCaptureTest = 1.');
END TRY
BEGIN CATCH
    SET @ErrorText = LEFT(ERROR_MESSAGE(), 900);
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    WHILE SUSER_SNAME() = N'GHCP_Diagnostics' REVERT;   -- always return to the deployer's identity
    INSERT @Checks VALUES (N'Validation', N'Tests completed', N'FAIL', @ErrorText);
END CATCH;

---------------------------------------------------------------------------------------
-- 4. Report
---------------------------------------------------------------------------------------
SELECT Area, CheckName, Result, Details FROM @Checks
ORDER BY CASE Result WHEN N'FAIL' THEN 1 WHEN N'WARNING' THEN 2 WHEN N'INFO' THEN 3 ELSE 4 END, CheckID;
IF @WriteAudit = 1
    INSERT dbo.GitHubCopilotDeploymentAudit
        (ExecutionID, ServerName, DatabaseName, ExecutedBy, ScriptName, ScriptVersion,
         StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
    SELECT @ExecutionID, CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')), N'DBAdmin', ORIGINAL_LOGIN(),
           @ScriptName, @Version, LEFT(Area + N': ' + CheckName, 200), N'GHCP_Diagnostics', NULL,
           Result, Details, NULL, N'NONE'
    FROM @Checks ORDER BY CheckID;
SELECT @FailedCount = COUNT(*) FROM @Checks WHERE Result = N'FAIL';
IF @FailedCount > 0
    RAISERROR(N'[FAILED] %d check(s) failed. Do not use Copilot on this instance until they are fixed.', 16, 1, @FailedCount);
ELSE
    RAISERROR(N'[VALIDATED] No failures. Review the warnings and complete the SSMS tests in README.md.', 0, 1) WITH NOWAIT;
GO
