/*
  GitHub Copilot Security - 03 Performance Permissions
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  What it grants to the disabled login GHCP_Diagnostics (never to the groups):
    Server   CONNECT ANY DATABASE            enter databases; gives no rights inside them
             VIEW ANY DEFINITION             see tables, indexes and procedure code, not data
             VIEW SERVER STATE               live sessions, waits, plans. SQL Server 2022 has a
                                             narrower permission, but sp_Blitz checks for this
                                             one by name and stops without it.
    DBAdmin  SELECT on the whole DBAdmin database, through the role CopilotPerformanceReviewer.
             This is the only database where Copilot can read tables.
             EXECUTE on each diagnostic tool in SETTINGS that is installed
    msdb     SELECT on four backup and page-error history tables. sp_Blitz and sp_BlitzFirst
             read them without checking first, and return errors if they cannot. Agent job
             tables are not included, because job steps can contain passwords. sp_Blitz skips
             the checks that need them.

  How the tools are kept safe
    They run as GHCP_Diagnostics, so a tool cannot do anything that login cannot do. Options
    that save output to a table, change settings or call an AI service are refused by
    SQL Server. There are three ways a procedure could get around that, so each installed
    tool is checked for them and is NOT granted if one is found:
      - it uses EXECUTE AS to run as someone else
      - it is signed with a certificate or key
      - it writes to a permanent table in DBAdmin (ownership chaining would allow the write)
    If a write is expected and acceptable, set AllowWrites = 1 for that tool.

  sp_ineachdb runs any command it is given in many databases. It runs as GHCP_Diagnostics, so
  the command can still only do what that login can do. An installed copy that was changed
  to EXECUTE AS OWNER is not granted. sp_Blitz also uses it internally.

  Not granted: reading application tables, any INSERT/UPDATE/DELETE, any DDL, SHOWPLAN.

  The DBAdmin user is named GHCP_Diagnostics_User on purpose. If a user shared the login's
  name, SSMS could switch to the database user and lose the server permissions.

  Rerun after installing or upgrading a tool. Taking a tool off the list does not revoke it.

  Requires: scripts 01 and 02 run live; dbo.WhoIsActiveCapture already created.
  Default : @WhatIf = 1 (preview, no changes). Safe to rerun.
*/
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
USE [DBAdmin];
GO
SET NOCOUNT ON;
SET XACT_ABORT ON;

---------------------------------------------------------------------------------------
-- SETTINGS
---------------------------------------------------------------------------------------
DECLARE @WhatIf bit = 1;          -- 0 = apply the changes
DECLARE @Tools TABLE (ToolName sysname NOT NULL PRIMARY KEY, AllowWrites bit NOT NULL);
INSERT @Tools (ToolName, AllowWrites) VALUES
    (N'sp_Blitz', 0),        (N'sp_BlitzLock', 0),     (N'sp_BlitzIndex', 0),
    (N'sp_BlitzFirst', 0),   (N'sp_BlitzCache', 0),    (N'sp_BlitzAnalysis', 0),
    (N'sp_WhoIsActive', 0),  (N'sp_QuickieCache', 0),  (N'sp_QuickieStore', 0),
    (N'sp_HealthParser', 0), (N'usp_IndexAnalysis', 0), (N'sp_ineachdb', 0),
    (N'usp_FindTimeoutStatementsNQueryStore', 0),
    (N'usp_TippingPointAnalysis', 0),
    (N'usp_ParameterSniffingDiagnostic', 0);
    -- sp_CompareQueryVariants is left out on purpose. It runs the queries it is given, several
    -- times each, and its author says never to run it on production. It also could not read the
    -- application tables those queries need. See the README.
    -- To add a tool, list it here and in @Tools in script 06.
---------------------------------------------------------------------------------------

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'03_GitHubCopilot_Performance_Permissions.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @LoginId int, @LoginSid varbinary(85), @ExistingUser sysname;
DECLARE @SQL nvarchar(max), @Step nvarchar(200), @Perm nvarchar(128);
DECLARE @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
DECLARE @Tool sysname, @AllowWrites bit, @ToolId int, @WrittenTables nvarchar(max), @MsdbUser sysname, @MsdbDone int;
DECLARE @Log TABLE
(
    LogID int IDENTITY(1,1) PRIMARY KEY,
    EventTimeUTC datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
    StepName nvarchar(200) NOT NULL,
    TargetPrincipal nvarchar(256) NULL,
    PermissionName nvarchar(128) NULL,
    Status nvarchar(20) NOT NULL,
    Details nvarchar(max) NULL,
    ErrorNumber int NULL,
    TransactionOutcome nvarchar(20) NOT NULL
);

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
SELECT @LoginId = principal_id, @LoginSid = sid FROM sys.server_principals
WHERE name = N'GHCP_Diagnostics' AND type = 'S' AND is_disabled = 1;
IF @LoginId IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] The disabled login GHCP_Diagnostics is missing. Run script 02 live first.', 16, 1);
    RETURN;
END;
IF OBJECT_ID(N'dbo.WhoIsActiveCapture', N'U') IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] dbo.WhoIsActiveCapture is missing. Create it before the Copilot deployment.', 16, 1);
    RETURN;
END;
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

---------------------------------------------------------------------------------------
-- 1. Server permissions
---------------------------------------------------------------------------------------
DECLARE @Required TABLE (PermissionName nvarchar(128) PRIMARY KEY);
INSERT @Required VALUES (N'CONNECT ANY DATABASE'), (N'VIEW ANY DEFINITION'), (N'VIEW SERVER STATE');

SET @Step = N'Server permission';
DECLARE PermCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR SELECT PermissionName FROM @Required;
OPEN PermCursor;
FETCH NEXT FROM PermCursor INTO @Perm;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY
        IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE class = 100
                   AND grantee_principal_id = @LoginId AND permission_name = @Perm AND state = 'D')
            THROW 51300, N'An explicit DENY exists for this permission. Review it before granting.', 1;
        IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE class = 100
                   AND grantee_principal_id = @LoginId AND permission_name = @Perm AND state IN ('G','W'))
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'GHCP_Diagnostics', @Perm, N'EXISTS', N'Already granted.', N'NONE');
        ELSE IF @WhatIf = 1
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'GHCP_Diagnostics', @Perm, N'WOULD_ADD', N'Would grant.', N'NONE');
        ELSE
        BEGIN
            SET @SQL = N'GRANT ' + @Perm + N' TO [GHCP_Diagnostics];';  -- names come only from the list above
            EXEC master.sys.sp_executesql @SQL;
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'GHCP_Diagnostics', @Perm, N'ADDED', N'Granted.', N'COMMITTED');
        END;
    END TRY
    BEGIN CATCH
        SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
        VALUES (@Step, N'GHCP_Diagnostics', @Perm, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
    END CATCH;
    FETCH NEXT FROM PermCursor INTO @Perm;
END;
CLOSE PermCursor; DEALLOCATE PermCursor;

-- Report anything extra on the login. It is not removed, because this package did not add it.
INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
SELECT N'Unexpected server permission', N'GHCP_Diagnostics', p.permission_name, N'WARNING',
       N'Not granted by this package. Review it.', N'NONE'
FROM sys.server_permissions p
WHERE p.grantee_principal_id = @LoginId AND p.state IN ('G','W')
  AND p.permission_name NOT IN (N'CONNECT SQL', N'VIEW SERVER PERFORMANCE STATE')  -- the second is part of VIEW SERVER STATE
  -- permission_name has a fixed collation that can differ from the database's
  AND p.permission_name COLLATE DATABASE_DEFAULT NOT IN (SELECT PermissionName FROM @Required);

---------------------------------------------------------------------------------------
-- 2. DBAdmin: role, user, membership and SELECT on the capture table
---------------------------------------------------------------------------------------
BEGIN TRY
    SET @Step = N'DBAdmin role, user and SELECT';
    SELECT @ExistingUser = name FROM sys.database_principals WHERE sid = @LoginSid;
    IF @ExistingUser IS NOT NULL AND @ExistingUser <> N'GHCP_Diagnostics_User'
        THROW 51301, N'GHCP_Diagnostics is already mapped to a different DBAdmin user. Review it first.', 1;
    IF @ExistingUser IS NULL AND EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'GHCP_Diagnostics_User')
        THROW 51302, N'DBAdmin has a GHCP_Diagnostics_User that belongs to another login. Fix the orphaned user first.', 1;
    IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'CopilotPerformanceReviewer' AND type <> 'R')
        THROW 51303, N'CopilotPerformanceReviewer exists but is not a database role.', 1;

    IF @ExistingUser IS NOT NULL
       AND EXISTS (SELECT 1 FROM sys.database_role_members
                   WHERE role_principal_id = DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer')
                     AND member_principal_id = DATABASE_PRINCIPAL_ID(N'GHCP_Diagnostics_User'))
       AND EXISTS (SELECT 1 FROM sys.database_permissions
                   WHERE class = 0 AND state IN ('G','W') AND permission_name COLLATE DATABASE_DEFAULT = N'SELECT'
                     AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer'))
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'EXISTS', N'Role, user, membership and SELECT are in place.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'WOULD_ADD', N'Would add whichever of role, user, membership and SELECT are missing.', N'NONE');
    ELSE
    BEGIN
        BEGIN TRANSACTION;
        IF DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer') IS NULL
            EXEC (N'CREATE ROLE [CopilotPerformanceReviewer] AUTHORIZATION [dbo];');
        IF @ExistingUser IS NULL
            EXEC (N'CREATE USER [GHCP_Diagnostics_User] FOR LOGIN [GHCP_Diagnostics] WITH DEFAULT_SCHEMA = [dbo];');
        EXEC (N'ALTER ROLE [CopilotPerformanceReviewer] ADD MEMBER [GHCP_Diagnostics_User];');
        EXEC (N'GRANT SELECT ON DATABASE::[DBAdmin] TO [CopilotPerformanceReviewer];');
        COMMIT TRANSACTION;
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'ADDED', N'Role, user, membership and SELECT are in place.', N'COMMITTED');
    END;
END TRY
BEGIN CATCH
    SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
    VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
END CATCH;

---------------------------------------------------------------------------------------
-- 3. Diagnostic tools in DBAdmin. One failing tool does not stop the others.
---------------------------------------------------------------------------------------
SET @Step = N'Diagnostic tool';
DECLARE ToolCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR SELECT ToolName, AllowWrites FROM @Tools ORDER BY ToolName;
OPEN ToolCursor;
FETCH NEXT FROM ToolCursor INTO @Tool, @AllowWrites;
WHILE @@FETCH_STATUS = 0
BEGIN
    SELECT @ToolId = OBJECT_ID(N'dbo.' + QUOTENAME(@Tool), N'P'), @WrittenTables = NULL;
    BEGIN TRY
        IF @ToolId IS NULL
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, @Tool, N'EXECUTE', N'SKIPPED', N'Not installed in DBAdmin.', N'NONE');
        ELSE
        BEGIN
            IF EXISTS (SELECT 1 FROM sys.sql_modules WHERE object_id = @ToolId AND execute_as_principal_id IS NOT NULL)
                THROW 51310, N'Not granted: this procedure uses EXECUTE AS, so it could do more than the Copilot login.', 1;
            IF EXISTS (SELECT 1 FROM sys.crypt_properties WHERE class = 1 AND major_id = @ToolId)
                THROW 51311, N'Not granted: this procedure is signed, so it could do more than the Copilot login.', 1;

            -- Permanent DBAdmin tables the procedure writes to directly (not through dynamic SQL)
            BEGIN TRY
                SELECT @WrittenTables = STUFF((SELECT DISTINCT N', ' + SCHEMA_NAME(o.schema_id) + N'.' + o.name
                    FROM sys.dm_sql_referenced_entities(N'dbo.' + QUOTENAME(@Tool), N'OBJECT') r
                    JOIN sys.objects o ON o.object_id = r.referenced_id AND o.type = 'U'
                    WHERE r.is_updated = 1 AND r.referenced_database_name IS NULL
                    FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');
            END TRY
            BEGIN CATCH
                -- That view raises an error when a reference cannot be resolved. Use the older one.
                SELECT @WrittenTables = STUFF((SELECT DISTINCT N', ' + SCHEMA_NAME(o.schema_id) + N'.' + o.name
                    FROM sys.sql_dependencies d
                    JOIN sys.objects o ON o.object_id = d.referenced_major_id AND o.type = 'U'
                    WHERE d.object_id = @ToolId AND d.class IN (0, 1) AND d.is_updated = 1
                    FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');
            END CATCH;
            IF @WrittenTables IS NOT NULL AND @AllowWrites = 0
            BEGIN
                SET @ErrorText = LEFT(N'Not granted: this procedure writes to ' + @WrittenTables
                               + N'. If that is acceptable, set AllowWrites = 1 for it.', 2000);
                THROW 51312, @ErrorText, 1;
            END;

            IF EXISTS (SELECT 1 FROM sys.database_permissions
                       WHERE class = 1 AND major_id = @ToolId AND permission_name = N'EXECUTE' AND state IN ('G','W')
                         AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer'))
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'EXECUTE', N'EXISTS', N'Already granted.', N'NONE');
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'EXECUTE', N'WOULD_ADD', N'Checks passed. Would grant.', N'NONE');
            ELSE
            BEGIN
                SET @SQL = N'GRANT EXECUTE ON OBJECT::dbo.' + QUOTENAME(@Tool) + N' TO [CopilotPerformanceReviewer];';
                EXEC sys.sp_executesql @SQL;
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'EXECUTE', N'ADDED', N'Checks passed. Granted.', N'COMMITTED');
            END;
            IF @WrittenTables IS NOT NULL
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'EXECUTE', N'WARNING', N'Allowed to write to: ' + @WrittenTables, N'NONE');
            IF @Tool = N'sp_Blitz' AND OBJECT_ID(N'dbo.sp_ineachdb', N'P') IS NULL
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'WARNING', N'Current versions of sp_Blitz need dbo.sp_ineachdb, which is not installed.', N'NONE');
            IF @Tool = N'sp_BlitzAnalysis'
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Tool, N'WARNING', N'It reads saved sp_BlitzFirst results. Run script 08 to save the findings. The other data it can use is not available.', N'NONE');
        END;
    END TRY
    BEGIN CATCH
        SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
        VALUES (@Step, @Tool, N'EXECUTE', N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
    END CATCH;
    FETCH NEXT FROM ToolCursor INTO @Tool, @AllowWrites;
END;
CLOSE ToolCursor; DEALLOCATE ToolCursor;

---------------------------------------------------------------------------------------
-- 4. Backup and page-error history in msdb
---------------------------------------------------------------------------------------
BEGIN TRY
    SET @Step = N'msdb history tables';
    EXEC msdb.sys.sp_executesql N'
        SELECT @u = name FROM sys.database_principals WHERE sid = @s;
        SELECT @n = COUNT(*) FROM sys.database_permissions p
        WHERE p.class = 1 AND p.minor_id = 0 AND p.permission_name = N''SELECT'' AND p.state IN (''G'',''W'')
          AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N''GHCP_Diagnostics_User'')
          AND p.major_id IN (OBJECT_ID(N''dbo.backupset''), OBJECT_ID(N''dbo.backupmediafamily''),
                             OBJECT_ID(N''dbo.restorehistory''), OBJECT_ID(N''dbo.suspect_pages''));',
        N'@s varbinary(85), @u sysname OUTPUT, @n int OUTPUT', @s = @LoginSid, @u = @MsdbUser OUTPUT, @n = @MsdbDone OUTPUT;
    IF @MsdbUser IS NOT NULL AND @MsdbUser <> N'GHCP_Diagnostics_User'
        THROW 51320, N'GHCP_Diagnostics is already mapped to a different msdb user. Review it first.', 1;

    IF @MsdbUser IS NOT NULL AND @MsdbDone = 4
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'GHCP_Diagnostics_User', N'SELECT', N'EXISTS', N'Already granted.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'GHCP_Diagnostics_User', N'SELECT', N'WOULD_ADD', N'Would create the msdb user if missing and grant SELECT on backupset, backupmediafamily, restorehistory and suspect_pages.', N'NONE');
    ELSE
    BEGIN
        BEGIN TRANSACTION;
        IF @MsdbUser IS NULL
            EXEC msdb.sys.sp_executesql N'CREATE USER [GHCP_Diagnostics_User] FOR LOGIN [GHCP_Diagnostics];';
        EXEC msdb.sys.sp_executesql N'
            GRANT SELECT ON OBJECT::dbo.backupset         TO [GHCP_Diagnostics_User];
            GRANT SELECT ON OBJECT::dbo.backupmediafamily TO [GHCP_Diagnostics_User];
            GRANT SELECT ON OBJECT::dbo.restorehistory    TO [GHCP_Diagnostics_User];
            GRANT SELECT ON OBJECT::dbo.suspect_pages     TO [GHCP_Diagnostics_User];';
        COMMIT TRANSACTION;
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'GHCP_Diagnostics_User', N'SELECT', N'ADDED', N'Granted on backupset, backupmediafamily, restorehistory and suspect_pages.', N'COMMITTED');
    END;
END TRY
BEGIN CATCH
    SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
    VALUES (@Step, N'GHCP_Diagnostics_User', N'SELECT', N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
END CATCH;

---------------------------------------------------------------------------------------
-- 5. Report and audit
---------------------------------------------------------------------------------------
SELECT StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber FROM @Log ORDER BY LogID;
IF @WhatIf = 0
    INSERT dbo.GitHubCopilotDeploymentAudit
        (ExecutionID, EventTimeUTC, ServerName, DatabaseName, ExecutedBy, ScriptName, ScriptVersion,
         StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
    SELECT @ExecutionID, EventTimeUTC, CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')), N'DBAdmin',
           ORIGINAL_LOGIN(), @ScriptName, @Version, StepName, TargetPrincipal, PermissionName,
           Status, Details, ErrorNumber, TransactionOutcome
    FROM @Log ORDER BY LogID;
SELECT @FailedCount = COUNT(*) FROM @Log WHERE Status = N'FAILED';
IF @FailedCount > 0
BEGIN
    DECLARE @FailText nvarchar(max) = N'';     -- the reasons, so the Messages tab is enough on its own
    SELECT @FailText = @FailText + N'[FAILED] ' + StepName + N' | ' + ISNULL(TargetPrincipal, N'') + N' | '
                     + ISNULL(N'Msg ' + CONVERT(nvarchar(10), ErrorNumber) + N': ', N'') + ISNULL(Details, N'') + NCHAR(13) + NCHAR(10)
    FROM @Log WHERE Status = N'FAILED' ORDER BY LogID;
    PRINT @FailText;
    RAISERROR(N'[FAILED] %d item(s) failed. Review the results, fix the cause and rerun.', 16, 1, @FailedCount);
END
ELSE
    RAISERROR(N'[SUCCESS] Script 03 finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
