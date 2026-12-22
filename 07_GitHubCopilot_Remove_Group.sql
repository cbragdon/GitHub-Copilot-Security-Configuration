/*
  GitHub Copilot Security - 07 Remove Group
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  RUN THIS WHEN A REQUEST IS SUBMITTED TO REMOVE A GROUP.

  What it does for each group listed below
    1. Always removes IMPERSONATE on GHCP_Diagnostics, both on the DBAdmin user and on the login
       (from the earlier design). This ends the group's Copilot access.
    2. Drops the DBAdmin user only if it has nothing beyond what script 02 provides.
    3. Drops the login only if the user is gone and the login has nothing else either.
  If the group has any other permission, role, ownership or database user, its login and user
  stay. The results say what was found.

  A login or user that existed before this package is also dropped when it has only the
  permissions script 02 provides, because the two cases look the same. Read the preview.

  If any database cannot be checked (offline, restoring, or an unreadable secondary replica),
  the login is kept, because it may be in use there.

  Requires: script 01 run live; CONTROL SERVER or sysadmin.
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
DECLARE @Groups TABLE (GroupName sysname NOT NULL PRIMARY KEY);
INSERT @Groups (GroupName) VALUES
    (N'<ENTER GROUP NAME>');      -- for example DOMAIN\Finance-Developers
---------------------------------------------------------------------------------------

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'07_GitHubCopilot_Remove_Group.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @CopilotId int = (SELECT principal_id FROM sys.server_principals WHERE name = N'GHCP_Diagnostics');
DECLARE @CopilotUserId int = DATABASE_PRINCIPAL_ID(N'GHCP_Diagnostics');
DECLARE @Group sysname, @GroupId int, @GroupType char(1), @GroupSid varbinary(85);
DECLARE @UserId int, @UserName sysname, @UserClear bit, @Reasons nvarchar(max);
DECLARE @Db sysname, @Proc nvarchar(300), @Found int, @SQL nvarchar(max), @Step nvarchar(200);
DECLARE @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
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
    RAISERROR(N'[BLOCKED] DBAdmin or its audit table is missing.', 16, 1);
    RETURN;
END;
IF ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER'), 0) <> 1
BEGIN
    RAISERROR(N'[BLOCKED] This script needs sysadmin or CONTROL SERVER.', 16, 1);
    RETURN;
END;
IF EXISTS (SELECT 1 FROM @Groups WHERE GroupName = N'<ENTER GROUP NAME>' OR LTRIM(RTRIM(GroupName)) = N'')
BEGIN
    RAISERROR(N'[BLOCKED] Enter the group to remove in the SETTINGS section.', 16, 1);
    RETURN;
END;
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

DECLARE GroupCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR
    SELECT LTRIM(RTRIM(GroupName)) FROM @Groups ORDER BY GroupName;
OPEN GroupCursor;
FETCH NEXT FROM GroupCursor INTO @Group;
WHILE @@FETCH_STATUS = 0
BEGIN
    SELECT @GroupId = NULL, @GroupType = NULL, @GroupSid = NULL, @UserId = NULL, @UserName = NULL,
           @UserClear = 0, @Reasons = N'';
    BEGIN TRY
        SET @Step = N'Find group';
        SELECT @GroupId = principal_id, @GroupType = type, @GroupSid = sid
        FROM sys.server_principals WHERE name = @Group;
        IF @GroupId IS NOT NULL AND @GroupType NOT IN ('G','X')
            THROW 51700, N'This name is not an AD or Entra group. Nothing was changed.', 1;

        IF @GroupId IS NULL
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, @Group, N'SKIPPED', N'No login with this name on the instance. Check the spelling and domain.', N'NONE');
        ELSE
        BEGIN
            ---------------------------------------------------------------------------
            -- 1. Copilot access
            ---------------------------------------------------------------------------
            -- An Entra user made from a login can have 2 extra bytes on its SID, so compare the first 16.
            SELECT @UserId = principal_id, @UserName = name FROM sys.database_principals
            WHERE sid = @GroupSid OR (@GroupType = 'X' AND type = 'X' AND SUBSTRING(sid, 1, 16) = SUBSTRING(@GroupSid, 1, 16));

            IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE class = 101 AND major_id = @CopilotId
                       AND grantee_principal_id = @GroupId AND permission_name = N'IMPERSONATE' AND state IN ('G','W'))
            BEGIN
                SET @Step = N'Old login permission';
                IF @WhatIf = 0
                BEGIN
                    SET @SQL = N'REVOKE IMPERSONATE ON LOGIN::[GHCP_Diagnostics] FROM ' + QUOTENAME(@Group) + N' CASCADE;';
                    EXEC master.sys.sp_executesql @SQL;
                END;
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', CASE WHEN @WhatIf = 1 THEN N'WOULD_REMOVE' ELSE N'REMOVED' END,
                        N'IMPERSONATE on the login.', CASE WHEN @WhatIf = 1 THEN N'NONE' ELSE N'COMMITTED' END);
            END;

            SET @Step = N'Impersonate Copilot user';
            IF @UserId IS NULL OR NOT EXISTS
               (SELECT 1 FROM sys.database_permissions WHERE class = 4 AND major_id = @CopilotUserId
                 AND grantee_principal_id = @UserId AND permission_name = N'IMPERSONATE' AND state IN ('G','W'))
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'SKIPPED', N'The group did not have this permission.', N'NONE');
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'WOULD_REMOVE', N'Would revoke.', N'NONE');
            ELSE
            BEGIN
                SET @SQL = N'REVOKE IMPERSONATE ON USER::[GHCP_Diagnostics] FROM ' + QUOTENAME(@UserName) + N' CASCADE;';
                EXEC sys.sp_executesql @SQL;
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'REMOVED', N'Copilot access ended.', N'COMMITTED');
            END;

            ---------------------------------------------------------------------------
            -- 2. DBAdmin user: anything beyond CONNECT means it is used for something else
            ---------------------------------------------------------------------------
            SET @Step = N'Group user in DBAdmin';
            IF @UserId IS NULL
            BEGIN
                SET @UserClear = 1;
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'SKIPPED', N'No user in DBAdmin.', N'NONE');
            END
            ELSE
            BEGIN
                IF EXISTS (SELECT 1 FROM sys.database_permissions WHERE grantee_principal_id = @UserId
                           AND NOT (class = 0 AND permission_name = N'CONNECT' AND state = 'G')
                           AND NOT (class = 4 AND major_id = @CopilotUserId AND permission_name = N'IMPERSONATE' AND state IN ('G','W')))
                    SET @Reasons = @Reasons + N'has other DBAdmin permissions; ';
                IF EXISTS (SELECT 1 FROM sys.database_permissions WHERE grantor_principal_id = @UserId)
                    SET @Reasons = @Reasons + N'has granted permissions to others; ';
                IF EXISTS (SELECT 1 FROM sys.database_role_members WHERE member_principal_id = @UserId)
                    SET @Reasons = @Reasons + N'belongs to a DBAdmin role; ';
                IF EXISTS (SELECT 1 FROM sys.schemas WHERE principal_id = @UserId)
                   OR EXISTS (SELECT 1 FROM sys.objects WHERE principal_id = @UserId)
                   OR EXISTS (SELECT 1 FROM sys.database_principals WHERE owning_principal_id = @UserId)
                    SET @Reasons = @Reasons + N'owns objects in DBAdmin; ';

                IF @Reasons <> N''
                    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                    VALUES (@Step, @Group, N'KEPT', N'User kept: ' + @Reasons, N'NONE');
                ELSE IF @WhatIf = 1
                BEGIN
                    SET @UserClear = 1;
                    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                    VALUES (@Step, @Group, N'WOULD_REMOVE', N'Would drop. It has only what script 02 provides.', N'NONE');
                END
                -- Decide about the login first, so a login that stays also keeps its user (see step 3).
                ELSE SET @UserClear = 1;
            END;

            ---------------------------------------------------------------------------
            -- 3. Login: look for any other use of it
            ---------------------------------------------------------------------------
            SET @Step = N'Group login';
            IF @UserClear = 1
            BEGIN
                IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantee_principal_id = @GroupId
                           AND NOT (class = 100 AND permission_name = N'CONNECT SQL' AND state = 'G')
                           AND NOT (class = 101 AND major_id = @CopilotId AND permission_name = N'IMPERSONATE' AND state IN ('G','W')))
                    SET @Reasons = @Reasons + N'has other server permissions; ';
                IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantor_principal_id = @GroupId
                           OR (class = 101 AND major_id = @GroupId))
                    SET @Reasons = @Reasons + N'other server permissions depend on it; ';
                IF EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = @GroupId)
                    SET @Reasons = @Reasons + N'belongs to a server role; ';
                IF EXISTS (SELECT 1 FROM sys.databases WHERE owner_sid = @GroupSid)
                   OR EXISTS (SELECT 1 FROM sys.server_principals WHERE owning_principal_id = @GroupId)
                    SET @Reasons = @Reasons + N'owns a database or server role; ';
                IF EXISTS (SELECT 1 FROM sys.linked_logins WHERE local_principal_id = @GroupId)
                    SET @Reasons = @Reasons + N'is mapped to a linked server; ';

                DECLARE DbCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR
                    SELECT name FROM sys.databases WHERE name <> N'DBAdmin' ORDER BY name;
                OPEN DbCursor;
                FETCH NEXT FROM DbCursor INTO @Db;
                WHILE @@FETCH_STATUS = 0
                BEGIN
                    SET @Found = NULL;
                    IF ISNULL(HAS_DBACCESS(@Db), 0) = 1
                    BEGIN TRY
                        SET @Proc = QUOTENAME(@Db) + N'.sys.sp_executesql';
                        EXEC @Proc N'SELECT @n = COUNT(*) FROM sys.database_principals WHERE sid = @s OR (@t = ''X'' AND type = ''X'' AND SUBSTRING(sid, 1, 16) = SUBSTRING(@s, 1, 16));',
                             N'@s varbinary(85), @t char(1), @n int OUTPUT', @s = @GroupSid, @t = @GroupType, @n = @Found OUTPUT;
                    END TRY
                    BEGIN CATCH
                        SET @Found = NULL;      -- unreadable: treated as "could not be checked"
                    END CATCH;
                    IF @Found IS NULL SET @Reasons = @Reasons + N'database ' + @Db + N' could not be checked; ';
                    ELSE IF @Found > 0 SET @Reasons = @Reasons + N'has a user in database ' + @Db + N'; ';
                    FETCH NEXT FROM DbCursor INTO @Db;
                END;
                CLOSE DbCursor; DEALLOCATE DbCursor;
            END;

            ---------------------------------------------------------------------------
            -- 4. Apply. The login and user are dropped together or kept together.
            ---------------------------------------------------------------------------
            IF @Reasons <> N''
            BEGIN
                UPDATE @Log SET Status = N'KEPT', Details = N'Kept with its login.'
                WHERE TargetPrincipal = @Group AND StepName = N'Group user in DBAdmin' AND Status = N'WOULD_REMOVE';
                IF @WhatIf = 0 AND @UserId IS NOT NULL AND @UserClear = 1
                    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                    VALUES (N'Group user in DBAdmin', @Group, N'KEPT', N'Kept with its login.', N'NONE');
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'KEPT', N'Login kept: ' + @Reasons, N'NONE');
            END
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'WOULD_REMOVE', N'Would drop. No other use of it was found.', N'NONE');
            ELSE
            BEGIN
                IF @UserId IS NOT NULL
                BEGIN
                    SET @Step = N'Group user in DBAdmin';
                    SET @SQL = N'DROP USER ' + QUOTENAME(@UserName) + N';';
                    EXEC sys.sp_executesql @SQL;
                    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                    VALUES (@Step, @Group, N'REMOVED', N'User dropped.', N'COMMITTED');
                END;
                SET @Step = N'Group login';
                SET @SQL = N'DROP LOGIN ' + QUOTENAME(@Group) + N';';
                EXEC sys.sp_executesql @SQL;
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'REMOVED', N'Login dropped.', N'COMMITTED');
            END;
        END;
    END TRY
    BEGIN CATCH
        SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        IF CURSOR_STATUS('local', 'DbCursor') >= 0 CLOSE DbCursor;
        IF CURSOR_STATUS('local', 'DbCursor') = -1 DEALLOCATE DbCursor;
        INSERT @Log (StepName, TargetPrincipal, Status, Details, ErrorNumber, TransactionOutcome)
        VALUES (@Step, @Group, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
    END CATCH;
    FETCH NEXT FROM GroupCursor INTO @Group;
END;
CLOSE GroupCursor; DEALLOCATE GroupCursor;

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
    RAISERROR(N'[SUCCESS] Script 07 finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
