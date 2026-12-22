/*
  GitHub Copilot Security - 02 Identity and Groups
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  RUN THIS FOR THE FIRST DEPLOYMENT, AND AGAIN FOR EACH REQUEST TO ADD A GROUP.

  What it does
    1. Creates the login GHCP_Diagnostics once per instance. It is disabled, so nobody can
       sign in with it. Its random password is never shown or saved.
       It is created with the same ID (SID) on every server. Script 05 adds a user for it in
       each database, and matching IDs keep that user working after an availability group
       failover or a restore to another server. The SID is not a secret.
    2. Creates the DBAdmin user GHCP_Diagnostics for that login. The names must match, because
       SSMS switches Copilot with EXECUTE AS USER = 'GHCP_Diagnostics'. If an earlier run named
       the user GHCP_Diagnostics_User, it is renamed.
    3. For every group listed below, checks each item and adds only what is missing:
         - the group's login on this instance
         - the group's user in DBAdmin
         - IMPERSONATE on the DBAdmin user GHCP_Diagnostics
       It also removes IMPERSONATE on the login, which an earlier design granted.
       Groups that are already on the instance and are not listed are left alone.

  What it does not do
    It gives the groups no direct performance, table or procedure permissions.

  Group name format
    Windows AD : DOMAIN\GroupName
    Entra ID   : GroupName  (Managed Instance, or SQL Server 2022+ set up for Entra)
    Only an Entra administrator or Entra login can create Entra logins. Run the script
    signed in with an Entra account when adding an Entra group.

  Requires: script 01 run live; CONTROL SERVER or sysadmin.
  Default : @WhatIf = 1 (preview, no changes).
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
    (N'GLBACL-DBAPerformance');   -- Windows AD needs the domain: DOMAIN\GLBACL-DBAPerformance
    -- To add more groups, replace the ; above with a comma and list them:
    -- (N'DOMAIN\Finance-Developers'),
    -- (N'DOMAIN\Claims-Developers');
---------------------------------------------------------------------------------------

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'02_GitHubCopilot_Identity_And_Groups.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @CopilotLogin sysname = N'GHCP_Diagnostics';
DECLARE @CopilotSid varbinary(85) = 0x6D3D2AEADA7680C494A5D11DF949B524;  -- keep the same on every server
DECLARE @CopilotPrincipalId int, @CopilotType char(1), @CopilotDisabled bit;
DECLARE @Edition int = CONVERT(int, SERVERPROPERTY('EngineEdition'));
DECLARE @Major int = TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion'));
DECLARE @SQL nvarchar(max), @Password nvarchar(128);
DECLARE @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
DECLARE @Group sysname, @GroupId int, @GroupType char(1), @GroupSid varbinary(85);
DECLARE @CopilotUser sysname, @CopilotUserId int, @GroupUserId int;
DECLARE @UserName sysname, @PermState char(1), @Step nvarchar(200), @Hint nvarchar(2048);

-- Results are held in a table variable because it keeps its rows after a rollback.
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
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

---------------------------------------------------------------------------------------
-- 1. The Copilot login
---------------------------------------------------------------------------------------
SET @Step = N'Copilot login';
SELECT @CopilotPrincipalId = principal_id, @CopilotType = type, @CopilotDisabled = is_disabled
FROM sys.server_principals WHERE name = @CopilotLogin;

IF @CopilotPrincipalId IS NOT NULL
BEGIN
    IF @CopilotType <> 'S' OR @CopilotDisabled = 0
       OR EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = @CopilotPrincipalId)
    BEGIN
        RAISERROR(N'[BLOCKED] GHCP_Diagnostics exists but is enabled, is not a SQL login, or belongs to a server role. Investigate before continuing.', 16, 1);
        RETURN;
    END;
    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
    VALUES (@Step, @CopilotLogin, N'EXISTS', N'Disabled SQL login already in place.', N'NONE');
    IF (SELECT sid FROM sys.server_principals WHERE principal_id = @CopilotPrincipalId) <> @CopilotSid
        INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
        VALUES (@Step, @CopilotLogin, N'WARNING', N'The login has a different SID from other servers. Its database users can stop working after a failover or restore. Roll back and redeploy to fix this.', N'NONE');
END
ELSE IF @WhatIf = 1
    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
    VALUES (@Step, @CopilotLogin, N'WOULD_ADD', N'Would create the login and disable it.', N'NONE');
ELSE
BEGIN TRY
    -- 64 random hex characters, plus a suffix that satisfies password complexity rules.
    SET @Password = CONVERT(nvarchar(64), CRYPT_GEN_RANDOM(32), 2) + N'aZ9!';
    SET @SQL = N'CREATE LOGIN [GHCP_Diagnostics] WITH PASSWORD = N''' + @Password
             + N''', SID = ' + CONVERT(nvarchar(100), @CopilotSid, 1) + N', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [master];
ALTER LOGIN [GHCP_Diagnostics] DISABLE;';
    BEGIN TRANSACTION;     -- the login never exists in an enabled state
    EXEC sys.sp_executesql @SQL;
    COMMIT TRANSACTION;
    SET @Password = NULL; SET @SQL = NULL;
    SELECT @CopilotPrincipalId = principal_id FROM sys.server_principals WHERE name = @CopilotLogin;
    INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
    VALUES (@Step, @CopilotLogin, N'ADDED', N'Created and disabled. Password was random and not kept.', N'COMMITTED');
END TRY
BEGIN CATCH
    SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    INSERT @Log (StepName, TargetPrincipal, Status, Details, ErrorNumber, TransactionOutcome)
    VALUES (@Step, @CopilotLogin, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
END CATCH;

---------------------------------------------------------------------------------------
-- 2. The Copilot user in DBAdmin
---------------------------------------------------------------------------------------
IF @WhatIf = 1 OR @CopilotPrincipalId IS NOT NULL
BEGIN TRY
    SET @Step = N'Copilot user in DBAdmin';
    SELECT @CopilotUser = u.name FROM sys.database_principals u
    WHERE u.sid = (SELECT sid FROM sys.server_principals WHERE principal_id = @CopilotPrincipalId);
    IF @CopilotUser IS NOT NULL AND @CopilotUser NOT IN (N'GHCP_Diagnostics', N'GHCP_Diagnostics_User')
        THROW 51210, N'The Copilot login is already mapped to a different DBAdmin user. Review it first.', 1;
    IF ISNULL(@CopilotUser, N'') <> N'GHCP_Diagnostics' AND DATABASE_PRINCIPAL_ID(N'GHCP_Diagnostics') IS NOT NULL
        THROW 51211, N'DBAdmin has a GHCP_Diagnostics user that belongs to another login or to none. Remove it first.', 1;

    IF @CopilotUser = N'GHCP_Diagnostics'
        INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
        VALUES (@Step, @CopilotLogin, N'EXISTS', N'User already in place.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
        VALUES (@Step, @CopilotLogin, N'WOULD_ADD', CASE WHEN @CopilotUser IS NULL THEN N'Would create the user.' ELSE N'Would rename GHCP_Diagnostics_User to GHCP_Diagnostics.' END, N'NONE');
    ELSE
    BEGIN
        IF @CopilotUser IS NULL
            EXEC (N'CREATE USER [GHCP_Diagnostics] FOR LOGIN [GHCP_Diagnostics] WITH DEFAULT_SCHEMA = [dbo];');
        ELSE
            EXEC (N'ALTER USER [GHCP_Diagnostics_User] WITH NAME = [GHCP_Diagnostics];');
        INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
        VALUES (@Step, @CopilotLogin, N'ADDED', CASE WHEN @CopilotUser IS NULL THEN N'User created.' ELSE N'Renamed from GHCP_Diagnostics_User. Its permissions are unchanged.' END, N'COMMITTED');
    END;
    SELECT @CopilotUserId = u.principal_id FROM sys.database_principals u
    WHERE u.sid = (SELECT sid FROM sys.server_principals WHERE principal_id = @CopilotPrincipalId);
END TRY
BEGIN CATCH
    SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    INSERT @Log (StepName, TargetPrincipal, Status, Details, ErrorNumber, TransactionOutcome)
    VALUES (@Step, @CopilotLogin, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
END CATCH;

---------------------------------------------------------------------------------------
-- 3. Each group. One failing group does not stop the others.
---------------------------------------------------------------------------------------
IF @WhatIf = 1 OR @CopilotUserId IS NOT NULL
BEGIN
    DECLARE GroupCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR
        SELECT LTRIM(RTRIM(GroupName)) FROM @Groups ORDER BY GroupName;
    OPEN GroupCursor;
    FETCH NEXT FROM GroupCursor INTO @Group;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SELECT @GroupId = NULL, @GroupType = NULL, @GroupSid = NULL, @UserName = NULL,
               @PermState = NULL, @GroupUserId = NULL;
        BEGIN TRY
            -- 3a. Login
            SET @Step = N'Group login';
            SELECT @GroupId = principal_id, @GroupType = type, @GroupSid = sid
            FROM sys.server_principals WHERE name = @Group;

            IF @Group = N''
                THROW 51200, N'A blank group name was supplied.', 1;
            IF @GroupId IS NOT NULL AND @GroupType NOT IN ('G','X')
                THROW 51201, N'This name exists on the instance but is not an AD or Entra group.', 1;
            IF @GroupId IS NULL AND CHARINDEX(N'\', @Group) = 0 AND @Edition <> 8
            BEGIN
                -- The same group may already be here under its full Windows name. Suggest it.
                SET @Hint = NULL;
                SELECT TOP (1) @Hint = name FROM sys.server_principals
                WHERE type = 'G' AND RIGHT(name, LEN(@Group) + 1) = N'\' + @Group ORDER BY name;
                IF @Hint IS NOT NULL OR @Major < 16
                BEGIN
                    SET @Hint = N'The domain is missing from the group name. In SETTINGS, use '
                              + ISNULL(N'the name already on this instance: ' + @Hint, N'DOMAIN\' + @Group + N', with your own domain') + N'.';
                    THROW 51202, @Hint, 1;
                END;
            END;

            IF @GroupId IS NOT NULL
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'EXISTS', N'Login already on the instance.', N'NONE');
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'WOULD_ADD', N'Would create the login. The name is checked with AD or Entra only when run live.', N'NONE');
            ELSE
            BEGIN
                SET @SQL = N'CREATE LOGIN ' + QUOTENAME(@Group)
                         + CASE WHEN CHARINDEX(N'\', @Group) > 0 THEN N' FROM WINDOWS;'
                                ELSE N' FROM EXTERNAL PROVIDER;' END;
                EXEC sys.sp_executesql @SQL;
                SELECT @GroupId = principal_id, @GroupType = type, @GroupSid = sid
                FROM sys.server_principals WHERE name = @Group;
                IF @GroupType NOT IN ('G','X')
                BEGIN   -- The name was a person or application. Undo it.
                    SET @SQL = N'DROP LOGIN ' + QUOTENAME(@Group) + N';';
                    EXEC sys.sp_executesql @SQL;
                    THROW 51203, N'This name is an individual account, not a group. The login was removed again.', 1;
                END;
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'ADDED', N'Login created.', N'COMMITTED');
            END;

            -- 3b. User in DBAdmin (matched on SID, so a renamed user is still recognised).
            --     An Entra user made from a login can have 2 extra bytes on its SID, so only
            --     the first 16 are compared for Entra groups.
            SET @Step = N'Group user in DBAdmin';
            SELECT @UserName = name FROM sys.database_principals
            WHERE sid = @GroupSid OR (@GroupType = 'X' AND type = 'X' AND SUBSTRING(sid, 1, 16) = SUBSTRING(@GroupSid, 1, 16));
            IF @GroupId IS NULL AND EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @Group)
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'WARNING', N'DBAdmin already has a user with this name, but the instance has no login for it. The live run checks whether they match.', N'NONE');
            ELSE IF @UserName IS NULL AND EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @Group)
                THROW 51204, N'DBAdmin has a user with this name that belongs to a different login. Fix the orphaned user first.', 1;

            IF @UserName IS NOT NULL
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'EXISTS', N'User already in DBAdmin.', N'NONE');
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'WOULD_ADD', N'Would create the user.', N'NONE');
            ELSE
            BEGIN
                SET @SQL = N'CREATE USER ' + QUOTENAME(@Group) + N' FOR LOGIN ' + QUOTENAME(@Group) + N';';
                EXEC sys.sp_executesql @SQL;
                SET @UserName = @Group;
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'ADDED', N'User created. It can connect to DBAdmin and has no other rights.', N'COMMITTED');
            END;

            -- 3c. IMPERSONATE on the Copilot user in DBAdmin
            SET @Step = N'Impersonate Copilot user';
            SELECT @GroupUserId = principal_id FROM sys.database_principals WHERE name = @UserName;
            SELECT @PermState = MAX(CASE WHEN state = 'D' THEN 'Z' ELSE state END)  -- a DENY outranks a GRANT
            FROM sys.database_permissions
            WHERE class = 4 AND major_id = @CopilotUserId
              AND grantee_principal_id = @GroupUserId AND permission_name = N'IMPERSONATE';
            IF @PermState = 'Z'
                THROW 51205, N'This group has an explicit DENY on IMPERSONATE. Remove the DENY deliberately before granting.', 1;

            IF @PermState IS NOT NULL
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'EXISTS', N'Permission already granted.', N'NONE');
            ELSE IF @WhatIf = 1
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'WOULD_ADD', N'Would grant IMPERSONATE on the DBAdmin user GHCP_Diagnostics.', N'NONE');
            ELSE
            BEGIN
                SET @SQL = N'GRANT IMPERSONATE ON USER::[GHCP_Diagnostics] TO ' + QUOTENAME(@UserName) + N';';
                EXEC sys.sp_executesql @SQL;
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', N'ADDED', N'Granted on the DBAdmin user GHCP_Diagnostics.', N'COMMITTED');
            END;

            -- 3d. The earlier design granted IMPERSONATE on the login. It is no longer needed.
            IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE class = 101 AND major_id = @CopilotPrincipalId
                       AND grantee_principal_id = @GroupId AND permission_name = N'IMPERSONATE' AND state IN ('G','W'))
            BEGIN
                SET @Step = N'Old login permission';
                IF @WhatIf = 0
                BEGIN
                    SET @SQL = N'REVOKE IMPERSONATE ON LOGIN::[GHCP_Diagnostics] FROM ' + QUOTENAME(@Group) + N' CASCADE;';
                    EXEC master.sys.sp_executesql @SQL;      -- server-level changes are made from master
                END;
                INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
                VALUES (@Step, @Group, N'IMPERSONATE', CASE WHEN @WhatIf = 1 THEN N'WOULD_REMOVE' ELSE N'REMOVED' END,
                        N'IMPERSONATE on the login is not used any more.', CASE WHEN @WhatIf = 1 THEN N'NONE' ELSE N'COMMITTED' END);
            END;
        END TRY
        BEGIN CATCH
            SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
            IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
            INSERT @Log (StepName, TargetPrincipal, Status, Details, ErrorNumber, TransactionOutcome)
            VALUES (@Step, @Group, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
        END CATCH;
        FETCH NEXT FROM GroupCursor INTO @Group;
    END;
    CLOSE GroupCursor; DEALLOCATE GroupCursor;
END;

---------------------------------------------------------------------------------------
-- 4. Report and audit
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
    RAISERROR(N'[FAILED] %d item(s) failed. Review the results, fix the cause and rerun. Completed items are skipped.', 16, 1, @FailedCount);
END
ELSE
    RAISERROR(N'[SUCCESS] Script 02 finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
