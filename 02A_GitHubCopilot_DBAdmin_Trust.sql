/*
  GitHub Copilot Security - 02A DBAdmin Owner and Trust
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  THIS CHANGES A SECURITY SETTING. GET SECURITY APPROVAL BEFORE PRODUCTION.

  Why it is needed
    SSMS switches Copilot with EXECUTE AS USER, which normally limits it to one database and
    removes server-wide permissions. sp_WhoIsActive, sp_Blitz and most other tools then fail.
    Microsoft documents one exception: a database with TRUSTWORTHY ON, whose owner has
    AUTHENTICATE SERVER. This script sets that up for DBAdmin only.

  What it does
    1. Looks for anyone except a sysadmin who has powerful rights in DBAdmin. If it finds any,
       it stops and changes nothing.
    2. Creates the login DBAdmin_Owner. It is a disabled SQL login with a random password that
       is never shown or saved. Its only added permission is AUTHENTICATE SERVER. It has the
       same ID (SID) on every server.
    3. Makes DBAdmin_Owner the owner of DBAdmin. The previous owner is recorded in the results
       and the audit table.
    4. Turns on TRUSTWORTHY for DBAdmin.

  The risk
    With TRUSTWORTHY on, someone who can create or impersonate users in DBAdmin may be able to
    use a sysadmin's rights. The limited owner avoids the combination Microsoft warns about
    (TRUSTWORTHY with a sysadmin owner), but does not remove this risk. The protection is
    that nobody except sysadmins has powerful rights in DBAdmin. Keep it that way.
    Step 1 and script 06 both check it.

  Rerun after restoring or attaching DBAdmin. SQL Server turns TRUSTWORTHY off when that
  happens, and Copilot loses its server-wide access until this is run again.

  To undo it, see "Roll back an instance" in the README.

  Requires: scripts 01 and 02 run live; sysadmin.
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
---------------------------------------------------------------------------------------

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'02A_GitHubCopilot_DBAdmin_Trust.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @OwnerSid varbinary(85) = 0x5B0E7C41D29A4F68A3176E8CB4F2D905;   -- keep the same on every server
DECLARE @OwnerId int, @OwnerType char(1), @OwnerDisabled bit, @CurrentOwner nvarchar(256), @CurrentOwnerSid varbinary(85), @IsTrusted bit;
DECLARE @SQL nvarchar(max), @Password nvarchar(128), @Step nvarchar(200), @Ready bit = 0;
DECLARE @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
DECLARE @Risks TABLE (PrincipalName nvarchar(256) NOT NULL, Reason nvarchar(400) NOT NULL);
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
IF ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) <> 1
BEGIN
    RAISERROR(N'[BLOCKED] This script needs sysadmin.', 16, 1);
    RETURN;
END;
IF NOT EXISTS (SELECT 1 FROM sys.database_principals u JOIN sys.server_principals l ON l.sid = u.sid
               WHERE u.name = N'GHCP_Diagnostics' AND l.name = N'GHCP_Diagnostics' AND l.is_disabled = 1)
BEGIN
    RAISERROR(N'[BLOCKED] The GHCP_Diagnostics user is missing from DBAdmin. Run script 02 live first.', 16, 1);
    RETURN;
END;
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

SELECT @CurrentOwnerSid = owner_sid, @CurrentOwner = ISNULL(SUSER_SNAME(owner_sid), N'unknown (the login no longer exists)'), @IsTrusted = is_trustworthy_on
FROM sys.databases WHERE name = N'DBAdmin';

---------------------------------------------------------------------------------------
-- 1. Safety check: powerful rights in DBAdmin held by anyone except a sysadmin.
--    Script 06 has the same check. Keep the two the same.
---------------------------------------------------------------------------------------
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
INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
SELECT N'Safety check', PrincipalName, N'FAILED',
       PrincipalName + N' ' + Reason + N'. With TRUSTWORTHY on, this could lead to sysadmin rights. Remove it, then rerun.', N'NONE'
FROM @Risks;
IF NOT EXISTS (SELECT 1 FROM @Risks)
BEGIN
    SET @Ready = 1;
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (N'Safety check', N'EXISTS', N'Only sysadmins have powerful rights in DBAdmin.', N'NONE');
END
ELSE IF @IsTrusted = 1
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (N'Safety check', N'WARNING', N'TRUSTWORTHY is already on while the risk above exists. To turn it off now: ALTER DATABASE [DBAdmin] SET TRUSTWORTHY OFF;', N'NONE');

-- Things that behave differently after the change. They do not stop the script.
INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
SELECT N'Review', QUOTENAME(OBJECT_SCHEMA_NAME(m.object_id)) + N'.' + QUOTENAME(OBJECT_NAME(m.object_id)), N'WARNING',
       N'Uses EXECUTE AS. Once DBAdmin is trusted, it can use server-wide rights of the account it runs as. If it runs as OWNER, it loses the rights of the previous owner.', N'NONE'
FROM sys.sql_modules m WHERE m.execute_as_principal_id IS NOT NULL;
INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
SELECT N'Review', name, N'WARNING', N'A custom CLR assembly is installed in DBAdmin. TRUSTWORTHY can affect what it may do.', N'NONE'
FROM sys.assemblies WHERE is_user_defined = 1;
IF EXISTS (SELECT 1 FROM sys.databases WHERE name = N'DBAdmin' AND is_db_chaining_on = 1)
   OR EXISTS (SELECT 1 FROM sys.configurations WHERE name = N'cross db ownership chaining' AND CONVERT(int, value_in_use) = 1)
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (N'Review', N'WARNING', N'Cross-database ownership chaining is on. Procedures that rely on DBAdmin and another database having the same owner can stop working.', N'NONE');

IF @Ready = 1
BEGIN
    BEGIN TRY
        -----------------------------------------------------------------------------------
        -- 2. The owner login
        -----------------------------------------------------------------------------------
        SET @Step = N'Owner login';
        SELECT @OwnerId = principal_id, @OwnerType = type, @OwnerDisabled = is_disabled
        FROM sys.server_principals WHERE name = N'DBAdmin_Owner';
        IF @OwnerId IS NOT NULL
        BEGIN
            IF @OwnerType <> 'S' OR @OwnerDisabled = 0
               OR EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = @OwnerId)
               OR EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantee_principal_id = @OwnerId AND state IN ('G','W')
                          AND permission_name NOT IN (N'CONNECT SQL', N'AUTHENTICATE SERVER'))
                THROW 51250, N'DBAdmin_Owner exists but is enabled, is not a SQL login, belongs to a server role or has other server permissions. Review it first.', 1;
            IF (SELECT sid FROM sys.server_principals WHERE principal_id = @OwnerId) <> @OwnerSid
                INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
                VALUES (@Step, N'DBAdmin_Owner', N'WARNING', N'The login has a different SID from other servers, so ownership may not match after a restore elsewhere.', N'NONE');
        END;
        IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name <> N'dbo'
                   AND (name = N'DBAdmin_Owner' OR sid = (SELECT sid FROM sys.server_principals WHERE principal_id = @OwnerId)))
            THROW 51251, N'DBAdmin_Owner is already a user in DBAdmin, so it cannot become the owner. Remove that user first.', 1;

        IF EXISTS (SELECT 1 FROM sys.server_permissions WHERE class = 100 AND grantee_principal_id = @OwnerId
                   AND permission_name = N'AUTHENTICATE SERVER' AND state IN ('G','W'))
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'AUTHENTICATE SERVER', N'EXISTS', N'Disabled SQL login already in place.', N'NONE');
        ELSE IF @WhatIf = 1
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'AUTHENTICATE SERVER', N'WOULD_ADD', N'Would create the disabled login if missing, and grant the permission.', N'NONE');
        ELSE
        BEGIN
            SET @SQL = N'GRANT AUTHENTICATE SERVER TO [DBAdmin_Owner];';
            IF @OwnerId IS NULL
            BEGIN
                SET @Password = CONVERT(nvarchar(64), CRYPT_GEN_RANDOM(32), 2) + N'aZ9!';
                SET @SQL = N'CREATE LOGIN [DBAdmin_Owner] WITH PASSWORD = N''' + @Password + N''', SID = '
                         + CONVERT(nvarchar(100), @OwnerSid, 1) + N', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [master];
ALTER LOGIN [DBAdmin_Owner] DISABLE;
' + @SQL;
            END;
            BEGIN TRANSACTION;     -- the login never exists in an enabled state
            EXEC master.sys.sp_executesql @SQL;
            COMMIT TRANSACTION;
            SET @Password = NULL; SET @SQL = NULL;
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'AUTHENTICATE SERVER', N'ADDED', N'Disabled SQL login in place. Password was random and not kept.', N'COMMITTED');
        END;

        -----------------------------------------------------------------------------------
        -- 3. Database owner. Changed before TRUSTWORTHY, so the two are never on with a sysadmin owner.
        -----------------------------------------------------------------------------------
        SET @Step = N'DBAdmin owner';
        IF @CurrentOwnerSid = (SELECT sid FROM sys.server_principals WHERE name = N'DBAdmin_Owner')
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'EXISTS', N'Already the owner.', N'NONE');
        ELSE IF @WhatIf = 1
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'WOULD_ADD', N'Would replace the current owner: ' + @CurrentOwner, N'NONE');
        ELSE
        BEGIN
            EXEC sys.sp_executesql N'ALTER AUTHORIZATION ON DATABASE::[DBAdmin] TO [DBAdmin_Owner];';
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin_Owner', N'ADDED', N'Owner changed. Previous owner: ' + @CurrentOwner, N'COMMITTED');
        END;

        -----------------------------------------------------------------------------------
        -- 4. TRUSTWORTHY
        -----------------------------------------------------------------------------------
        SET @Step = N'TRUSTWORTHY';
        IF @IsTrusted = 1
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin', N'EXISTS', N'Already on.', N'NONE');
        ELSE IF @WhatIf = 1
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin', N'WOULD_ADD', N'Would turn it on. SECURITY SETTING: needs approval before production.', N'NONE');
        ELSE
        BEGIN
            EXEC sys.sp_executesql N'ALTER DATABASE [DBAdmin] SET TRUSTWORTHY ON;';
            INSERT @Log (StepName, TargetPrincipal, Status, Details, TransactionOutcome)
            VALUES (@Step, N'DBAdmin', N'ADDED', N'Turned on.', N'COMMITTED');
        END;
    END TRY
    BEGIN CATCH
        SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        INSERT @Log (StepName, TargetPrincipal, Status, Details, ErrorNumber, TransactionOutcome)
        VALUES (@Step, N'DBAdmin_Owner', N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
    END CATCH;
END
ELSE
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (N'Owner and TRUSTWORTHY', N'SKIPPED', N'Not changed, because the safety check failed.', N'NONE');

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
    SELECT @FailText = @FailText + N'[FAILED] ' + StepName + N' | '
                     + ISNULL(N'Msg ' + CONVERT(nvarchar(10), ErrorNumber) + N': ', N'') + ISNULL(Details, N'') + NCHAR(13) + NCHAR(10)
    FROM @Log WHERE Status = N'FAILED' ORDER BY LogID;
    PRINT @FailText;
    RAISERROR(N'[FAILED] %d item(s) failed. Review the results, fix the cause and rerun.', 16, 1, @FailedCount);
END
ELSE
    RAISERROR(N'[SUCCESS] Script 02A finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
