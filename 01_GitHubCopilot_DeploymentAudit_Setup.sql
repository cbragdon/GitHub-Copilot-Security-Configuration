/*
  GitHub Copilot Production Guardrails - 01 Deployment Audit Setup
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance
  Changes from 1.0 (nothing else was altered):
    * Audit-failure CATCH now passes variables to RAISERROR. 1.0 passed functions,
      which is a syntax error, so the whole script could not compile.
    * WhatIf is shown through an int, because RAISERROR does not accept bit.
    * The version check is skipped on Managed Instance, which always reports 12.x.
  Scope: DBAdmin only. This script does not grant Copilot permissions.
  Default: @WhatIf = 1 (read-only preview). Run as authorized deployer.
  Dependencies: existing, online, read-write DBAdmin database.
  Does NOT modify the existing DBA scripts or dbo.WhoIsActiveCapture.
  Bootstrap exception: the audit table is created by the deployer, not Copilot.
*/
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @WhatIf bit = 1; -- Change to 0 only after reviewing the preview.
DECLARE @WhatIfInt int = @WhatIf; -- RAISERROR cannot print a bit.
DECLARE @ScriptName sysname = N'01_GitHubCopilot_DeploymentAudit_Setup.sql';
DECLARE @ScriptVersion nvarchar(20) = N'POC';
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @TargetDB sysname = N'DBAdmin';
DECLARE @Exists bit = 0, @Valid bit = 0;
DECLARE @SQL nvarchar(max), @Status nvarchar(20);
DECLARE @ExecutionIDText varchar(36) = CONVERT(varchar(36), @ExecutionID);
DECLARE @ErrNum int = NULL, @ErrMessage nvarchar(2048) = NULL;
DECLARE @Major int = TRY_CONVERT(int, SERVERPROPERTY('ProductMajorVersion'));
DECLARE @Edition int = TRY_CONVERT(int, SERVERPROPERTY('EngineEdition'));

RAISERROR(N'[STARTED] Copilot audit bootstrap (POC)', 0, 1) WITH NOWAIT;
RAISERROR(N'[INFO] ExecutionID: %s', 0, 1, @ExecutionIDText) WITH NOWAIT;
RAISERROR(N'[INFO] Target: DBAdmin.dbo.GitHubCopilotDeploymentAudit', 0, 1) WITH NOWAIT;
RAISERROR(N'[INFO] WhatIf: %d', 0, 1, @WhatIfInt) WITH NOWAIT;

IF @Edition IS NULL OR @Edition NOT IN (2,3,4,8)
   OR (@Edition <> 8 AND (@Major IS NULL OR @Major < 13)) -- 8 = Managed Instance
BEGIN
    RAISERROR(N'[BLOCKED] Unsupported/unrecognized platform or SQL Server version.', 16, 1);
    RETURN;
END;
IF NOT EXISTS (SELECT 1 FROM sys.databases
               WHERE name = @TargetDB AND state = 0 AND is_read_only = 0)
BEGIN
    RAISERROR(N'[BLOCKED] DBAdmin must exist, be online, and be read-write.', 16, 1);
    RETURN;
END;
IF EXISTS (SELECT 1 FROM sys.databases WHERE name = @TargetDB AND HAS_DBACCESS(name) <> 1)
BEGIN
    RAISERROR(N'[BLOCKED] Deployment account cannot access DBAdmin.', 16, 1);
    RETURN;
END;
-- Preflight: identify whether the table exists and whether its essential columns match.
SET @SQL = N'USE [DBAdmin];
SELECT @ExistsOut = CASE WHEN OBJECT_ID(N''dbo.GitHubCopilotDeploymentAudit'', N''U'') IS NULL THEN 0 ELSE 1 END;
SELECT @ValidOut = CASE WHEN @ExistsOut = 1 AND
    (SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N''dbo.GitHubCopilotDeploymentAudit'', N''U'')
       AND ( (name = N''AuditID'' AND system_type_id = 127)
          OR (name = N''ExecutionID'' AND system_type_id = 36)
          OR (name = N''EventTimeUTC'' AND system_type_id = 42)
          OR (name = N''ServerName'' AND system_type_id = 231)
          OR (name = N''DatabaseName'' AND system_type_id = 231)
          OR (name = N''ExecutedBy'' AND system_type_id = 231)
          OR (name = N''ScriptName'' AND system_type_id = 231)
          OR (name = N''ScriptVersion'' AND system_type_id = 231)
          OR (name = N''StepName'' AND system_type_id = 231)
          OR (name = N''TargetPrincipal'' AND system_type_id = 231)
          OR (name = N''PermissionName'' AND system_type_id = 231)
          OR (name = N''Status'' AND system_type_id = 231)
          OR (name = N''Details'' AND system_type_id = 231)
          OR (name = N''ErrorNumber'' AND system_type_id = 56)
          OR (name = N''TransactionOutcome'' AND system_type_id = 231))) = 15
 THEN 1 ELSE 0 END;';
EXEC sys.sp_executesql @SQL, N'@ExistsOut bit OUTPUT, @ValidOut bit OUTPUT',
    @ExistsOut=@Exists OUTPUT, @ValidOut=@Valid OUTPUT;
IF @Exists = 1 AND @Valid = 0
BEGIN
    RAISERROR(N'[BLOCKED] Existing audit table has an unexpected schema. No changes made.', 16, 1);
    RETURN;
END;
IF @WhatIf = 1
BEGIN
    IF @Exists = 1
        RAISERROR(N'[WHATIF] Existing audit table is compatible. No DDL needed.', 0, 1) WITH NOWAIT;
    ELSE
        RAISERROR(N'[WHATIF] Would create DBAdmin.dbo.GitHubCopilotDeploymentAudit with 15 audit fields.', 0, 1) WITH NOWAIT;
    RAISERROR(N'[WHATIF] No DDL or audit INSERT performed.', 0, 1) WITH NOWAIT;
    RETURN;
END;
BEGIN TRY
    IF @Exists = 0
    BEGIN
        BEGIN TRANSACTION;
        EXEC(N'USE [DBAdmin];
CREATE TABLE dbo.GitHubCopilotDeploymentAudit
(
    AuditID bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_GitHubCopilotDeploymentAudit PRIMARY KEY,
    ExecutionID uniqueidentifier NOT NULL,
    EventTimeUTC datetime2(3) NOT NULL CONSTRAINT DF_GHCP_Audit_UTC DEFAULT SYSUTCDATETIME(),
    ServerName nvarchar(128) NOT NULL,
    DatabaseName nvarchar(128) NOT NULL,
    ExecutedBy nvarchar(256) NOT NULL,
    ScriptName nvarchar(256) NOT NULL,
    ScriptVersion nvarchar(20) NOT NULL,
    StepName nvarchar(200) NOT NULL,
    TargetPrincipal nvarchar(256) NULL,
    PermissionName nvarchar(128) NULL,
    Status nvarchar(20) NOT NULL,
    Details nvarchar(max) NULL,
    ErrorNumber int NULL,
    TransactionOutcome nvarchar(20) NOT NULL
);
CREATE INDEX IX_GHCP_Audit_ExecutionID ON dbo.GitHubCopilotDeploymentAudit(ExecutionID, AuditID);');
        COMMIT TRANSACTION;
        SET @Status = N'SUCCESS';
        RAISERROR(N'[SUCCESS] Audit table and index created and committed.', 0, 1) WITH NOWAIT;
    END
    ELSE
    BEGIN
        SET @Status = N'EXISTS';
        RAISERROR(N'[EXISTS] Compatible audit table retained; no schema changes.', 0, 1) WITH NOWAIT;
    END;
END TRY
BEGIN CATCH
    SET @ErrNum = ERROR_NUMBER(); SET @ErrMessage = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    RAISERROR(N'[FAILED] Audit bootstrap rolled back. Error %d: %s', 0, 1, @ErrNum, @ErrMessage) WITH NOWAIT;
    THROW;
END CATCH;
-- Audit insert occurs after the DDL transaction commits, so it is not rolled back with DDL.
BEGIN TRY
    EXEC sys.sp_executesql N'USE [DBAdmin];
INSERT dbo.GitHubCopilotDeploymentAudit
(ExecutionID, ServerName, DatabaseName, ExecutedBy, ScriptName, ScriptVersion,
 StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber, TransactionOutcome)
VALUES (@ExecutionID, CONVERT(nvarchar(128), SERVERPROPERTY(''ServerName'')),
 N''DBAdmin'', ORIGINAL_LOGIN(), @ScriptName, @ScriptVersion,
 N''Bootstrap audit table'', NULL, NULL, @Status,
 N''Table structure validated; deployment audit bootstrap completed.'', NULL, N''COMMITTED'');',
 N'@ExecutionID uniqueidentifier, @ScriptName nvarchar(256), @ScriptVersion nvarchar(20), @Status nvarchar(20)',
 @ExecutionID=@ExecutionID, @ScriptName=@ScriptName, @ScriptVersion=@ScriptVersion, @Status=@Status;
    RAISERROR(N'[VALIDATED] Persistent deployment audit row recorded.', 0, 1) WITH NOWAIT;
END TRY
BEGIN CATCH
    SET @ErrNum = ERROR_NUMBER(); SET @ErrMessage = ERROR_MESSAGE();
    RAISERROR(N'[WARNING] Table is ready, but audit INSERT failed. Error %d: %s',
      0, 1, @ErrNum, @ErrMessage) WITH NOWAIT;
    THROW;
END CATCH;
RAISERROR(N'[SUCCESS] Script 01 complete. No Copilot access was granted.', 0, 1) WITH NOWAIT;
