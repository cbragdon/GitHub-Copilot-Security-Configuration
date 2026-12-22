/*
  GitHub Copilot Security - 08 sp_BlitzFirst Capture (optional)
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  What it does
    Lets Copilot save sp_BlitzFirst results on request, so an investigation can be looked at
    again later. It creates four tables and one procedure in DBAdmin.

      dbo.BlitzFirst                 the findings
      dbo.BlitzFirst_WaitStats       wait totals since the last restart
      dbo.BlitzFirst_FileStats       read and write totals per file since the last restart
      dbo.BlitzFirst_PerfmonStats    performance counters
      dbo.usp_GHCP_CaptureBlitzFirst runs sp_BlitzFirst, saves the results and returns them

    Rows from one run share the same CheckDate. Rows older than the retention period are
    deleted from these four tables on each run.

  Why Copilot needs no write permission
    sp_BlitzFirst writes to global temporary tables with a random name. The procedure then
    copies them with static INSERT statements, which ownership chaining allows because the
    procedure and tables are both owned by dbo. This is the same method as script 04.
    While a run is in progress, another login could read those temporary tables if it found
    the name. They are dropped at the end of the run.

  What this is not
    It is not regular monitoring. Nothing is saved unless someone asks for it.
    sp_BlitzAnalysis can read the findings (use @OutputDatabaseName = 'DBAdmin') but not the
    other three tables, because it needs extra views that this script does not create.

  Requires: scripts 01-03 run live; dbo.sp_BlitzFirst in DBAdmin.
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
DECLARE @WhatIf bit = 1;             -- 0 = apply the changes
DECLARE @RetentionDays int = 90;     -- rows older than this are deleted on each run
---------------------------------------------------------------------------------------

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'08_GitHubCopilot_BlitzFirst_Capture.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @SourceId int, @WrapperId int, @RoleId int;
DECLARE @Table sysname, @Columns nvarchar(max), @DDL nvarchar(max), @Missing nvarchar(max);
DECLARE @Body nvarchar(max), @Definition nvarchar(max), @Hash nvarchar(100), @SQL nvarchar(max);
DECLARE @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
DECLARE @Step nvarchar(200) = N'Preflight';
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

-- Same structure sp_BlitzFirst uses for its own tables
DECLARE @Tables TABLE (TableName sysname PRIMARY KEY, ColumnList nvarchar(max), CreateSql nvarchar(max));
INSERT @Tables VALUES
(N'BlitzFirst',
 N'ServerName, CheckDate, CheckID, Priority, FindingsGroup, Finding, URL, Details, HowToStopIt, QueryPlan, QueryText, StartTime, LoginName, NTUserName, OriginalLoginName, ProgramName, HostName, DatabaseID, DatabaseName, OpenTransactionCount, DetailsInt',
 N'CREATE TABLE dbo.BlitzFirst (
    ID int IDENTITY(1,1) NOT NULL PRIMARY KEY CLUSTERED,
    ServerName nvarchar(128), CheckDate datetimeoffset, CheckID int NOT NULL, Priority tinyint NOT NULL,
    FindingsGroup varchar(50) NOT NULL, Finding varchar(200) NOT NULL, URL varchar(200) NOT NULL,
    Details nvarchar(4000) NULL, HowToStopIt xml NULL, QueryPlan xml NULL, QueryText nvarchar(max) NULL,
    StartTime datetimeoffset NULL, LoginName nvarchar(128) NULL, NTUserName nvarchar(128) NULL,
    OriginalLoginName nvarchar(128) NULL, ProgramName nvarchar(128) NULL, HostName nvarchar(128) NULL,
    DatabaseID int NULL, DatabaseName nvarchar(128) NULL, OpenTransactionCount int NULL, DetailsInt int NULL,
    QueryHash binary(8) NULL, JoinKey AS ServerName + CAST(CheckDate AS nvarchar(50)));'),
(N'BlitzFirst_WaitStats',
 N'ServerName, CheckDate, wait_type, wait_time_ms, signal_wait_time_ms, waiting_tasks_count',
 N'CREATE TABLE dbo.BlitzFirst_WaitStats (
    ID int IDENTITY(1,1) NOT NULL PRIMARY KEY CLUSTERED,
    ServerName nvarchar(128), CheckDate datetimeoffset, wait_type nvarchar(60),
    wait_time_ms bigint, signal_wait_time_ms bigint, waiting_tasks_count bigint);'),
(N'BlitzFirst_FileStats',
 N'ServerName, CheckDate, DatabaseID, FileID, DatabaseName, FileLogicalName, TypeDesc, SizeOnDiskMB, io_stall_read_ms, num_of_reads, bytes_read, io_stall_write_ms, num_of_writes, bytes_written, PhysicalName',
 N'CREATE TABLE dbo.BlitzFirst_FileStats (
    ID int IDENTITY(1,1) NOT NULL PRIMARY KEY CLUSTERED,
    ServerName nvarchar(128), CheckDate datetimeoffset, DatabaseID int NOT NULL, FileID int NOT NULL,
    DatabaseName nvarchar(256), FileLogicalName nvarchar(256), TypeDesc nvarchar(60), SizeOnDiskMB bigint,
    io_stall_read_ms bigint, num_of_reads bigint, bytes_read bigint, io_stall_write_ms bigint,
    num_of_writes bigint, bytes_written bigint, PhysicalName nvarchar(520));'),
(N'BlitzFirst_PerfmonStats',
 N'ServerName, CheckDate, object_name, counter_name, instance_name, cntr_value, cntr_type, value_delta, value_per_second',
 N'CREATE TABLE dbo.BlitzFirst_PerfmonStats (
    ID int IDENTITY(1,1) NOT NULL PRIMARY KEY CLUSTERED,
    ServerName nvarchar(128), CheckDate datetimeoffset, object_name nvarchar(128) NOT NULL,
    counter_name nvarchar(128) NOT NULL, instance_name nvarchar(128) NULL, cntr_value bigint NULL,
    cntr_type int NOT NULL, value_delta bigint NULL, value_per_second decimal(18,2) NULL);');

IF DB_NAME() <> N'DBAdmin' OR OBJECT_ID(N'dbo.GitHubCopilotDeploymentAudit', N'U') IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] DBAdmin or its audit table is missing. Run script 01 live first.', 16, 1);
    RETURN;
END;
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

BEGIN TRY
    SET @SourceId = OBJECT_ID(N'dbo.sp_BlitzFirst', N'P');
    SET @WrapperId = OBJECT_ID(N'dbo.usp_GHCP_CaptureBlitzFirst');
    SET @RoleId = DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer');
    IF @RetentionDays IS NULL OR @RetentionDays < 1
        THROW 51800, N'@RetentionDays must be 1 or more.', 1;
    IF @RoleId IS NULL
        THROW 51801, N'Role CopilotPerformanceReviewer is missing. Run script 03 live first.', 1;
    IF @SourceId IS NULL
        THROW 51802, N'dbo.sp_BlitzFirst is missing from DBAdmin.', 1;
    IF (SELECT COUNT(*) FROM sys.parameters WHERE object_id = @SourceId AND name IN
            (N'@OutputTableName', N'@OutputTableNameFileStats', N'@OutputTableNamePerfmonStats', N'@OutputTableNameWaitStats')) <> 4
       OR NOT EXISTS (SELECT 1 FROM sys.sql_modules WHERE object_id = @SourceId
                      AND CHARINDEX(N'(@OutputTableName, 2, 2) = ''##''', definition) > 0)
        THROW 51803, N'This version of sp_BlitzFirst cannot save to global temporary tables. Upgrade it first.', 1;
    IF @WrapperId IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.sql_modules
        WHERE object_id = @WrapperId AND definition LIKE N'%GHCP-PACKAGE:BLITZFIRST%')
        THROW 51804, N'usp_GHCP_CaptureBlitzFirst exists but was not created by this package. Review it first.', 1;

    -----------------------------------------------------------------------------------
    -- 1. Tables, each with SELECT for Copilot
    -----------------------------------------------------------------------------------
    DECLARE TableCursor CURSOR LOCAL STATIC FORWARD_ONLY FOR SELECT TableName, ColumnList, CreateSql FROM @Tables;
    OPEN TableCursor;
    FETCH NEXT FROM TableCursor INTO @Table, @Columns, @DDL;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @Step = N'Table dbo.' + @Table;
        IF OBJECT_ID(N'dbo.' + QUOTENAME(@Table)) IS NULL
        BEGIN
            IF @WhatIf = 1
                INSERT @Log (StepName, Status, Details, TransactionOutcome)
                VALUES (@Step, N'WOULD_ADD', N'Would create.', N'NONE');
            ELSE
            BEGIN
                EXEC sys.sp_executesql @DDL;
                INSERT @Log (StepName, Status, Details, TransactionOutcome)
                VALUES (@Step, N'ADDED', N'Created.', N'COMMITTED');
            END;
        END
        ELSE
        BEGIN
            -- An existing table must have every column this script fills
            SET @Missing = NULL;
            SET @SQL = N'SELECT TOP (0) ' + @Columns + N' FROM dbo.' + QUOTENAME(@Table) + N';';
            BEGIN TRY
                EXEC sys.sp_executesql @SQL;
            END TRY
            BEGIN CATCH
                SET @Missing = ERROR_MESSAGE();
            END CATCH;
            IF @Missing IS NOT NULL OR ISNULL(OBJECTPROPERTY(OBJECT_ID(N'dbo.' + QUOTENAME(@Table)), 'OwnerId'), -1) <> 1
            BEGIN
                SET @ErrorText = LEFT(N'dbo.' + @Table + N' already exists but does not fit: '
                               + ISNULL(@Missing, N'it is not owned by dbo.'), 2000);
                THROW 51805, @ErrorText, 1;
            END;
            INSERT @Log (StepName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'EXISTS', N'Already in place. Its rows older than the retention period will be deleted on the next run.', N'NONE');
        END;

        IF EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 1 AND minor_id = 0 AND permission_name = N'SELECT'
                   AND state IN ('G','W') AND grantee_principal_id = @RoleId AND major_id = OBJECT_ID(N'dbo.' + QUOTENAME(@Table)))
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'EXISTS', N'Already granted.', N'NONE');
        ELSE IF @WhatIf = 1
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'WOULD_ADD', N'Would grant.', N'NONE');
        ELSE
        BEGIN
            SET @SQL = N'GRANT SELECT ON OBJECT::dbo.' + QUOTENAME(@Table) + N' TO [CopilotPerformanceReviewer];';
            EXEC sys.sp_executesql @SQL;
            INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
            VALUES (@Step, N'CopilotPerformanceReviewer', N'SELECT', N'ADDED', N'Granted.', N'COMMITTED');
        END;
        FETCH NEXT FROM TableCursor INTO @Table, @Columns, @DDL;
    END;
    CLOSE TableCursor; DEALLOCATE TableCursor;

    -----------------------------------------------------------------------------------
    -- 2. Procedure
    -----------------------------------------------------------------------------------
    SET @Step = N'Capture procedure';
    SET @Body = N'BEGIN
    SET NOCOUNT ON;

    -- A new random name for every run, so two people can run this at the same time
    DECLARE @Run nvarchar(40) = REPLACE(CONVERT(nvarchar(36), NEWID()), N''-'', N'''');
    DECLARE @F nvarchar(128) = N''##GHCP_BF_Findings_'' + @Run, @W nvarchar(128) = N''##GHCP_BF_Waits_'' + @Run,
            @S nvarchar(128) = N''##GHCP_BF_Files_'' + @Run,    @P nvarchar(128) = N''##GHCP_BF_Perfmon_'' + @Run;
    DECLARE @SQL nvarchar(max), @Message nvarchar(2048), @CheckDate datetimeoffset;

    -- Returns the findings to the caller. Takes about 5 seconds, because it compares two samples.
    EXEC dbo.sp_BlitzFirst @OutputTableName = @F, @OutputTableNameWaitStats = @W,
         @OutputTableNameFileStats = @S, @OutputTableNamePerfmonStats = @P;

    BEGIN TRY
        IF OBJECT_ID(N''tempdb..'' + @F) IS NULL OR OBJECT_ID(N''tempdb..'' + @W) IS NULL
           OR OBJECT_ID(N''tempdb..'' + @S) IS NULL OR OBJECT_ID(N''tempdb..'' + @P) IS NULL
            THROW 51850, N''sp_BlitzFirst did not produce all four result tables.'', 1;

        SELECT TOP (0) {F} INTO #F FROM dbo.BlitzFirst;
        SELECT TOP (0) {W} INTO #W FROM dbo.BlitzFirst_WaitStats;
        SELECT TOP (0) {S} INTO #S FROM dbo.BlitzFirst_FileStats;
        SELECT TOP (0) {P} INTO #P FROM dbo.BlitzFirst_PerfmonStats;
        SET @SQL = N''INSERT #F SELECT {F} FROM '' + QUOTENAME(@F) + N'';
                     INSERT #W SELECT {W} FROM '' + QUOTENAME(@W) + N'';
                     INSERT #S SELECT {S} FROM '' + QUOTENAME(@S) + N'';
                     INSERT #P SELECT {P} FROM '' + QUOTENAME(@P) + N'';'';
        EXEC sys.sp_executesql @SQL;

        -- Static INSERTs: allowed through ownership chaining, not through a caller permission.
        -- One transaction, so a run is saved completely or not at all.
        BEGIN TRANSACTION;
        INSERT dbo.BlitzFirst ({F}) SELECT {F} FROM #F;
        INSERT dbo.BlitzFirst_WaitStats ({W}) SELECT {W} FROM #W;
        INSERT dbo.BlitzFirst_FileStats ({S}) SELECT {S} FROM #S;
        INSERT dbo.BlitzFirst_PerfmonStats ({P}) SELECT {P} FROM #P;
        COMMIT TRANSACTION;

        SELECT @CheckDate = MAX(CheckDate) FROM #F;
        SELECT N''Saved. Use this CheckDate to look at the run again.'' AS CaptureStatus, @CheckDate AS CheckDate;
    END TRY
    BEGIN CATCH
        SET @Message = ERROR_MESSAGE();
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        RAISERROR(N''The findings were returned but NOT saved: %s'', 16, 1, @Message);
    END CATCH;

    -- Clean up, then apply retention in small batches (at most 20,000 rows per table per run)
    BEGIN TRY
        SET @SQL = N''DROP TABLE IF EXISTS '' + QUOTENAME(@F) + N'', '' + QUOTENAME(@W) + N'', '' + QUOTENAME(@S) + N'', '' + QUOTENAME(@P) + N'';'';
        EXEC sys.sp_executesql @SQL;

        DECLARE @Cutoff datetimeoffset = DATEADD(DAY, -{Days}, SYSDATETIMEOFFSET()), @Deleted int = 1, @Batch int = 0;
        WHILE @Deleted > 0 AND @Batch < 20
        BEGIN
            DELETE TOP (1000) FROM dbo.BlitzFirst WHERE CheckDate < @Cutoff;
            SET @Deleted = @@ROWCOUNT;
            DELETE TOP (1000) FROM dbo.BlitzFirst_WaitStats WHERE CheckDate < @Cutoff;
            SET @Deleted = @Deleted + @@ROWCOUNT;
            DELETE TOP (1000) FROM dbo.BlitzFirst_FileStats WHERE CheckDate < @Cutoff;
            SET @Deleted = @Deleted + @@ROWCOUNT;
            DELETE TOP (1000) FROM dbo.BlitzFirst_PerfmonStats WHERE CheckDate < @Cutoff;
            SET @Deleted = @Deleted + @@ROWCOUNT;
            SET @Batch = @Batch + 1;
        END;
    END TRY
    BEGIN CATCH
        SET @Message = ERROR_MESSAGE();
        RAISERROR(N''Cleanup did not finish: %s'', 0, 1, @Message) WITH NOWAIT;
    END CATCH;
END;';
    SELECT @Body = REPLACE(@Body, N'{F}', ColumnList) FROM @Tables WHERE TableName = N'BlitzFirst';
    SELECT @Body = REPLACE(@Body, N'{W}', ColumnList) FROM @Tables WHERE TableName = N'BlitzFirst_WaitStats';
    SELECT @Body = REPLACE(@Body, N'{S}', ColumnList) FROM @Tables WHERE TableName = N'BlitzFirst_FileStats';
    SELECT @Body = REPLACE(@Body, N'{P}', ColumnList) FROM @Tables WHERE TableName = N'BlitzFirst_PerfmonStats';
    SET @Body = REPLACE(@Body, N'{Days}', CONVERT(nvarchar(10), @RetentionDays));
    SET @Hash = CONVERT(nvarchar(100), HASHBYTES('SHA2_256', REPLACE(@Body, NCHAR(13), N'')), 1);
    SET @Definition = N'PROCEDURE dbo.usp_GHCP_CaptureBlitzFirst
AS
/*
  GHCP-PACKAGE:BLITZFIRST POC
  Generated by 08_GitHubCopilot_BlitzFirst_Capture.sql. Do not edit; rerun that script.
  Purpose  : runs sp_BlitzFirst, saves the results in DBAdmin and returns them to Copilot.
  Security : takes no parameters and runs as the caller, who needs server-state permission.
  BodyHash : ' + @Hash + N'
*/
' + @Body;

    IF EXISTS (SELECT 1 FROM sys.sql_modules WHERE object_id = @WrapperId AND CHARINDEX(@Hash, definition) > 0)
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'EXISTS', N'The procedure is already current.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'WOULD_ADD', CASE WHEN @WrapperId IS NULL THEN N'Would create' ELSE N'Would update' END
                + N' the procedure. See ProposedDefinition.', N'NONE');
    ELSE
    BEGIN
        SET @SQL = CASE WHEN @WrapperId IS NULL THEN N'CREATE ' ELSE N'ALTER ' END + @Definition;
        EXEC sys.sp_executesql @SQL;
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'ADDED', CASE WHEN @WrapperId IS NULL THEN N'Created.' ELSE N'Updated.' END, N'COMMITTED');
    END;

    SET @Step = N'EXECUTE on capture procedure';
    IF EXISTS (SELECT 1 FROM sys.database_permissions
               WHERE class = 1 AND major_id = OBJECT_ID(N'dbo.usp_GHCP_CaptureBlitzFirst')
                 AND grantee_principal_id = @RoleId AND permission_name = N'EXECUTE' AND state IN ('G','W'))
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'EXECUTE', N'EXISTS', N'Already granted.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'EXECUTE', N'WOULD_ADD', N'Would grant.', N'NONE');
    ELSE
    BEGIN
        EXEC (N'GRANT EXECUTE ON OBJECT::dbo.usp_GHCP_CaptureBlitzFirst TO [CopilotPerformanceReviewer];');
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'EXECUTE', N'ADDED', N'Granted.', N'COMMITTED');
    END;
END TRY
BEGIN CATCH
    SET @ErrorNumber = ERROR_NUMBER(); SET @ErrorText = ERROR_MESSAGE();
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    INSERT @Log (StepName, Status, Details, ErrorNumber, TransactionOutcome)
    VALUES (@Step, N'FAILED', @ErrorText, @ErrorNumber, N'ROLLED_BACK');
END CATCH;

SELECT StepName, TargetPrincipal, PermissionName, Status, Details, ErrorNumber FROM @Log ORDER BY LogID;
IF @WhatIf = 1 AND @Definition IS NOT NULL
    SELECT N'CREATE ' + @Definition AS ProposedDefinition;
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
    RAISERROR(N'[SUCCESS] Script 08 finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
