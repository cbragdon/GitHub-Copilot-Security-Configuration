/*
  GitHub Copilot Security - 04 Capture Procedure
  Status  : PROOF OF CONCEPT - in design and testing. Not approved for production.
            It becomes v1 once it passes the test requirements in the README.
  Platform: SQL Server 2016+ / Azure SQL Managed Instance

  What it does
    Creates dbo.usp_GHCP_CaptureWhoIsActive in DBAdmin and lets Copilot run it. Each run:
      1. runs dbo.sp_WhoIsActive
      2. saves the rows in dbo.WhoIsActiveCapture
      3. returns the rows to Copilot, without the large query_plan column
      4. deletes rows older than the retention period from dbo.WhoIsActiveCapture

  Why Copilot needs no INSERT permission
    The procedure and the table have the same owner (dbo), so SQL Server does not check the
    caller's permission for the INSERT and DELETE inside the procedure. This is ownership
    chaining. It does not cover dynamic SQL, and sp_WhoIsActive writes with dynamic SQL, so
    the rows go to a temporary table first. No certificate or EXECUTE AS is used.

  How it fits your existing table
    The script reads the table's columns and turns on only the sp_WhoIsActive options needed
    to fill them. For example, plans are collected only if the table has query_plan. It then
    tests the insert with zero rows before creating anything.

  RETENTION WARNING
    The delete applies to EVERY row older than the limit, including rows saved by other
    processes. The preview shows how many rows the first run would delete.

  Copilot can also run sp_WhoIsActive itself (script 03). Only this procedure saves results.

  Rerun this script after upgrading sp_WhoIsActive or changing the table's columns.

  Requires: scripts 01-03 run live; dbo.sp_WhoIsActive and dbo.WhoIsActiveCapture in DBAdmin.
  Default : @WhatIf = 1 (preview, no changes). Safe to rerun.
*/
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
USE [DBAdmin];
GO
SET NOCOUNT ON;
SET XACT_ABORT ON;

DECLARE @WhatIf bit = 1;             -- 0 = apply the changes
DECLARE @RetentionDays int = 90;     -- rows older than this are deleted on each run

DECLARE @WhatIfInt int = @WhatIf;
DECLARE @ExecutionID uniqueidentifier = NEWID();
DECLARE @ScriptName nvarchar(256) = N'04_GitHubCopilot_Capture_Procedure.sql';
DECLARE @Version nvarchar(20) = N'POC';
DECLARE @NL nchar(2) = NCHAR(13) + NCHAR(10);
DECLARE @TableId int, @ProcId int, @WrapperId int;
DECLARE @SQL nvarchar(max), @Options nvarchar(max), @List varchar(8000), @Schema varchar(max);
DECLARE @Format int, @TempDDL nvarchar(max), @Columns nvarchar(max), @ReturnColumns nvarchar(max);
DECLARE @Body nvarchar(max), @Definition nvarchar(max), @Hash nvarchar(100), @Names nvarchar(max);
DECLARE @OldRows bigint, @ErrorNumber int, @ErrorText nvarchar(2048), @FailedCount int;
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

IF DB_NAME() <> N'DBAdmin' OR OBJECT_ID(N'dbo.GitHubCopilotDeploymentAudit', N'U') IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] DBAdmin or its audit table is missing. Run script 01 live first.', 16, 1);
    RETURN;
END;
RAISERROR(N'[STARTED] %s (WhatIf=%d)', 0, 1, @ScriptName, @WhatIfInt) WITH NOWAIT;

BEGIN TRY
    SET @TableId = OBJECT_ID(N'dbo.WhoIsActiveCapture', N'U');
    SET @ProcId = OBJECT_ID(N'dbo.sp_WhoIsActive', N'P');
    SET @WrapperId = OBJECT_ID(N'dbo.usp_GHCP_CaptureWhoIsActive');
    IF @RetentionDays IS NULL OR @RetentionDays < 1
        THROW 51400, N'@RetentionDays must be 1 or more.', 1;
    IF @TableId IS NULL THROW 51401, N'dbo.WhoIsActiveCapture is missing from DBAdmin.', 1;
    IF @ProcId IS NULL THROW 51402, N'dbo.sp_WhoIsActive is missing from DBAdmin.', 1;
    IF DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer') IS NULL
        THROW 51403, N'Role CopilotPerformanceReviewer is missing. Run script 03 live first.', 1;
    IF ISNULL(OBJECTPROPERTY(@TableId, 'OwnerId'), -1) <> 1 OR ISNULL(OBJECTPROPERTY(@ProcId, 'OwnerId'), -1) <> 1
        THROW 51404, N'The table and sp_WhoIsActive must both be owned by dbo for the save to work without INSERT permission.', 1;
    IF @WrapperId IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.sql_modules
        WHERE object_id = @WrapperId AND definition LIKE N'%GHCP-PACKAGE:CAPTURE%')
        THROW 51405, N'usp_GHCP_CaptureWhoIsActive exists but was not created by this package. Review it first.', 1;
    IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = @TableId AND name = N'collection_time'
                   AND TYPE_NAME(system_type_id) IN (N'datetime', N'datetime2', N'smalldatetime'))
       OR NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = @TableId AND name = N'session_id')
        THROW 51406, N'The table needs session_id and a date-typed collection_time column.', 1;
    IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = @TableId AND name = N'sql_text'
               AND TYPE_NAME(system_type_id) = N'varbinary')
        THROW 51407, N'The table stores compressed sql_text, which this package does not support.', 1;

    -----------------------------------------------------------------------------------
    -- 1. Work out which sp_WhoIsActive options fill the table's columns
    -----------------------------------------------------------------------------------
    SET @Step = N'Match table to sp_WhoIsActive';
    -- Every sp_WhoIsActive output column. OptionName is NULL when no option is needed.
    DECLARE @Known TABLE (ColumnName sysname, OptionName sysname NULL, OptionValue int NULL);
    INSERT @Known VALUES
      (N'session_id',NULL,NULL),(N'dd hh:mm:ss.mss',NULL,NULL),
      (N'dd hh:mm:ss.mss (avg)',N'@get_avg_time',1),(N'avg_elapsed_time',N'@get_avg_time',1),
      (N'physical_io',N'@get_task_info',2),(N'reads',NULL,NULL),(N'physical_reads',NULL,NULL),
      (N'writes',NULL,NULL),(N'tempdb_allocations',NULL,NULL),(N'tempdb_current',NULL,NULL),
      (N'CPU',NULL,NULL),(N'context_switches',N'@get_task_info',2),(N'used_memory',NULL,NULL),
      (N'max_used_memory',N'@get_memory_info',1),(N'requested_memory',N'@get_memory_info',1),
      (N'granted_memory',N'@get_memory_info',1),(N'memory_info',N'@get_memory_info',1),
      (N'physical_io_delta',N'@delta_interval',5),(N'physical_io_delta',N'@get_task_info',2),
      (N'reads_delta',N'@delta_interval',5),(N'physical_reads_delta',N'@delta_interval',5),
      (N'writes_delta',N'@delta_interval',5),(N'tempdb_allocations_delta',N'@delta_interval',5),
      (N'tempdb_current_delta',N'@delta_interval',5),(N'CPU_delta',N'@delta_interval',5),
      (N'context_switches_delta',N'@delta_interval',5),(N'context_switches_delta',N'@get_task_info',2),
      (N'used_memory_delta',N'@delta_interval',5),(N'max_used_memory_delta',N'@delta_interval',5),
      (N'max_used_memory_delta',N'@get_memory_info',1),(N'tasks',N'@get_task_info',2),
      (N'status',NULL,NULL),(N'wait_info',N'@get_task_info',1),(N'locks',N'@get_locks',1),
      (N'tran_start_time',N'@get_transaction_info',1),(N'tran_log_writes',N'@get_transaction_info',1),
      (N'implicit_tran',N'@get_transaction_info',1),(N'open_tran_count',NULL,NULL),
      (N'sql_command',N'@get_outer_command',1),(N'sql_text',NULL,NULL),(N'query_plan',N'@get_plans',1),
      (N'blocking_session_id',N'@get_task_info',1),(N'blocked_session_count',N'@find_block_leaders',1),
      (N'percent_complete',NULL,NULL),(N'host_name',NULL,NULL),(N'login_name',NULL,NULL),
      (N'database_name',NULL,NULL),(N'program_name',NULL,NULL),(N'additional_info',N'@get_additional_info',1),
      (N'start_time',NULL,NULL),(N'login_time',NULL,NULL),(N'request_id',NULL,NULL),
      (N'collection_time',NULL,NULL);

    DECLARE @Table TABLE (ColumnId int PRIMARY KEY, ColumnName sysname, IsRequired bit, IsWritable bit);
    INSERT @Table
    SELECT column_id, name,
           CASE WHEN is_nullable = 0 AND default_object_id = 0 AND is_identity = 0
                 AND is_computed = 0 AND TYPE_NAME(system_type_id) <> N'timestamp' THEN 1 ELSE 0 END,
           CASE WHEN is_identity = 1 OR is_computed = 1 THEN 0 ELSE 1 END
    FROM sys.columns WHERE object_id = @TableId;

    -- Formatted output stores numbers as text. Follow whichever style the table uses.
    SET @Format = CASE WHEN EXISTS
        (SELECT 1 FROM sys.columns WHERE object_id = @TableId
          AND (name LIKE N'dd hh:mm:ss.mss%'
               OR (name IN (N'CPU', N'reads', N'writes') AND TYPE_NAME(system_type_id) LIKE N'%char')))
        THEN 1 ELSE 0 END;

    SET @Options = N'@format_output = ' + CONVERT(nvarchar(10), @Format) + ISNULL(
        (SELECT N', ' + k.OptionName + N' = ' + CONVERT(nvarchar(10), MAX(k.OptionValue))
         FROM @Known k
         JOIN @Table t ON t.ColumnName = k.ColumnName AND t.IsWritable = 1
         JOIN sys.parameters p ON p.object_id = @ProcId AND p.name = k.OptionName  -- option exists in this version
         GROUP BY k.OptionName ORDER BY k.OptionName
         FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), N'');
    SET @List = CONVERT(varchar(8000),
        (SELECT QUOTENAME(t.ColumnName) FROM @Table t
         WHERE t.IsWritable = 1 AND EXISTS (SELECT 1 FROM @Known k WHERE k.ColumnName = t.ColumnName)
         ORDER BY t.ColumnId FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'));

    -- Ask the installed version for its exact output structure. This collects no data.
    SET @SQL = N'EXEC dbo.sp_WhoIsActive ' + @Options
             + N', @output_column_list = @l, @return_schema = 1, @schema = @s OUTPUT;';
    EXEC sys.sp_executesql @SQL, N'@l varchar(8000), @s varchar(max) OUTPUT', @l = @List, @s = @Schema OUTPUT;
    IF @Schema IS NULL OR CHARINDEX('<table_name>', @Schema) = 0
        THROW 51408, N'sp_WhoIsActive did not return its output structure. Check the installed version.', 1;
    SET @TempDDL = REPLACE(CONVERT(nvarchar(max), @Schema), N'<table_name>', N'#GHCP_Capture');

    SELECT @Columns = STUFF((SELECT N', ' + QUOTENAME(t.ColumnName) FROM @Table t
        WHERE t.IsWritable = 1 AND CHARINDEX(QUOTENAME(t.ColumnName) + N' ', @TempDDL) > 0
        ORDER BY t.ColumnId FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');
    SELECT @ReturnColumns = STUFF((SELECT N', ' + QUOTENAME(t.ColumnName) FROM @Table t
        WHERE t.IsWritable = 1 AND t.ColumnName <> N'query_plan'
          AND CHARINDEX(QUOTENAME(t.ColumnName) + N' ', @TempDDL) > 0
        ORDER BY t.ColumnId FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');

    -- Columns the capture cannot fill
    SELECT @Names = STUFF((SELECT N', ' + t.ColumnName FROM @Table t
        WHERE t.IsRequired = 1 AND CHARINDEX(QUOTENAME(t.ColumnName) + N' ', @TempDDL) = 0
        FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');
    IF @Names IS NOT NULL
    BEGIN
        SET @ErrorText = LEFT(N'These NOT NULL columns have no default and cannot be filled: ' + @Names, 2000);
        THROW 51409, @ErrorText, 1;
    END;
    SELECT @Names = STUFF((SELECT N', ' + t.ColumnName FROM @Table t
        WHERE t.IsWritable = 1 AND CHARINDEX(QUOTENAME(t.ColumnName) + N' ', @TempDDL) = 0
        FOR XML PATH(''), TYPE).value(N'.', N'nvarchar(max)'), 1, 2, N'');
    IF @Names IS NOT NULL
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'WARNING', N'These columns are left to NULL or their default: ' + @Names, N'NONE');
    IF NOT EXISTS (SELECT 1 FROM @Table WHERE ColumnName = N'blocking_session_id')
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'WARNING', N'The table has no blocking_session_id column, so blocking cannot be analyzed from it.', N'NONE');

    -- Zero-row insert: proves the column names and data types are compatible.
    SET @SQL = @TempDDL + @NL + N'INSERT dbo.WhoIsActiveCapture (' + @Columns + N') SELECT ' + @Columns
             + N' FROM #GHCP_Capture WHERE 1 = 0;';
    EXEC sys.sp_executesql @SQL;
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (@Step, N'VALIDATED', N'Structure is compatible. Options: ' + @Options, N'NONE');

    SET @SQL = N'SELECT @n = COUNT_BIG(*) FROM dbo.WhoIsActiveCapture WHERE collection_time < DATEADD(DAY, -@d, GETDATE());';
    EXEC sys.sp_executesql @SQL, N'@d int, @n bigint OUTPUT', @d = @RetentionDays, @n = @OldRows OUTPUT;
    INSERT @Log (StepName, Status, Details, TransactionOutcome)
    VALUES (N'Retention', CASE WHEN @OldRows > 0 THEN N'WARNING' ELSE N'VALIDATED' END,
            CONVERT(nvarchar(20), @OldRows) + N' existing row(s) are older than '
            + CONVERT(nvarchar(10), @RetentionDays) + N' days and will be deleted by the next capture(s).', N'NONE');

    -----------------------------------------------------------------------------------
    -- 2. Build the procedure
    -----------------------------------------------------------------------------------
    SET @Step = N'Capture procedure';
    SET @Body = N'BEGIN
    SET NOCOUNT ON;

    -- Same structure as the output of the installed sp_WhoIsActive
    ' + @TempDDL + N'

    EXEC dbo.sp_WhoIsActive ' + @Options + N',
         @output_column_list = ''' + REPLACE(@List, '''', '''''') + N''',
         @destination_table = ''#GHCP_Capture'';

    -- Static INSERT: allowed through ownership chaining, not through a caller permission
    INSERT dbo.WhoIsActiveCapture (' + @Columns + N')
    SELECT ' + @Columns + N'
    FROM #GHCP_Capture;

    SELECT ' + @ReturnColumns + N'
    FROM #GHCP_Capture;

    -- Retention: small batches, at most 20,000 rows per run. A failure here does not
    -- affect the capture that was just saved and returned.
    BEGIN TRY
        DECLARE @Cutoff datetime = DATEADD(DAY, -' + CONVERT(nvarchar(10), @RetentionDays) + N', GETDATE());
        DECLARE @Deleted int = 1, @Batch int = 0;
        WHILE @Deleted > 0 AND @Batch < 20
        BEGIN
            DELETE TOP (1000) FROM dbo.WhoIsActiveCapture WHERE collection_time < @Cutoff;
            SET @Deleted = @@ROWCOUNT;
            SET @Batch = @Batch + 1;
        END;
    END TRY
    BEGIN CATCH
        DECLARE @Message nvarchar(2048) = ERROR_MESSAGE();
        RAISERROR(N''Capture saved, but old rows were not deleted: %s'', 0, 1, @Message) WITH NOWAIT;
    END CATCH;
END;';
    SET @Hash = CONVERT(nvarchar(100), HASHBYTES('SHA2_256', REPLACE(@Body, NCHAR(13), N'')), 1);
    SET @Definition = N'PROCEDURE dbo.usp_GHCP_CaptureWhoIsActive
AS
/*
  GHCP-PACKAGE:CAPTURE POC
  Generated by 04_GitHubCopilot_Capture_Procedure.sql. Do not edit; rerun that script.
  Purpose  : saves one sp_WhoIsActive snapshot and returns it for Copilot to analyze.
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
        SET @Definition = CASE WHEN @WrapperId IS NULL THEN N'CREATE ' ELSE N'ALTER ' END + @Definition;
        EXEC sys.sp_executesql @Definition;
        INSERT @Log (StepName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'ADDED', CASE WHEN @WrapperId IS NULL THEN N'Created.' ELSE N'Updated.' END, N'COMMITTED');
    END;

    -----------------------------------------------------------------------------------
    -- 3. Permission to run it
    -----------------------------------------------------------------------------------
    SET @Step = N'EXECUTE on capture procedure';
    IF EXISTS (SELECT 1 FROM sys.database_permissions
               WHERE class = 1 AND major_id = OBJECT_ID(N'dbo.usp_GHCP_CaptureWhoIsActive')
                 AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'CopilotPerformanceReviewer')
                 AND permission_name = N'EXECUTE' AND state IN ('G','W'))
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'EXECUTE', N'EXISTS', N'Already granted.', N'NONE');
    ELSE IF @WhatIf = 1
        INSERT @Log (StepName, TargetPrincipal, PermissionName, Status, Details, TransactionOutcome)
        VALUES (@Step, N'CopilotPerformanceReviewer', N'EXECUTE', N'WOULD_ADD', N'Would grant.', N'NONE');
    ELSE
    BEGIN
        EXEC (N'GRANT EXECUTE ON OBJECT::dbo.usp_GHCP_CaptureWhoIsActive TO [CopilotPerformanceReviewer];');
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
    RAISERROR(N'[SUCCESS] Script 04 finished (WhatIf=%d).', 0, 1, @WhatIfInt) WITH NOWAIT;
GO
