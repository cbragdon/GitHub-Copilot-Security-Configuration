/*
  Check whether Copilot can switch to GHCP_Diagnostics and use it
  Status: PROOF OF CONCEPT troubleshooting. Non-production only.

  Run in a normal SSMS query window, signed in as the PERSON who has the problem in Copilot,
  not as a sysadmin. This script changes nothing.
*/
USE [DBAdmin];
GO
SET NOCOUNT ON;
DECLARE @r TABLE (Seq int IDENTITY(1,1), CheckName nvarchar(100), Result nvarchar(max));
DECLARE @Who sysname, @Ok bit = 0, @Err nvarchar(2100), @Waits nvarchar(2100), @Exec int, @Sql nvarchar(max);
DECLARE @Trust bit = (SELECT is_trustworthy_on FROM sys.databases WHERE name = N'DBAdmin');

BEGIN TRY       -- the switch SSMS makes; it ends when the inner batch ends
    SET @Sql = N'EXECUTE AS USER = N''GHCP_Diagnostics'';
        DECLARE @n int;
        SELECT @w = SUSER_SNAME(), @x = HAS_PERMS_BY_NAME(N''dbo.sp_WhoIsActive'', ''OBJECT'', ''EXECUTE'');
        BEGIN TRY SELECT @n = COUNT(*) FROM sys.dm_os_wait_stats; SET @s = N''Yes''; END TRY
        BEGIN CATCH SET @s = N''No. Msg '' + CONVERT(nvarchar(10), ERROR_NUMBER()); END CATCH;
        REVERT;';
    EXEC sys.sp_executesql @Sql, N'@w sysname OUTPUT, @s nvarchar(2100) OUTPUT, @x int OUTPUT', @w = @Who OUTPUT, @s = @Waits OUTPUT, @x = @Exec OUTPUT;
    SET @Ok = 1;
END TRY
BEGIN CATCH
    SET @Err = N'Msg ' + CONVERT(nvarchar(10), ERROR_NUMBER()) + N': ' + ERROR_MESSAGE();
END CATCH;

INSERT @r (CheckName, Result) VALUES
(N'CONCLUSION', CASE
    WHEN @Ok = 0 THEN N'You cannot switch to the Copilot user. Check script 02 for your group.'
    WHEN @Waits <> N'Yes' THEN N'The switch works, but without server-wide access. Run script 02A, then check script 03.'
    WHEN ISNULL(@Exec, 0) <> 1 THEN N'The switch works, but the tools are not granted. Check script 03.'
    WHEN IS_SRVROLEMEMBER('sysadmin') = 1 THEN N'It works, but you are a sysadmin. Rerun as a normal member of an approved group.'
    ELSE N'Our setup works for you. If Copilot still fails, make sure it is connected to DBAdmin, then run the trace script.' END),
(N'Server', CONVERT(nvarchar(128), SERVERPROPERTY('ServerName'))),
(N'You are signed in as', ORIGINAL_LOGIN() + CASE WHEN IS_SRVROLEMEMBER('sysadmin') = 1 THEN N' (sysadmin)' ELSE N' (not sysadmin)' END),
(N'Switch to GHCP_Diagnostics', CASE @Ok WHEN 1 THEN N'Works. Ran as ' + @Who ELSE @Err END),
(N'Server-wide access', ISNULL(@Waits, N'Not tested')),
(N'Can run sp_WhoIsActive', CASE WHEN @Ok = 0 THEN N'Not tested' WHEN @Exec = 1 THEN N'Yes' ELSE N'No' END),
(N'DBAdmin is trusted', CASE @Trust WHEN 1 THEN N'Yes' ELSE N'No. Run script 02A' END),
(N'Copilot setting in DBAdmin', ISNULL((SELECT LEFT(REPLACE(REPLACE(CONVERT(nvarchar(max), value), NCHAR(13), N''), NCHAR(10), N' | '), 60)
    FROM sys.extended_properties WHERE class = 0 AND name = N'CONSTITUTION.md'), N'None. Run script 05'));
SELECT CheckName, Result FROM @r ORDER BY Seq;
GO
