/*
  Can Copilot get server-wide access through a database user?
  Status: PROOF OF CONCEPT test. Non-production only. Run the whole file as a sysadmin.

  Why: SSMS switches Copilot with EXECUTE AS USER. A database user normally loses server-wide
  permissions. Microsoft documents one exception: a database marked TRUSTWORTHY whose owner has
  AUTHENTICATE SERVER. This tests that exception without touching DBAdmin.

  It creates a temporary database (GHCP_SwitchTest) and a temporary disabled login
  (GHCP_TestOwner), runs three rounds, shows the results, and removes both at the end.
  sp_WhoIsActive output also appears for each round where it works.
*/
USE [master];
GO
SET NOCOUNT ON;
IF IS_SRVROLEMEMBER('sysadmin') <> 1 OR DB_ID(N'GHCP_SwitchTest') IS NOT NULL
   OR SUSER_ID(N'GHCP_TestOwner') IS NOT NULL OR SUSER_ID(N'GHCP_Diagnostics') IS NULL
   OR OBJECT_ID(N'DBAdmin.dbo.sp_WhoIsActive', N'P') IS NULL
BEGIN
    RAISERROR(N'[BLOCKED] Needs a sysadmin, the GHCP_Diagnostics login and DBAdmin.dbo.sp_WhoIsActive. GHCP_SwitchTest and GHCP_TestOwner must not exist yet.', 16, 1);
    SET NOEXEC ON;      -- skip everything below, including the cleanup
END;
GO
CREATE DATABASE [GHCP_SwitchTest];
GO
DECLARE @Sql nvarchar(max) = N'CREATE LOGIN [GHCP_TestOwner] WITH PASSWORD = N'''
    + CONVERT(nvarchar(64), CRYPT_GEN_RANDOM(32), 2) + N'aZ9!''; ALTER LOGIN [GHCP_TestOwner] DISABLE;
    GRANT AUTHENTICATE SERVER TO [GHCP_TestOwner];';
EXEC sys.sp_executesql @Sql;
GO
USE [GHCP_SwitchTest];
GO
-- model may already have given this database a user for the login (script 05), so rename that one.
IF DATABASE_PRINCIPAL_ID(N'GHCP_Diagnostics_User') IS NOT NULL
    ALTER USER [GHCP_Diagnostics_User] WITH NAME = [GHCP_Diagnostics];
ELSE
    CREATE USER [GHCP_Diagnostics] FOR LOGIN [GHCP_Diagnostics];
GO
SET NOCOUNT ON;
DECLARE @r TABLE (RoundNo int, Setup nvarchar(100), ServerWaitStats nvarchar(400), RunWhoIsActive nvarchar(400), ReadDBAdmin nvarchar(400), ReadAppTable nvarchar(400));
DECLARE @Round int = 1, @Setup nvarchar(100), @a nvarchar(400), @b nvarchar(400), @c nvarchar(400), @d nvarchar(400);
DECLARE @SaName sysname = SUSER_SNAME(0x01), @Sql nvarchar(max);
DECLARE @Test nvarchar(max) = N'
EXECUTE AS USER = N''GHCP_Diagnostics'';
DECLARE @n bigint;
BEGIN TRY SELECT @n = COUNT(*) FROM sys.dm_os_wait_stats; SET @a = N''Works''; END TRY
BEGIN CATCH SET @a = N''Refused, Msg '' + CONVERT(nvarchar(10), ERROR_NUMBER()); END CATCH;
BEGIN TRY EXEC DBAdmin.dbo.sp_WhoIsActive; SET @b = N''Works''; END TRY
BEGIN CATCH SET @b = N''Refused, Msg '' + CONVERT(nvarchar(10), ERROR_NUMBER()); END CATCH;
BEGIN TRY EXEC sys.sp_executesql N''SELECT @n = COUNT(*) FROM DBAdmin.dbo.WhoIsActiveCapture;'', N''@n bigint OUTPUT'', @n OUTPUT; SET @c = N''Works''; END TRY
BEGIN CATCH SET @c = N''Refused, Msg '' + CONVERT(nvarchar(10), ERROR_NUMBER()); END CATCH;
BEGIN TRY EXEC sys.sp_executesql N''SELECT @n = COUNT(*) FROM AdventureWorks2019.Person.Person;'', N''@n bigint OUTPUT'', @n OUTPUT; SET @d = N''READABLE - this should be refused''; END TRY
BEGIN CATCH SET @d = CASE WHEN ERROR_NUMBER() = 208 THEN N''Not tested, table not found'' ELSE N''Refused, Msg '' + CONVERT(nvarchar(10), ERROR_NUMBER()) END; END CATCH;
REVERT;';

WHILE @Round <= 3
BEGIN
    IF @Round = 1
    BEGIN
        SET @Setup = N'TRUSTWORTHY OFF (normal)';
        SET @Sql = N'ALTER AUTHORIZATION ON DATABASE::[GHCP_SwitchTest] TO ' + QUOTENAME(@SaName) + N';';
        EXEC sys.sp_executesql @Sql;
    END;
    IF @Round = 2
    BEGIN
        SET @Setup = N'TRUSTWORTHY ON, owned by the sa login';
        EXEC sys.sp_executesql N'ALTER DATABASE [GHCP_SwitchTest] SET TRUSTWORTHY ON;';
    END;
    IF @Round = 3
    BEGIN
        SET @Setup = N'TRUSTWORTHY ON, owned by a limited login';
        EXEC sys.sp_executesql N'ALTER AUTHORIZATION ON DATABASE::[GHCP_SwitchTest] TO [GHCP_TestOwner];';
    END;
    SELECT @a = NULL, @b = NULL, @c = NULL, @d = NULL;
    BEGIN TRY
        EXEC sys.sp_executesql @Test, N'@a nvarchar(400) OUTPUT, @b nvarchar(400) OUTPUT, @c nvarchar(400) OUTPUT, @d nvarchar(400) OUTPUT',
             @a OUTPUT, @b OUTPUT, @c OUTPUT, @d OUTPUT;
    END TRY
    BEGIN CATCH
        SET @a = N'Test stopped, Msg ' + CONVERT(nvarchar(10), ERROR_NUMBER()) + N': ' + LEFT(ERROR_MESSAGE(), 300);
    END CATCH;
    INSERT @r VALUES (@Round, @Setup, @a, @b, @c, @d);
    SET @Round += 1;
END;
SELECT * FROM @r ORDER BY RoundNo;

-- Who could misuse the setting if it were turned on for DBAdmin
SELECT N'DBAdmin' AS DatabaseName, SUSER_SNAME(d.owner_sid) AS DatabaseOwner, d.is_trustworthy_on,
       (SELECT COUNT(*) FROM DBAdmin.sys.database_role_members rm
        JOIN DBAdmin.sys.database_principals rl ON rl.principal_id = rm.role_principal_id
        JOIN DBAdmin.sys.database_principals m ON m.principal_id = rm.member_principal_id
        WHERE rl.name IN (N'db_owner', N'db_securityadmin', N'db_accessadmin', N'db_ddladmin') AND m.name <> N'dbo') AS PowerfulRoleMembers
FROM sys.databases d WHERE d.name = N'DBAdmin';
GO
-- Cleanup
USE [master];
GO
IF DB_ID(N'GHCP_SwitchTest') IS NOT NULL DROP DATABASE [GHCP_SwitchTest];
IF SUSER_ID(N'GHCP_TestOwner') IS NOT NULL DROP LOGIN [GHCP_TestOwner];
SELECT CASE WHEN DB_ID(N'GHCP_SwitchTest') IS NULL AND SUSER_ID(N'GHCP_TestOwner') IS NULL
            THEN N'Cleanup finished' ELSE N'Cleanup incomplete: remove GHCP_SwitchTest and GHCP_TestOwner by hand' END AS Cleanup;
GO
SET NOEXEC OFF;
GO
