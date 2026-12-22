/*
  Check why Copilot cannot switch to GHCP_Diagnostics
  Status: PROOF OF CONCEPT troubleshooting. Non-production only.

  Run in a normal SSMS query window, signed in as the SAME PERSON who got the error in Copilot.
  A sysadmin can always switch, so a sysadmin's result does not show a missing grant.
  This script changes nothing.
*/
USE [AdventureWorks2019];   -- the database you were asking Copilot about
GO
SET NOCOUNT ON;
DECLARE @r TABLE (Seq int IDENTITY(1,1), CheckName nvarchar(100), Result nvarchar(max));
DECLARE @Who sysname, @LoginOk bit = 0, @UserOk bit = 0, @LoginErr nvarchar(2100), @UserErr nvarchar(2100);
DECLARE @State int, @Exec int, @Sql nvarchar(max);
DECLARE @CanImp int = HAS_PERMS_BY_NAME(N'GHCP_Diagnostics', 'LOGIN', 'IMPERSONATE');
DECLARE @Visible bit = CASE WHEN EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'GHCP_Diagnostics') THEN 1 ELSE 0 END;
DECLARE @SameNameUser bit = CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'GHCP_Diagnostics') THEN 1 ELSE 0 END;

-- The switch our design needs. It ends by itself when the inner batch ends.
BEGIN TRY
    SET @Sql = N'EXECUTE AS LOGIN = N''GHCP_Diagnostics'';
                 SELECT @w = SUSER_SNAME(), @s = HAS_PERMS_BY_NAME(NULL, NULL, ''VIEW SERVER STATE''),
                        @x = HAS_PERMS_BY_NAME(N''DBAdmin.dbo.sp_QuickieStore'', ''OBJECT'', ''EXECUTE'');
                 REVERT;';
    EXEC sys.sp_executesql @Sql, N'@w sysname OUTPUT, @s int OUTPUT, @x int OUTPUT',
         @w = @Who OUTPUT, @s = @State OUTPUT, @x = @Exec OUTPUT;
    SET @LoginOk = 1;
END TRY
BEGIN CATCH
    SET @LoginErr = N'Msg ' + CONVERT(nvarchar(10), ERROR_NUMBER()) + N': ' + ERROR_MESSAGE();
END CATCH;

-- The switch that gives the message Copilot showed
BEGIN TRY
    EXEC sys.sp_executesql N'EXECUTE AS USER = N''GHCP_Diagnostics''; REVERT;';
    SET @UserOk = 1;
END TRY
BEGIN CATCH
    SET @UserErr = N'Msg ' + CONVERT(nvarchar(10), ERROR_NUMBER()) + N': ' + ERROR_MESSAGE();
END CATCH;

INSERT @r (CheckName, Result) VALUES
(N'CONCLUSION', CASE
    WHEN IS_SRVROLEMEMBER('sysadmin') = 1 AND @LoginOk = 1 THEN N'The login works, but you are a sysadmin. Rerun as a normal member of an approved group, and run the trace script.'
    WHEN @LoginOk = 1 THEN N'Our setup works for you. The problem is how SSMS makes the switch. Run the trace script.'
    WHEN ISNULL(@CanImp, 0) = 0 THEN N'You cannot switch to the login. It is missing, or your group does not have IMPERSONATE. Check script 02.'
    ELSE N'The login switch failed for another reason. See the message below.' END),
(N'Server / database', CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')) + N' / ' + DB_NAME()),
(N'You are signed in as', ORIGINAL_LOGIN() + CASE WHEN IS_SRVROLEMEMBER('sysadmin') = 1 THEN N' (sysadmin)' ELSE N' (not sysadmin)' END),
(N'You can see the login', CASE @Visible WHEN 1 THEN N'Yes' ELSE N'No' END),
(N'You have IMPERSONATE on the login', CASE @CanImp WHEN 1 THEN N'Yes' WHEN 0 THEN N'No' ELSE N'Unknown (login not found)' END),
(N'EXECUTE AS LOGIN', CASE @LoginOk WHEN 1 THEN N'Works. Ran as ' + @Who ELSE @LoginErr END),
(N'  has VIEW SERVER STATE', CASE WHEN @LoginOk = 0 THEN N'Not tested' WHEN @State = 1 THEN N'Yes' ELSE N'No. Check script 03' END),
(N'  can run DBAdmin.dbo.sp_QuickieStore', CASE WHEN @LoginOk = 0 THEN N'Not tested' WHEN @Exec = 1 THEN N'Yes' ELSE N'No. Check script 03' END),
(N'EXECUTE AS USER', CASE @UserOk WHEN 1 THEN N'Works' ELSE @UserErr END),
(N'A database user named GHCP_Diagnostics exists here', CASE @SameNameUser WHEN 1 THEN N'Yes. It should not' ELSE N'No (expected)' END),
(N'Copilot setting in this database', ISNULL((SELECT LEFT(REPLACE(REPLACE(CONVERT(nvarchar(max), value), NCHAR(13), N''), NCHAR(10), N' | '), 60)
    FROM sys.extended_properties WHERE class = 0 AND name = N'CONSTITUTION.md'), N'None'));
SELECT CheckName, Result FROM @r ORDER BY Seq;

-- Groups allowed to switch. A blank list can also mean you are not allowed to see it.
SELECT g.name AS GroupAllowedToSwitch, sp.state_desc,
       CASE WHEN EXISTS (SELECT 1 FROM sys.login_token t WHERE t.sid = g.sid) THEN 'Yes' ELSE 'No' END AS YouAreInIt
FROM sys.server_permissions sp
JOIN sys.server_principals g ON g.principal_id = sp.grantee_principal_id
JOIN sys.server_principals c ON c.principal_id = sp.major_id
WHERE sp.class = 101 AND sp.permission_name = N'IMPERSONATE' AND c.name = N'GHCP_Diagnostics';
GO
