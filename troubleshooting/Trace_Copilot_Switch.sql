/*
  Show exactly which statement SSMS sends when Copilot switches accounts
  Status: PROOF OF CONCEPT troubleshooting. Non-production only. Run as a sysadmin.

  Creates one small Extended Events session that keeps its data in memory. It records only
  statements that mention GHCP_Diagnostics, and errors 15517 and 15406.

  1. Run STEP 1.
  2. In Copilot, ask for the same thing that failed.
  3. Run STEP 2 and copy the results.
  4. Run STEP 3 to remove the session.
*/

-- ===== STEP 1: start =====
IF EXISTS (SELECT 1 FROM sys.server_event_sessions WHERE name = N'GHCP_SwitchTrace')
    DROP EVENT SESSION [GHCP_SwitchTrace] ON SERVER;
CREATE EVENT SESSION [GHCP_SwitchTrace] ON SERVER
ADD EVENT sqlserver.sql_batch_starting
    (ACTION (sqlserver.client_app_name, sqlserver.database_name, sqlserver.session_id)
     WHERE sqlserver.like_i_sql_unicode_string(batch_text, N'%GHCP_Diagnostics%')),
ADD EVENT sqlserver.rpc_starting
    (ACTION (sqlserver.client_app_name, sqlserver.database_name, sqlserver.session_id)
     WHERE sqlserver.like_i_sql_unicode_string(statement, N'%GHCP_Diagnostics%')),
ADD EVENT sqlserver.error_reported
    (ACTION (sqlserver.client_app_name, sqlserver.database_name, sqlserver.session_id, sqlserver.sql_text)
     WHERE error_number = 15517 OR error_number = 15406)
ADD TARGET package0.ring_buffer (SET max_memory = 1024)
WITH (EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS, MAX_DISPATCH_LATENCY = 1 SECONDS);
ALTER EVENT SESSION [GHCP_SwitchTrace] ON SERVER STATE = START;
GO

/*
-- ===== STEP 2: read =====
SELECT n.value('(@timestamp)[1]', 'datetime2(3)') AS TimeUTC,
       n.value('(@name)[1]', 'nvarchar(60)') AS EventName,
       n.value('(action[@name="session_id"]/value)[1]', 'int') AS SessionId,
       n.value('(action[@name="client_app_name"]/value)[1]', 'nvarchar(200)') AS AppName,
       n.value('(action[@name="database_name"]/value)[1]', 'nvarchar(128)') AS DatabaseName,
       n.value('(data[@name="error_number"]/value)[1]', 'int') AS ErrorNumber,
       COALESCE(n.value('(data[@name="batch_text"]/value)[1]', 'nvarchar(max)'),
                n.value('(data[@name="statement"]/value)[1]', 'nvarchar(max)'),
                n.value('(action[@name="sql_text"]/value)[1]', 'nvarchar(max)')) AS SqlText
FROM (SELECT CONVERT(xml, t.target_data) AS x
      FROM sys.dm_xe_sessions s
      JOIN sys.dm_xe_session_targets t ON t.event_session_address = s.address
      WHERE s.name = N'GHCP_SwitchTrace' AND t.target_name = N'ring_buffer') d
CROSS APPLY d.x.nodes('/RingBufferTarget/event') e(n)
ORDER BY TimeUTC;

-- ===== STEP 3: remove =====
DROP EVENT SESSION [GHCP_SwitchTrace] ON SERVER;
*/
