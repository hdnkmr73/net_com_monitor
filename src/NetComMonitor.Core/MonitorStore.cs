using Microsoft.Data.Sqlite;

namespace NetComMonitor.Core;

public interface IPathProtector
{
    string Protect(string plain);
    string Unprotect(string stored);
}

public sealed class PlainPathProtector : IPathProtector
{
    public string Protect(string plain) => plain;
    public string Unprotect(string stored) => stored;
}

public sealed class MonitorStore : IDisposable
{
    public const long SoftLimitBytes = 1024L * 1024 * 1024;
    private readonly string _path;
    private readonly IPathProtector _protector;
    private SqliteConnection? _conn;

    public MonitorStore(string path, IPathProtector? protector = null)
    {
        _path = path;
        _protector = protector ?? new PlainPathProtector();
    }

    public string DatabasePath => _path;

    public void Open()
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(_path));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _conn = new SqliteConnection($"Data Source={_path}");
        _conn.Open();
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS App (
              appId TEXT PRIMARY KEY,
              protectedPath TEXT NOT NULL,
              sha256 TEXT,
              signature TEXT NOT NULL,
              firstSeenUtc TEXT NOT NULL,
              lastSeenUtc TEXT NOT NULL,
              displayName TEXT NOT NULL,
              temporaryId INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS FlowMinute (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              minuteUtc TEXT NOT NULL,
              appId TEXT NOT NULL,
              localIp TEXT NOT NULL,
              localPort INTEGER NOT NULL,
              remoteIp TEXT NOT NULL,
              remotePort INTEGER NOT NULL,
              protocol TEXT NOT NULL,
              direction TEXT NOT NULL,
              sentBytes INTEGER NOT NULL,
              recvBytes INTEGER NOT NULL,
              mode TEXT NOT NULL,
              gap INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_flow_time ON FlowMinute(minuteUtc);
            CREATE INDEX IF NOT EXISTS idx_flow_app ON FlowMinute(appId);
            CREATE INDEX IF NOT EXISTS idx_flow_remote ON FlowMinute(remoteIp);
            CREATE TABLE IF NOT EXISTS Alert (
              alertId TEXT PRIMARY KEY,
              appId TEXT NOT NULL,
              appName TEXT NOT NULL,
              rule TEXT NOT NULL,
              ruleVersion INTEGER NOT NULL,
              priority TEXT NOT NULL,
              status TEXT NOT NULL,
              firstAtUtc TEXT NOT NULL,
              lastAtUtc TEXT NOT NULL,
              count INTEGER NOT NULL,
              observedValue REAL NOT NULL,
              compareValue REAL NOT NULL,
              unit TEXT NOT NULL,
              message TEXT NOT NULL,
              evidenceJson TEXT NOT NULL,
              heldForGap INTEGER NOT NULL,
              holdReason TEXT
            );
            CREATE TABLE IF NOT EXISTS Mute (
              muteId TEXT PRIMARY KEY,
              appId TEXT NOT NULL,
              rule TEXT NOT NULL,
              untilUtc TEXT NOT NULL,
              fileSha256 TEXT
            );
            CREATE TABLE IF NOT EXISTS Coverage (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              startUtc TEXT NOT NULL,
              endUtc TEXT NOT NULL,
              mode TEXT NOT NULL,
              droppedEvents INTEGER NOT NULL,
              reason TEXT NOT NULL,
              osBuild TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS SavedFilter (
              name TEXT PRIMARY KEY,
              json TEXT NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    public string UnprotectPath(string stored) => _protector.Unprotect(stored);

    public void UpsertApp(AppRecord app)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            INSERT INTO App(appId, protectedPath, sha256, signature, firstSeenUtc, lastSeenUtc, displayName, temporaryId)
            VALUES ($id, $path, $sha, $sig, $first, $last, $name, $tmp)
            ON CONFLICT(appId) DO UPDATE SET
              protectedPath=$path, sha256=$sha, signature=$sig, lastSeenUtc=$last, displayName=$name, temporaryId=$tmp;
            """;
        cmd.Parameters.AddWithValue("$id", app.AppId);
        cmd.Parameters.AddWithValue("$path", _protector.Protect(app.ProtectedPath));
        cmd.Parameters.AddWithValue("$sha", (object?)app.Sha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sig", app.Signature.ToString());
        cmd.Parameters.AddWithValue("$first", app.FirstSeenUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$last", app.LastSeenUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$name", app.DisplayName);
        cmd.Parameters.AddWithValue("$tmp", app.TemporaryId ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public List<AppRecord> LoadApps()
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "SELECT appId, protectedPath, sha256, signature, firstSeenUtc, lastSeenUtc, displayName, temporaryId FROM App";
        using var r = cmd.ExecuteReader();
        var list = new List<AppRecord>();
        while (r.Read())
        {
            list.Add(new AppRecord
            {
                AppId = r.GetString(0),
                ProtectedPath = r.GetString(1),
                Sha256 = r.IsDBNull(2) ? null : r.GetString(2),
                Signature = Enum.Parse<SignatureState>(r.GetString(3)),
                FirstSeenUtc = DateTimeOffset.Parse(r.GetString(4)),
                LastSeenUtc = DateTimeOffset.Parse(r.GetString(5)),
                DisplayName = r.GetString(6),
                TemporaryId = r.GetInt32(7) == 1
            });
        }

        return list;
    }

    public void InsertFlow(FlowMinute flow)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            INSERT INTO FlowMinute(minuteUtc, appId, localIp, localPort, remoteIp, remotePort, protocol, direction, sentBytes, recvBytes, mode, gap)
            VALUES ($m, $a, $lip, $lp, $rip, $rp, $p, $d, $s, $r, $mode, $g);
            """;
        cmd.Parameters.AddWithValue("$m", flow.MinuteUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$a", flow.AppId);
        cmd.Parameters.AddWithValue("$lip", flow.LocalIp);
        cmd.Parameters.AddWithValue("$lp", flow.LocalPort);
        cmd.Parameters.AddWithValue("$rip", flow.RemoteIp);
        cmd.Parameters.AddWithValue("$rp", flow.RemotePort);
        cmd.Parameters.AddWithValue("$p", flow.Protocol.ToString());
        cmd.Parameters.AddWithValue("$d", flow.Direction.ToString());
        cmd.Parameters.AddWithValue("$s", flow.SentBytes);
        cmd.Parameters.AddWithValue("$r", flow.RecvBytes);
        cmd.Parameters.AddWithValue("$mode", flow.Mode.ToString());
        cmd.Parameters.AddWithValue("$g", flow.Gap ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public List<FlowMinute> LoadFlows(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            SELECT minuteUtc, appId, localIp, localPort, remoteIp, remotePort, protocol, direction, sentBytes, recvBytes, mode, gap
            FROM FlowMinute WHERE minuteUtc >= $from AND minuteUtc <= $to ORDER BY minuteUtc;
            """;
        cmd.Parameters.AddWithValue("$from", fromUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$to", toUtc.UtcDateTime.ToString("o"));
        using var r = cmd.ExecuteReader();
        var list = new List<FlowMinute>();
        while (r.Read())
        {
            list.Add(new FlowMinute
            {
                MinuteUtc = DateTimeOffset.Parse(r.GetString(0)),
                AppId = r.GetString(1),
                LocalIp = r.GetString(2),
                LocalPort = r.GetInt32(3),
                RemoteIp = r.GetString(4),
                RemotePort = r.GetInt32(5),
                Protocol = Enum.Parse<TransportProtocol>(r.GetString(6)),
                Direction = Enum.Parse<FlowDirection>(r.GetString(7)),
                SentBytes = r.GetInt64(8),
                RecvBytes = r.GetInt64(9),
                Mode = Enum.Parse<CollectMode>(r.GetString(10)),
                Gap = r.GetInt32(11) == 1
            });
        }

        return list;
    }

    public int CountFlows()
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM FlowMinute";
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    public int DeleteFlows(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "DELETE FROM FlowMinute WHERE minuteUtc >= $from AND minuteUtc <= $to";
        cmd.Parameters.AddWithValue("$from", fromUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$to", toUtc.UtcDateTime.ToString("o"));
        return cmd.ExecuteNonQuery();
    }

    public void UpsertAlert(AlertRecord alert)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            INSERT INTO Alert(alertId, appId, appName, rule, ruleVersion, priority, status, firstAtUtc, lastAtUtc, count, observedValue, compareValue, unit, message, evidenceJson, heldForGap, holdReason)
            VALUES ($id,$app,$name,$rule,$ver,$pri,$st,$first,$last,$count,$obs,$cmp,$unit,$msg,$ev,$gap,$hold)
            ON CONFLICT(alertId) DO UPDATE SET
              priority=$pri, status=$st, lastAtUtc=$last, count=$count, observedValue=$obs, compareValue=$cmp, message=$msg, evidenceJson=$ev, heldForGap=$gap, holdReason=$hold;
            """;
        cmd.Parameters.AddWithValue("$id", alert.AlertId);
        cmd.Parameters.AddWithValue("$app", alert.AppId);
        cmd.Parameters.AddWithValue("$name", alert.AppName);
        cmd.Parameters.AddWithValue("$rule", alert.Rule.ToString());
        cmd.Parameters.AddWithValue("$ver", alert.RuleVersion);
        cmd.Parameters.AddWithValue("$pri", alert.Priority.ToString());
        cmd.Parameters.AddWithValue("$st", alert.Status.ToString());
        cmd.Parameters.AddWithValue("$first", alert.FirstAtUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$last", alert.LastAtUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$count", alert.Count);
        cmd.Parameters.AddWithValue("$obs", alert.ObservedValue);
        cmd.Parameters.AddWithValue("$cmp", alert.CompareValue);
        cmd.Parameters.AddWithValue("$unit", alert.Unit);
        cmd.Parameters.AddWithValue("$msg", alert.Message);
        cmd.Parameters.AddWithValue("$ev", alert.EvidenceJson);
        cmd.Parameters.AddWithValue("$gap", alert.HeldForGap ? 1 : 0);
        cmd.Parameters.AddWithValue("$hold", (object?)alert.HoldReason ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public List<AlertRecord> LoadAlerts()
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "SELECT alertId, appId, appName, rule, ruleVersion, priority, status, firstAtUtc, lastAtUtc, count, observedValue, compareValue, unit, message, evidenceJson, heldForGap, holdReason FROM Alert ORDER BY lastAtUtc DESC";
        using var r = cmd.ExecuteReader();
        var list = new List<AlertRecord>();
        while (r.Read())
        {
            list.Add(new AlertRecord
            {
                AlertId = r.GetString(0),
                AppId = r.GetString(1),
                AppName = r.GetString(2),
                Rule = Enum.Parse<RuleId>(r.GetString(3)),
                RuleVersion = r.GetInt32(4),
                Priority = Enum.Parse<AlertPriority>(r.GetString(5)),
                Status = Enum.Parse<AlertStatus>(r.GetString(6)),
                FirstAtUtc = DateTimeOffset.Parse(r.GetString(7)),
                LastAtUtc = DateTimeOffset.Parse(r.GetString(8)),
                Count = r.GetInt32(9),
                ObservedValue = r.GetDouble(10),
                CompareValue = r.GetDouble(11),
                Unit = r.GetString(12),
                Message = r.GetString(13),
                EvidenceJson = r.GetString(14),
                HeldForGap = r.GetInt32(15) == 1,
                HoldReason = r.IsDBNull(16) ? null : r.GetString(16)
            });
        }

        return list;
    }

    public void UpsertMute(MuteRecord mute)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            INSERT INTO Mute(muteId, appId, rule, untilUtc, fileSha256) VALUES ($id,$app,$rule,$until,$sha)
            ON CONFLICT(muteId) DO UPDATE SET untilUtc=$until, fileSha256=$sha;
            """;
        cmd.Parameters.AddWithValue("$id", mute.MuteId);
        cmd.Parameters.AddWithValue("$app", mute.AppId);
        cmd.Parameters.AddWithValue("$rule", mute.Rule.ToString());
        cmd.Parameters.AddWithValue("$until", mute.UntilUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$sha", (object?)mute.FileSha256 ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public List<MuteRecord> LoadMutes()
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "SELECT muteId, appId, rule, untilUtc, fileSha256 FROM Mute";
        using var r = cmd.ExecuteReader();
        var list = new List<MuteRecord>();
        while (r.Read())
        {
            list.Add(new MuteRecord
            {
                MuteId = r.GetString(0),
                AppId = r.GetString(1),
                Rule = Enum.Parse<RuleId>(r.GetString(2)),
                UntilUtc = DateTimeOffset.Parse(r.GetString(3)),
                FileSha256 = r.IsDBNull(4) ? null : r.GetString(4)
            });
        }

        return list;
    }

    public void InsertCoverage(CoverageRecord rec)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = """
            INSERT INTO Coverage(startUtc, endUtc, mode, droppedEvents, reason, osBuild)
            VALUES ($s,$e,$m,$d,$r,$b);
            """;
        cmd.Parameters.AddWithValue("$s", rec.StartUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$e", rec.EndUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$m", rec.Mode.ToString());
        cmd.Parameters.AddWithValue("$d", rec.DroppedEvents);
        cmd.Parameters.AddWithValue("$r", rec.Reason);
        cmd.Parameters.AddWithValue("$b", rec.OsBuild);
        cmd.ExecuteNonQuery();
    }

    public List<CoverageRecord> LoadCoverage(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "SELECT id, startUtc, endUtc, mode, droppedEvents, reason, osBuild FROM Coverage WHERE endUtc >= $from AND startUtc <= $to";
        cmd.Parameters.AddWithValue("$from", fromUtc.UtcDateTime.ToString("o"));
        cmd.Parameters.AddWithValue("$to", toUtc.UtcDateTime.ToString("o"));
        using var r = cmd.ExecuteReader();
        var list = new List<CoverageRecord>();
        while (r.Read())
        {
            list.Add(new CoverageRecord
            {
                Id = r.GetInt64(0),
                StartUtc = DateTimeOffset.Parse(r.GetString(1)),
                EndUtc = DateTimeOffset.Parse(r.GetString(2)),
                Mode = Enum.Parse<CollectMode>(r.GetString(3)),
                DroppedEvents = r.GetInt32(4),
                Reason = r.GetString(5),
                OsBuild = r.GetString(6)
            });
        }

        return list;
    }

    public void SaveFilter(string name, string json)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "INSERT INTO SavedFilter(name, json) VALUES ($n,$j) ON CONFLICT(name) DO UPDATE SET json=$j";
        cmd.Parameters.AddWithValue("$n", name);
        cmd.Parameters.AddWithValue("$j", json);
        cmd.ExecuteNonQuery();
    }

    public void EnforceRetention(DateTimeOffset nowUtc)
    {
        Exec("DELETE FROM FlowMinute WHERE minuteUtc < $t", ("$t", nowUtc.AddDays(-30).UtcDateTime.ToString("o")));
        Exec("DELETE FROM Alert WHERE lastAtUtc < $t", ("$t", nowUtc.AddDays(-90).UtcDateTime.ToString("o")));
        Exec("DELETE FROM Coverage WHERE endUtc < $t", ("$t", nowUtc.AddDays(-90).UtcDateTime.ToString("o")));
        Exec("DELETE FROM Mute WHERE untilUtc < $t", ("$t", nowUtc.UtcDateTime.ToString("o")));
        Exec("""
            DELETE FROM App WHERE appId NOT IN (SELECT DISTINCT appId FROM FlowMinute)
              AND appId NOT IN (SELECT DISTINCT appId FROM Alert)
            """);
    }

    public void PruneIfNearLimit()
    {
        if (!File.Exists(_path))
        {
            return;
        }

        var size = new FileInfo(_path).Length;
        if (size < SoftLimitBytes * 95 / 100)
        {
            return;
        }

        using var cmd = Conn().CreateCommand();
        cmd.CommandText = "DELETE FROM FlowMinute WHERE id IN (SELECT id FROM FlowMinute ORDER BY minuteUtc ASC LIMIT 5000)";
        cmd.ExecuteNonQuery();
    }

    public long FileSizeBytes => File.Exists(_path) ? new FileInfo(_path).Length : 0;

    public void Dispose()
    {
        _conn?.Dispose();
        _conn = null;
    }

    private SqliteConnection Conn() => _conn ?? throw new InvalidOperationException("store closed");

    private void Exec(string sql, params (string Name, object Value)[] args)
    {
        using var cmd = Conn().CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in args)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        cmd.ExecuteNonQuery();
    }
}
