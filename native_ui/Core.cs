using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace SilverFoxUI
{
    // ------------------------------------------------------------------ JSON helpers
    public static class J
    {
        public static Dictionary<string, object> D(object o) { return o as Dictionary<string, object>; }
        public static Dictionary<string, object> D(Dictionary<string, object> d, string k)
        {
            if (d == null) return null;
            object v; return d.TryGetValue(k, out v) ? (v as Dictionary<string, object>) : null;
        }
        public static List<object> L(object o)
        {
            var res = new List<object>();
            if (o == null || o is string || o is Dictionary<string, object>) return res;
            var en = o as IEnumerable;
            if (en != null) foreach (var x in en) res.Add(x);
            return res;
        }
        public static List<object> L(Dictionary<string, object> d, string k)
        {
            if (d == null) return new List<object>();
            object v; return d.TryGetValue(k, out v) ? L(v) : new List<object>();
        }
        public static string S(Dictionary<string, object> d, string k)
        {
            if (d == null) return "";
            object v;
            if (d.TryGetValue(k, out v) && v != null) return (v as string) ?? Convert.ToString(v, CultureInfo.InvariantCulture);
            return "";
        }
        public static double N(Dictionary<string, object> d, string k)
        {
            if (d == null) return 0;
            object v;
            if (d.TryGetValue(k, out v) && v != null)
            {
                if (v is bool) return ((bool)v) ? 1 : 0;
                double r;
                if (double.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out r)) return r;
            }
            return 0;
        }
        public static bool B(Dictionary<string, object> d, string k)
        {
            if (d == null) return false;
            object v;
            if (d.TryGetValue(k, out v) && v != null)
            {
                if (v is bool) return (bool)v;
                string s = v.ToString();
                return s == "True" || s == "true" || s == "1";
            }
            return false;
        }
        public static int I(Dictionary<string, object> d, string k) { return (int)Math.Round(N(d, k)); }
    }

    // ------------------------------------------------------------------ HTTP client
    public class ApiException : Exception
    {
        public ApiException(string msg) : base(msg) { }
    }

    public class ApiClient
    {
        public readonly string BaseUrl;
        private readonly JavaScriptSerializer _js = new JavaScriptSerializer();
        private string _token = "";

        public ApiClient(string baseUrl) { BaseUrl = baseUrl.TrimEnd('/'); _js.MaxJsonLength = int.MaxValue; }
        public JavaScriptSerializer Json { get { return _js; } }

        public object Parse(string json) { return _js.DeserializeObject(json); }

        private static string ReadBody(HttpWebResponse resp)
        {
            using (var s = resp.GetResponseStream())
            using (var rd = new StreamReader(s, Encoding.UTF8))
                return rd.ReadToEnd();
        }

        public string Get(string path, int timeoutMs)
        {
            var req = (HttpWebRequest)WebRequest.Create(BaseUrl + path);
            req.Method = "GET";
            req.Proxy = null;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = Math.Max(2000, timeoutMs);
            req.KeepAlive = false;
            req.UserAgent = "SilverFoxUI/1.0";
            try
            {
                using (var r = (HttpWebResponse)req.GetResponse())
                    return ReadBody(r);
            }
            catch (WebException we)
            {
                var resp = we.Response as HttpWebResponse;
                if (resp != null)
                {
                    try { using (resp) { ReadBody(resp); } } catch { }
                }
                throw new ApiException(we.Message);
            }
        }

        public string Get(string path) { return Get(path, 5000); }

        private static string ExtractToken(string setCookieHeader)
        {
            if (string.IsNullOrEmpty(setCookieHeader)) return "";
            foreach (string part in setCookieHeader.Split(';'))
            {
                string p = part.Trim();
                if (p.StartsWith("yinhu-token=", StringComparison.OrdinalIgnoreCase))
                    return p.Substring("yinhu-token=".Length);
            }
            return "";
        }

        private void EnsureToken()
        {
            if (!string.IsNullOrEmpty(_token)) return;
            var req = (HttpWebRequest)WebRequest.Create(BaseUrl + "/");
            req.Method = "GET";
            req.Proxy = null;
            req.Timeout = 4000;
            req.ReadWriteTimeout = 4000;
            try
            {
                using (var r = (HttpWebResponse)req.GetResponse())
                {
                    string sc = r.Headers["Set-Cookie"];
                    _token = ExtractToken(sc);
                    using (var s = r.GetResponseStream()) { byte[] buf = new byte[1024]; while (s.Read(buf, 0, buf.Length) > 0) { } }
                }
            }
            catch (WebException we)
            {
                var resp = we.Response as HttpWebResponse;
                if (resp != null) { try { using (resp) { _token = ExtractToken(resp.Headers["Set-Cookie"]); } } catch { } }
            }
        }

        public string Post(string path, Dictionary<string, object> body)
        {
            byte[] data = Encoding.UTF8.GetBytes(_js.Serialize(body ?? new Dictionary<string, object>()));
            string last = "";
            for (int attempt = 0; attempt < 2; attempt++)
            {
                EnsureToken();
                var req = (HttpWebRequest)WebRequest.Create(BaseUrl + path);
                req.Method = "POST";
                req.Proxy = null;
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                req.ContentType = "application/json; charset=utf-8";
                req.Headers["X-Yinhu-Token"] = _token;
                req.ContentLength = data.Length;
                try
                {
                    using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                    using (var r = (HttpWebResponse)req.GetResponse())
                        return ReadBody(r);
                }
                catch (WebException we)
                {
                    var resp = we.Response as HttpWebResponse;
                    if (resp != null)
                    {
                        using (resp) { try { last = ReadBody(resp); } catch { last = we.Message; } }
                        if (resp.StatusCode == HttpStatusCode.Forbidden || last.Contains("令牌"))
                        {
                            _token = "";
                            continue;   // token 过期（服务重启换新令牌）→ 刷新后重试一次
                        }
                        return last;
                    }
                    throw new ApiException(we.Message);
                }
            }
            return last;
        }
    }

    // ------------------------------------------------------------------ Models
    public class Finding
    {
        public string RuleId = "", Severity = "", Title = "", Evidence = "", Advice = "";
    }

    public class Proc
    {
        public int Pid, Ppid;
        public string Name = "", Exe = "", Username = "", ParentName = "", Cmdline = "", SigKind = "", SigCn = "", Level = "clean";
        public double Score;
        public int ConnCount;
        public bool Whitelisted, IsNew;
        public List<Finding> Findings = new List<Finding>();
        public string Dir
        {
            get
            {
                try { return string.IsNullOrEmpty(Exe) ? "" : (Path.GetDirectoryName(Exe) ?? ""); }
                catch { return ""; }
            }
        }
    }

    public class AlertRow
    {
        public string Time = "", Level = "clean", Name = "", Exe = "", Text = "";
        public int Pid;
        public double Score;
        public List<Finding> Rules = new List<Finding>();
    }

    public class FlowRow
    {
        public int Pid, Rport;
        public string Name = "", Proto = "", Rip = "", IpScope = "", Level = "clean", Verdict = "", Note = "", Exe = "";
        public double Regularity, Score, BytesOut, BytesIn;
        public int LiveConns;
    }

    public class ArtifactRow
    {
        public string Title = "", Subtitle = "", Kind = "", Level = "clean", State = "", Id = "", Path = "";
        public double Score;
        public int Whitelisted;
    }

    public class RuleRow
    {
        public string RuleId = "", Title = "", Severity = "", SeverityZh = "", Desc = "";
    }

    public class Snapshot
    {
        public List<Proc> Procs = new List<Proc>();
        public List<AlertRow> Alerts = new List<AlertRow>();
        public List<FlowRow> Flows = new List<FlowRow>();
        public List<ArtifactRow> Artifacts = new List<ArtifactRow>();
        public int Critical, High, Medium, Low, Clean, Total;
        public int ArtifactFindings, Connections, ScanMs, ScanCount;
        public double Uptime;
        public string Version = "", VersionLine = "", Status = "", IntegrityZh = "", IntegrityStatus = "", IocVersion = "";
        public bool Admin, IntegrityOk = true;
        public int NetLive;
        public double NetBytesOut, NetBytesIn;
        public bool HasNet;
        public static Snapshot Parse(object rootObj)
        {
            var s = new Snapshot();
            var root = J.D(rootObj);
            if (root == null) return s;
            var sm = J.D(root, "summary");
            if (sm != null)
            {
                s.Total = J.I(sm, "total");
                s.Connections = J.I(sm, "connections");
                s.ArtifactFindings = J.I(sm, "artifact_findings");
                s.ScanMs = J.I(sm, "scan_ms");
                s.ScanCount = J.I(sm, "scan_count");
                s.Uptime = J.N(sm, "uptime");
                s.Admin = J.B(sm, "admin");
                s.Status = J.S(sm, "status");
                var lv = J.D(sm, "levels");
                if (lv != null)
                {
                    s.Critical = J.I(lv, "critical"); s.High = J.I(lv, "high");
                    s.Medium = J.I(lv, "medium"); s.Low = J.I(lv, "low"); s.Clean = J.I(lv, "clean");
                }
            }
            var sec = J.D(root, "security");
            if (sec != null)
            {
                s.Version = J.S(sec, "app_version");
                s.VersionLine = J.S(sec, "app_version_line");
                s.IocVersion = J.S(sec, "ioc_version");
                var integ = J.D(sec, "integrity");
                if (integ != null)
                {
                    s.IntegrityStatus = J.S(integ, "status");
                    s.IntegrityZh = J.S(integ, "status_zh");
                    s.IntegrityOk = (s.IntegrityStatus == "ok" || s.IntegrityStatus == "first_run");
                }
            }
            foreach (object o in J.L(root, "processes"))
            {
                var d = J.D(o); if (d == null) continue;
                var p = new Proc();
                p.Pid = J.I(d, "pid"); p.Ppid = J.I(d, "ppid");
                p.Name = J.S(d, "name"); p.Exe = J.S(d, "exe");
                p.Username = J.S(d, "username"); p.ParentName = J.S(d, "parent_name");
                p.Cmdline = J.S(d, "cmdline_str"); p.Level = J.S(d, "level");
                if (string.IsNullOrEmpty(p.Level)) p.Level = "clean";
                p.Score = J.N(d, "score"); p.Whitelisted = J.B(d, "whitelisted"); p.IsNew = J.B(d, "new");
                var sig = J.D(d, "signature");
                if (sig != null) { p.SigKind = J.S(sig, "kind"); p.SigCn = J.S(sig, "cn"); }
                p.ConnCount = J.L(d, "connections").Count;
                foreach (object fo in J.L(d, "findings"))
                {
                    var fd = J.D(fo); if (fd == null) continue;
                    var f = new Finding();
                    f.RuleId = J.S(fd, "rule_id"); f.Severity = J.S(fd, "severity");
                    f.Title = J.S(fd, "title"); f.Evidence = J.S(fd, "evidence"); f.Advice = J.S(fd, "advice");
                    p.Findings.Add(f);
                }
                s.Procs.Add(p);
            }
            foreach (object o in J.L(root, "alerts"))
            {
                var d = J.D(o); if (d == null) continue;
                var a = new AlertRow();
                a.Time = J.S(d, "time"); a.Level = J.S(d, "level"); a.Name = J.S(d, "name");
                a.Exe = J.S(d, "exe"); a.Text = J.S(d, "text"); a.Pid = J.I(d, "pid"); a.Score = J.N(d, "score");
                foreach (object ro in J.L(d, "rules"))
                {
                    var rd = J.D(ro); if (rd == null) continue;
                    var f = new Finding();
                    f.RuleId = J.S(rd, "id"); f.Title = J.S(rd, "title"); f.Severity = J.S(rd, "severity");
                    f.Evidence = J.S(rd, "evidence"); f.Advice = J.S(rd, "advice");
                    a.Rules.Add(f);
                }
                s.Alerts.Add(a);
            }
            var net = J.D(root, "net");
            if (net != null)
            {
                s.HasNet = true;
                s.NetLive = (int)J.N(net, "live_conns");
                var ns = J.D(net, "summary");
                if (ns != null) { s.NetBytesOut = J.N(ns, "bytes_out"); s.NetBytesIn = J.N(ns, "bytes_in"); }
                foreach (object o in J.L(net, "flows"))
                {
                    var d = J.D(o); if (d == null) continue;
                    var f = new FlowRow();
                    f.Pid = J.I(d, "pid"); f.Name = J.S(d, "name"); f.Proto = J.S(d, "proto");
                    f.Rip = J.S(d, "rip"); f.Rport = J.I(d, "rport"); f.IpScope = J.S(d, "ip_scope_zh");
                    f.Level = J.S(d, "level"); if (string.IsNullOrEmpty(f.Level)) f.Level = "clean";
                    f.Regularity = J.N(d, "regularity"); f.Score = J.N(d, "score");
                    f.Verdict = J.S(d, "verdict"); f.Note = J.S(d, "note"); f.Exe = J.S(d, "exe");
                    f.BytesOut = J.N(d, "bytes_out"); f.BytesIn = J.N(d, "bytes_in");
                    f.LiveConns = J.I(d, "live_conns");
                    s.Flows.Add(f);
                }
            }
            foreach (object o in J.L(root, "artifacts"))
            {
                var d = J.D(o); if (d == null) continue;
                var a = new ArtifactRow();
                a.Title = J.S(d, "title"); a.Subtitle = J.S(d, "subtitle"); a.Kind = J.S(d, "kind");
                a.Level = J.S(d, "level"); a.State = J.S(d, "state"); a.Id = J.S(d, "id");
                a.Path = J.S(d, "path"); a.Score = J.N(d, "score"); a.Whitelisted = J.I(d, "whitelisted");
                if (string.IsNullOrEmpty(a.Level)) a.Level = "clean";
                s.Artifacts.Add(a);
            }
            return s;
        }
    }
}
