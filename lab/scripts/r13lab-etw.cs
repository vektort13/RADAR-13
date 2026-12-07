// r13lab-etw.cs -- harness-side helpers loaded into PowerShell with Add-Type by r13lab-common.ps1.
//
// What it provides (nothing here touches clipboard content, hooks or key state):
//   * R13Etw.GetClipboardSequenceNumber()  -- interactive window-station sequence number, used only to prove
//                                              that the lab did not modify the user's clipboard.
//   * R13Etw.Query(session)                -- ControlTrace(EVENT_TRACE_CONTROL_QUERY): EventsLost, LogBuffersLost,
//                                              RealTimeBuffersLost, BuffersWritten ... (Q8 loss/health facts).
//   * R13Etw.ProviderInfo(guid)            -- EnumerateTraceGuidsEx(TraceGuidQueryInfo): is the provider registered
//                                              at all, by which PID, and which sessions enable it (Q7).
//   * R13Etw.Parse(xml)                    -- streaming parser for tracerpt XML output.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

public class R13Event
{
    public string Provider;
    public int Id;
    public int Version;
    public int Opcode;
    public int Task;
    public string Keywords;
    public long TimeTicksUtc;
    public int Pid;
    public int Tid;
    public string[] Names;
    public string[] Values;
    public string Data;      // "Name=Value; Name=Value"
    public string Get(string name)
    {
        for (int i = 0; i < Names.Length; i++) if (string.Equals(Names[i], name, StringComparison.OrdinalIgnoreCase)) return Values[i];
        return null;
    }
}

public static class R13Etw
{
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();

    [StructLayout(LayoutKind.Sequential)]
    struct WNODE_HEADER
    {
        public uint BufferSize; public uint ProviderId; public ulong HistoricalContext; public long TimeStamp;
        public Guid Guid; public uint ClientContext; public uint Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;
        public uint BufferSize; public uint MinimumBuffers; public uint MaximumBuffers; public uint MaximumFileSize;
        public uint LogFileMode; public uint FlushTimer; public uint EnableFlags; public int AgeLimit;
        public uint NumberOfBuffers; public uint FreeBuffers; public uint EventsLost; public uint BuffersWritten;
        public uint LogBuffersLost; public uint RealTimeBuffersLost; public IntPtr LoggerThreadId;
        public uint LogFileNameOffset; public uint LoggerNameOffset;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int ControlTraceW(ulong handle, string name, IntPtr props, uint code);
    [DllImport("advapi32.dll")]
    static extern int EnumerateTraceGuidsEx(int cls, ref Guid g, int inSize, IntPtr outBuf, int outSize, out int ret);

    public static string Query(string session)
    {
        int baseSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
        int size = baseSize + 4096;
        IntPtr p = Marshal.AllocHGlobal(size);
        try
        {
            for (int i = 0; i < size; i++) Marshal.WriteByte(p, i, 0);
            EVENT_TRACE_PROPERTIES e = new EVENT_TRACE_PROPERTIES();
            e.Wnode.BufferSize = (uint)size;
            e.LoggerNameOffset = (uint)baseSize;
            e.LogFileNameOffset = (uint)(baseSize + 2048);
            Marshal.StructureToPtr(e, p, false);
            int rc = ControlTraceW(0, session, p, 0);
            if (rc != 0) return "ControlTrace(QUERY) rc=" + rc;
            e = (EVENT_TRACE_PROPERTIES)Marshal.PtrToStructure(p, typeof(EVENT_TRACE_PROPERTIES));
            return string.Format(CultureInfo.InvariantCulture,
                "EventsLost={0} LogBuffersLost={1} RealTimeBuffersLost={2} BuffersWritten={3} NumberOfBuffers={4} FreeBuffers={5} BufferSizeKB={6} MinBuffers={7} MaxBuffers={8} LogFileMode=0x{9:X} ClockType={10}",
                e.EventsLost, e.LogBuffersLost, e.RealTimeBuffersLost, e.BuffersWritten, e.NumberOfBuffers, e.FreeBuffers,
                e.BufferSize, e.MinimumBuffers, e.MaximumBuffers, e.LogFileMode, e.Wnode.ClientContext);
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    public static string ProviderInfo(string guid)
    {
        Guid g = new Guid(guid);
        int cap = 1 << 16, need;
        IntPtr buf = Marshal.AllocHGlobal(cap);
        try
        {
            int rc = EnumerateTraceGuidsEx(1 /*TraceGuidQueryInfo*/, ref g, 16, buf, cap, out need);
            if (rc != 0) return "EnumerateTraceGuidsEx rc=" + rc + (rc == 4200 ? " (ERROR_WMI_GUID_NOT_FOUND: no registration for this provider GUID)" : "");
            StringBuilder sb = new StringBuilder();
            int inst = Marshal.ReadInt32(buf, 0);
            sb.Append("InstanceCount=" + inst);
            int off = 8;
            for (int i = 0; i < inst; i++)
            {
                int next = Marshal.ReadInt32(buf, off);
                int enables = Marshal.ReadInt32(buf, off + 4);
                int pid = Marshal.ReadInt32(buf, off + 8);
                int flags = Marshal.ReadInt32(buf, off + 12);
                sb.Append(" | instance#" + i + " pid=" + pid + " flags=0x" + flags.ToString("X") + " enableCount=" + enables);
                for (int j = 0; j < enables; j++)
                {
                    int eo = off + 16 + j * 32;
                    int isEnabled = Marshal.ReadInt32(buf, eo);
                    byte level = Marshal.ReadByte(buf, eo + 4);
                    ushort logger = (ushort)Marshal.ReadInt16(buf, eo + 6);
                    long any = Marshal.ReadInt64(buf, eo + 16);
                    long all = Marshal.ReadInt64(buf, eo + 24);
                    sb.Append(" [enabled=" + isEnabled + " loggerId=" + logger + " level=" + level + " anyKw=0x" + any.ToString("X") + " allKw=0x" + all.ToString("X") + "]");
                }
                if (next == 0) break;
                off += next;
            }
            return sb.ToString();
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    static readonly Regex frac = new Regex(@"(\.\d{7})\d+", RegexOptions.Compiled);

    // tracerpt prints local time with a UTC offset that is off by one minute on this machine ("+03:59" for a
    // UTC+04:00 zone, observed on 26200.9974). The offset is therefore rounded to the nearest quarter of an hour.
    public static long ParseTime(string s)
    {
        s = frac.Replace(s, "$1");
        DateTimeOffset d = DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        long q = TimeSpan.TicksPerMinute * 15;
        long off = d.Offset.Ticks;
        long rounded = (long)Math.Round((double)off / q) * q;
        return d.UtcTicks + (off - rounded);
    }

    public static List<R13Event> Parse(string xmlPath)
    {
        List<R13Event> list = new List<R13Event>();
        XmlReaderSettings st = new XmlReaderSettings();
        st.IgnoreWhitespace = true;
        st.DtdProcessing = DtdProcessing.Prohibit;
        st.CheckCharacters = false;
        using (XmlReader r = XmlReader.Create(xmlPath, st))
        {
            r.MoveToContent();
            while (!r.EOF)
            {
                if (r.NodeType == XmlNodeType.Element && r.LocalName == "Event")
                {
                    XElement el = (XElement)XNode.ReadFrom(r);
                    R13Event ev = Convert(el);
                    if (ev != null) list.Add(ev);
                }
                else r.Read();
            }
        }
        return list;
    }

    static int ToInt(string s)
    {
        int v; if (s != null && int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return v; return -1;
    }

    static R13Event Convert(XElement el)
    {
        XNamespace ns = el.Name.Namespace;
        XElement sys = el.Element(ns + "System");
        if (sys == null) return null;
        R13Event ev = new R13Event();
        XElement prov = sys.Element(ns + "Provider");
        ev.Provider = prov == null ? "?" : ((string)prov.Attribute("Name") ?? (string)prov.Attribute("Guid") ?? "?");
        ev.Id = ToInt((string)sys.Element(ns + "EventID"));
        ev.Version = ToInt((string)sys.Element(ns + "Version"));
        ev.Opcode = ToInt((string)sys.Element(ns + "Opcode"));
        ev.Task = ToInt((string)sys.Element(ns + "Task"));
        ev.Keywords = (string)sys.Element(ns + "Keywords");
        XElement tc = sys.Element(ns + "TimeCreated");
        ev.TimeTicksUtc = tc == null ? 0 : ParseTime((string)tc.Attribute("SystemTime"));
        XElement ex = sys.Element(ns + "Execution");
        ev.Pid = ex == null ? -1 : ToInt((string)ex.Attribute("ProcessID"));
        ev.Tid = ex == null ? -1 : ToInt((string)ex.Attribute("ThreadID"));
        List<string> names = new List<string>(), values = new List<string>();
        foreach (XElement c in el.Elements())
        {
            string ln = c.Name.LocalName;
            if (ln == "System" || ln == "RenderingInfo" || ln == "ExtendedTracingInfo") continue;
            foreach (XElement d in c.Descendants())
            {
                if (d.HasElements) continue;
                string n = (string)d.Attribute("Name") ?? d.Name.LocalName;
                names.Add(n); values.Add((d.Value ?? "").Trim());
            }
        }
        ev.Names = names.ToArray(); ev.Values = values.ToArray();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ev.Names.Length; i++) { if (i > 0) sb.Append("; "); sb.Append(ev.Names[i]).Append('=').Append(ev.Values[i]); }
        ev.Data = sb.ToString();
        return ev;
    }
}
