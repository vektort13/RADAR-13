// r13inst-native.cs -- token and object-security queries of lab\scripts\installed-live.ps1.
//
// Compiled at run time by Windows PowerShell 5.1 (Add-Type, C# 5: no string interpolation, no `?.`).
// Everything here only READS: the token of a process (integrity level, elevation, user), and the owner and DACL of a
// named object (RADAR-13's own pipes); plus the number of a registered window message, which the script posts only
// to RADAR-13's own windows. Nothing is written, no privilege is enabled, nothing is impersonated.
//
// Opening a pipe to read its descriptor connects to one instance of it for a moment (READ_CONTROL only; nothing is
// sent): the service sees a client that says nothing and goes away.

using System;
using System.Runtime.InteropServices;
using System.Text;

public static class R13Inst
{
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int length, out int returned);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr text);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern uint GetNamedSecurityInfoW(string name, int type, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr descriptor, uint revision, uint info, out IntPtr text, out uint length);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool WaitNamedPipeW(string name, uint timeoutMs);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern uint RegisterWindowMessageW(string name);

    /// The number of a registered window message (the uninstaller's RADAR13.Exit.v1), 0 on failure.
    public static uint RegisteredMessage(string name) { return RegisterWindowMessageW(name); }

    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint TOKEN_QUERY = 0x0008;
    const int TokenUser = 1, TokenElevationType = 18, TokenElevation = 20, TokenIntegrityLevel = 25;
    const int SE_FILE_OBJECT = 1;
    const uint OWNER_SECURITY_INFORMATION = 0x1, DACL_SECURITY_INFORMATION = 0x4;
    const uint ERROR_PIPE_BUSY = 231;

    static IntPtr Query(IntPtr token, int cls)
    {
        int length;
        GetTokenInformation(token, cls, IntPtr.Zero, 0, out length);
        if (length <= 0) return IntPtr.Zero;
        IntPtr buffer = Marshal.AllocHGlobal(length);
        if (!GetTokenInformation(token, cls, buffer, length, out length)) { Marshal.FreeHGlobal(buffer); return IntPtr.Zero; }
        return buffer;
    }

    static string SidText(IntPtr sid)
    {
        IntPtr text;
        if (!ConvertSidToStringSidW(sid, out text)) return "";
        try { return Marshal.PtrToStringUni(text); } finally { LocalFree(text); }
    }

    /// The token of process `pid`: "ok <integrity rid hex> <elevated 0|1> <elevation type 1|2|3> <user SID>", or
    /// "error: ...". The caller compares the SID with its own and never stores it.
    public static string TokenFacts(int pid)
    {
        IntPtr process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (process == IntPtr.Zero) return "error: OpenProcess " + Marshal.GetLastWin32Error();
        try
        {
            IntPtr token;
            if (!OpenProcessToken(process, TOKEN_QUERY, out token)) return "error: OpenProcessToken " + Marshal.GetLastWin32Error();
            try
            {
                IntPtr label = Query(token, TokenIntegrityLevel);
                IntPtr elevation = Query(token, TokenElevation);
                IntPtr type = Query(token, TokenElevationType);
                IntPtr user = Query(token, TokenUser);
                try
                {
                    if (label == IntPtr.Zero || elevation == IntPtr.Zero || type == IntPtr.Zero || user == IntPtr.Zero) return "error: GetTokenInformation";
                    IntPtr labelSid = Marshal.ReadIntPtr(label);
                    int count = Marshal.ReadByte(GetSidSubAuthorityCount(labelSid));
                    int rid = Marshal.ReadInt32(GetSidSubAuthority(labelSid, (uint)(count - 1)));
                    int elevated = Marshal.ReadInt32(elevation);
                    int elevationType = Marshal.ReadInt32(type);
                    string sid = SidText(Marshal.ReadIntPtr(user));
                    return "ok 0x" + rid.ToString("X4") + " " + (elevated != 0 ? "1" : "0") + " " + elevationType + " " + sid;
                }
                finally
                {
                    if (label != IntPtr.Zero) Marshal.FreeHGlobal(label);
                    if (elevation != IntPtr.Zero) Marshal.FreeHGlobal(elevation);
                    if (type != IntPtr.Zero) Marshal.FreeHGlobal(type);
                    if (user != IntPtr.Zero) Marshal.FreeHGlobal(user);
                }
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }

    /// Owner and DACL of the named pipe `path` (\\.\pipe\NAME) as SDDL: "ok <sddl>" or "error: ...".
    public static string PipeSddl(string path)
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint rc = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, out owner, out group, out dacl, out sacl, out descriptor);
            if (rc == ERROR_PIPE_BUSY) { WaitNamedPipeW(path, 1000); continue; }
            if (rc != 0) return "error: GetNamedSecurityInfo " + rc;
            try
            {
                IntPtr text;
                uint length;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, out text, out length)) return "error: ConvertSecurityDescriptorToStringSecurityDescriptor " + Marshal.GetLastWin32Error();
                try { return "ok " + Marshal.PtrToStringUni(text); } finally { LocalFree(text); }
            }
            finally { LocalFree(descriptor); }
        }
        return "error: the pipe stayed busy";
    }
}
