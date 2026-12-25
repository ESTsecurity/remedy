// 가상 콘솔(ConPTY)에서 프로그램을 띄우고 **화면을 기다려** 키를 넣는다. `Invoke-MenuKeysVerify.ps1` 의 RemedyPty 와 같은 길이되
// 정해진 시간이 아니다 — 검사의 시간은 기계마다 다르고, 시간을 넉넉히 잡으면 회차가 길어지기만 한다.
// 부르는 쪽은 호스트 스크립트다(README 화면을 받는 `host/Invoke-ReadmeScreens.ps1` 등). PowerShell 5.1 의 Add-Type 이
// 컴파일하므로 C# 5 문법만 쓴다.

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// 이 프로세스의 특권을 잠시 모두 끄고 되돌린다. 원격 세션의 관리자 토큰은 SeBackupPrivilege 까지 켜져 있어 접근 거부(ACL)가 통하지
// 않는다 — 사람이 여는 관리자 창에서는 꺼져 있다. 끈 사이에 띄운 프로그램은 꺼진 토큰을 물려받는다(`guest/Run-Denied.ps1` 의 까닭).
public static class OwnPrivileges {
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, byte[] next, uint size, byte[] previous, out uint needed);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static byte[] Adjust(bool disableAll, byte[] next) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out token)) { throw new Exception("OpenProcessToken " + Marshal.GetLastWin32Error()); }
        try {
            byte[] previous = new byte[2048];
            uint needed;
            if (!AdjustTokenPrivileges(token, disableAll, next, (uint)previous.Length, previous, out needed)) { throw new Exception("AdjustTokenPrivileges " + Marshal.GetLastWin32Error()); }
            return previous;
        } finally { CloseHandle(token); }
    }
    public static byte[] DisableAll() { return Adjust(true, null); }
    public static void Restore(byte[] previous) { Adjust(false, previous); }
}

public sealed class ScreenPty {
    [StructLayout(LayoutKind.Sequential)] public struct COORD { public short X; public short Y; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars;
        public int dwYCountChars; public int dwFillAttribute; public int dwFlags; public short wShowWindow;
        public short cbReserved2; public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput;
        public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle r, out SafeFileHandle w, IntPtr sa, int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern int CreatePseudoConsole(COORD size, SafeFileHandle input, SafeFileHandle output, uint flags, out IntPtr pc);
    [DllImport("kernel32.dll", SetLastError = true)] static extern void ClosePseudoConsole(IntPtr pc);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
    [DllImport("kernel32.dll", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);

    const uint ExtendedStartupInfoPresent = 0x00080000;
    static readonly IntPtr PseudoConsoleAttribute = (IntPtr)0x00020016;
    static readonly string E = ((char)27).ToString();
    static readonly string B = ((char)7).ToString();
    // CSI · OSC · 두 글자 이스케이프를 걷어 낸 글자에서 표지를 찾는다.
    static readonly Regex Escapes = new Regex(E + @"\[[0-9;?]*[ -/]*[@-~]|" + E + @"\][^" + B + E + @"]*(?:" + B + "|" + E + @"\\)|" + E + @"[@-Z\\-_]");

    IntPtr pc, hProcess, hThread, list;
    FileStream input;
    readonly MemoryStream screen = new MemoryStream();
    Thread reader;
    long lastTicks = DateTime.UtcNow.Ticks;

    public static ScreenPty Start(string exe, string cwd, short cols, short rows) {
        ScreenPty p = new ScreenPty();
        SafeFileHandle inRead, inWrite, outRead, outWrite;
        if (!CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0)) throw new Exception("CreatePipe(in) " + Marshal.GetLastWin32Error());
        if (!CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0)) throw new Exception("CreatePipe(out) " + Marshal.GetLastWin32Error());
        COORD size = new COORD(); size.X = cols; size.Y = rows;
        int hr = CreatePseudoConsole(size, inRead, outWrite, 0, out p.pc);
        if (hr != 0) throw new Exception("CreatePseudoConsole 0x" + hr.ToString("X8"));
        IntPtr listSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
        p.list = Marshal.AllocHGlobal(listSize);
        if (!InitializeProcThreadAttributeList(p.list, 1, 0, ref listSize)) throw new Exception("InitializeProcThreadAttributeList " + Marshal.GetLastWin32Error());
        if (!UpdateProcThreadAttribute(p.list, 0, PseudoConsoleAttribute, p.pc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) throw new Exception("UpdateProcThreadAttribute " + Marshal.GetLastWin32Error());
        STARTUPINFOEX si = new STARTUPINFOEX();
        si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
        // 표준 핸들을 비운 채 STARTF_USESTDHANDLES — 부모의 파이프를 물려받지 않게(Invoke-MenuKeysVerify.ps1 의 2026-12-02 첫 회차).
        si.StartupInfo.dwFlags = 0x00000100;
        si.lpAttributeList = p.list;
        PROCESS_INFORMATION pi;
        StringBuilder cmd = new StringBuilder("\"" + exe + "\"");
        if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, ExtendedStartupInfoPresent, IntPtr.Zero, cwd, ref si, out pi)) {
            throw new Exception("CreateProcess " + Marshal.GetLastWin32Error());
        }
        p.hProcess = pi.hProcess;
        p.hThread = pi.hThread;
        inRead.Dispose();
        outWrite.Dispose();
        // 화면을 쉬지 않고 읽는다 — 읽지 않으면 가상 콘솔이 쓰기에서 멈춘다. 마지막으로 바이트가 온 때를 적는다(화면이 멈췄는가).
        p.reader = new Thread(delegate () {
            FileStream fs = new FileStream(outRead, FileAccess.Read);
            byte[] b = new byte[4096];
            try {
                int n;
                while ((n = fs.Read(b, 0, b.Length)) > 0) {
                    lock (p.screen) { p.screen.Write(b, 0, n); p.lastTicks = DateTime.UtcNow.Ticks; }
                }
            } catch (IOException) { }
        });
        p.reader.IsBackground = true;
        p.reader.Start();
        p.input = new FileStream(inWrite, FileAccess.Write);
        return p;
    }

    public long Length { get { lock (screen) { return screen.Length; } } }
    public byte[] Bytes() { lock (screen) { return screen.ToArray(); } }
    public bool Exited { get { return WaitForSingleObject(hProcess, 0) == 0; } }

    public string Plain(long since) {
        byte[] b = Bytes();
        int from = (int)Math.Min(Math.Max(since, 0), b.Length);
        return Escapes.Replace(Encoding.UTF8.GetString(b, from, b.Length - from), "");
    }

    double QuietMs() { lock (screen) { return (DateTime.UtcNow.Ticks - lastTicks) / 10000.0; } }

    // since 뒤의 글자에 pattern 이 서고, 그 뒤 quietMs 동안 화면이 멈추면 참.
    public bool WaitFor(string pattern, long since, int quietMs, int timeoutMs) {
        Regex re = new Regex(pattern);
        DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        bool seen = false;
        while (DateTime.UtcNow < end) {
            if (!seen) { seen = re.IsMatch(Plain(since)); }
            if (seen && QuietMs() >= quietMs) { return true; }
            if (!seen && Exited) { Thread.Sleep(500); return re.IsMatch(Plain(since)); }
            Thread.Sleep(200);
        }
        return false;
    }

    public void Send(string keys) {
        byte[] k = Encoding.UTF8.GetBytes(keys);
        input.Write(k, 0, k.Length);
        input.Flush();
    }

    public int Finish(int timeoutMs) {
        if (WaitForSingleObject(hProcess, (uint)timeoutMs) != 0) { TerminateProcess(hProcess, 99); }
        uint code;
        GetExitCodeProcess(hProcess, out code);
        Thread.Sleep(500);
        ClosePseudoConsole(pc);
        reader.Join(5000);
        input.Dispose();
        CloseHandle(hThread);
        CloseHandle(hProcess);
        DeleteProcThreadAttributeList(list);
        Marshal.FreeHGlobal(list);
        return (int)code;
    }
}

// 가상 콘솔이 낸 바이트를 화면으로 되살린다 — 지금 창에 보이는 줄(Visible)과 위로 밀려 올라간 줄(Lost)을 가른다. 색은 버린다.
public sealed class ScreenGrid {
    readonly int cols, rows;
    readonly string[][] cells;
    readonly System.Collections.Generic.List<string> lost = new System.Collections.Generic.List<string>();
    int x, y;
    bool wrap;

    ScreenGrid(int cols, int rows) {
        this.cols = cols;
        this.rows = rows;
        cells = new string[rows][];
        for (int i = 0; i < rows; i++) { cells[i] = Blank(); }
    }

    public static ScreenGrid Of(byte[] bytes, int cols, int rows) {
        ScreenGrid g = new ScreenGrid(cols, rows);
        g.Feed(Encoding.UTF8.GetString(bytes));
        return g;
    }

    public string[] Visible { get { string[] v = new string[rows]; for (int i = 0; i < rows; i++) { v[i] = Text(cells[i]); } return v; } }
    public string[] Lost { get { return lost.ToArray(); } }
    // 커서가 선 줄(0 부터) — 창에 실제로 그린 줄 수는 여기까지다.
    public int CursorRow { get { return y; } }

    string[] Blank() { string[] r = new string[cols]; for (int i = 0; i < cols; i++) { r[i] = " "; } return r; }
    static string Text(string[] r) { return string.Concat(r).TrimEnd(); }
    static int Clamp(int v, int max) { return v < 0 ? 0 : (v > max ? max : v); }

    void ScrollUp() {
        lost.Add(Text(cells[0]));
        for (int i = 1; i < rows; i++) { cells[i - 1] = cells[i]; }
        cells[rows - 1] = Blank();
    }

    void Down() { if (y >= rows - 1) { ScrollUp(); } else { y++; } }

    // 두 칸을 쓰는 글자인가 — 한글 · 한자 · 전각.
    static bool Wide(char c) {
        return (c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0xA4CF) || (c >= 0xAC00 && c <= 0xD7A3)
            || (c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFE30 && c <= 0xFE6F) || (c >= 0xFF00 && c <= 0xFF60);
    }

    void Put(char c) {
        if (char.IsLowSurrogate(c)) { if (x > 0) { cells[y][x - 1] += c; } return; }
        int w = Wide(c) ? 2 : 1;
        if (wrap || x + w > cols) { x = 0; wrap = false; Down(); }
        cells[y][x] = c.ToString();
        if (w == 2) { cells[y][x + 1] = ""; }
        x += w;
        if (x >= cols) { x = cols - 1; wrap = true; }
    }

    void Erase(int row, int from, int to) { for (int i = from; i < to && i < cols; i++) { cells[row][i] = " "; } }

    void Csi(string p, char final) {
        if (p.StartsWith("?") || p.StartsWith(">") || p.StartsWith("=")) { return; }
        string[] ps = p.Split(';');
        int a = 0, b = 0;
        if (ps.Length > 0) { int.TryParse(ps[0], out a); }
        if (ps.Length > 1) { int.TryParse(ps[1], out b); }
        int one = a < 1 ? 1 : a;
        if (final != 'm') { wrap = false; }
        switch (final) {
            case 'H': case 'f': y = Clamp(one - 1, rows - 1); x = Clamp((b < 1 ? 1 : b) - 1, cols - 1); break;
            case 'd': y = Clamp(one - 1, rows - 1); break;
            case 'G': x = Clamp(one - 1, cols - 1); break;
            case 'A': y = Clamp(y - one, rows - 1); break;
            case 'B': y = Clamp(y + one, rows - 1); break;
            case 'C': x = Clamp(x + one, cols - 1); break;
            case 'D': x = Clamp(x - one, cols - 1); break;
            case 'E': y = Clamp(y + one, rows - 1); x = 0; break;
            case 'F': y = Clamp(y - one, rows - 1); x = 0; break;
            case 'S': for (int i = 0; i < one; i++) { ScrollUp(); } break;
            case 'X': Erase(y, x, x + one); break;
            case 'K':
                if (a == 0) { Erase(y, x, cols); } else if (a == 1) { Erase(y, 0, x + 1); } else { Erase(y, 0, cols); }
                break;
            case 'J':
                if (a == 0) { Erase(y, x, cols); for (int i = y + 1; i < rows; i++) { cells[i] = Blank(); } }
                else if (a == 1) { Erase(y, 0, x + 1); for (int i = 0; i < y; i++) { cells[i] = Blank(); } }
                else if (a == 2) { for (int i = 0; i < rows; i++) { cells[i] = Blank(); } }
                break;
        }
    }

    void Feed(string s) {
        int i = 0;
        while (i < s.Length) {
            char c = s[i];
            if (c == (char)27 && i + 1 < s.Length) {
                char k = s[i + 1];
                if (k == '[') {
                    int j = i + 2;
                    while (j < s.Length && (s[j] < '@' || s[j] > '~')) { j++; }
                    if (j >= s.Length) { return; }
                    Csi(s.Substring(i + 2, j - i - 2), s[j]);
                    i = j + 1;
                } else if (k == ']') {
                    int j = i + 2;
                    while (j < s.Length && s[j] != (char)7 && s[j] != (char)27) { j++; }
                    i = (j < s.Length && s[j] == (char)27) ? j + 2 : j + 1;
                } else {
                    if (k == 'D' || k == 'E') { Down(); if (k == 'E') { x = 0; } } else if (k == 'M' && y > 0) { y--; }
                    i += 2;
                }
                continue;
            }
            if (c == '\r') { x = 0; wrap = false; }
            else if (c == '\n') { wrap = false; Down(); }
            else if (c == '\b') { if (x > 0) { x--; } wrap = false; }
            else if (c >= ' ') { Put(c); }
            i++;
        }
    }
}
