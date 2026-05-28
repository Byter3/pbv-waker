import os
import sys
import psutil
import socket
import requests
import ctypes
import ctypes.wintypes
import logging

SERVER_URL = "http://10.10.101.130:5000/api/register"
TARGET_SUBNET_PREFIX = "10.10.101."

# Set up logging — console + file on C:\ drive (overwrites each run with latest report)
LOG_FILE = r"C:\ProgramData\pbv_agent.log"
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_FILE, mode='w', encoding='utf-8'),
    ]
)
log = logging.getLogger("PBV-Agent")


# ─── WTS (Windows Terminal Services) API via ctypes ────────────────────────
# This allows us to enumerate ALL logged-in user sessions from SYSTEM context,
# including console and RDP sessions, without requiring pywin32.

# WTS Session States
WTS_ACTIVE = 0
WTS_CONNECTED = 1
WTS_CONNECTQUERY = 2
WTS_SHADOW = 3
WTS_DISCONNECTED = 4
WTS_IDLE = 5

# WTS Info Classes
WTSUserName = 5
WTSWinStationName = 6
WTSClientProtocolType = 16
WTSSessionInfo = 24  # WTSINFO struct with idle time

WTS_CURRENT_SERVER_HANDLE = 0

# Session state names for filtering
ACTIVE_STATES = {WTS_ACTIVE, WTS_DISCONNECTED}


class WTS_SESSION_INFO(ctypes.Structure):
    _fields_ = [
        ("SessionId", ctypes.wintypes.DWORD),
        ("pWinStationName", ctypes.c_wchar_p),
        ("State", ctypes.wintypes.DWORD),
    ]


class LARGE_INTEGER(ctypes.Structure):
    """Windows LARGE_INTEGER / FILETIME as a 64-bit signed value."""
    _fields_ = [("QuadPart", ctypes.c_longlong)]


class WTSINFO(ctypes.Structure):
    """
    _WTSINFO structure returned by WTSQuerySessionInformation
    with WTSSessionInfo info class.
    Contains timing info including last input time.
    """
    _fields_ = [
        ("State", ctypes.wintypes.DWORD),
        ("SessionId", ctypes.wintypes.DWORD),
        ("IncomingBytes", ctypes.wintypes.DWORD),
        ("OutgoingBytes", ctypes.wintypes.DWORD),
        ("IncomingFrames", ctypes.wintypes.DWORD),
        ("OutgoingFrames", ctypes.wintypes.DWORD),
        ("IncomingCompressedBytes", ctypes.wintypes.DWORD),
        ("OutgoingCompressedBytes", ctypes.wintypes.DWORD),
        ("WinStationName", ctypes.c_wchar * 32),
        ("Domain", ctypes.c_wchar * 17),
        ("UserName", ctypes.c_wchar * 21),
        ("ConnectTime", LARGE_INTEGER),
        ("DisconnectTime", LARGE_INTEGER),
        ("LastInputTime", LARGE_INTEGER),
        ("LogonTime", LARGE_INTEGER),
        ("CurrentTime", LARGE_INTEGER),
    ]


wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

# WTSEnumerateSessionsW
wtsapi32.WTSEnumerateSessionsW.argtypes = [
    ctypes.wintypes.HANDLE,  # hServer
    ctypes.wintypes.DWORD,   # Reserved
    ctypes.wintypes.DWORD,   # Version
    ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFO)),  # ppSessionInfo
    ctypes.POINTER(ctypes.wintypes.DWORD),  # pCount
]
wtsapi32.WTSEnumerateSessionsW.restype = ctypes.wintypes.BOOL

# WTSQuerySessionInformationW
wtsapi32.WTSQuerySessionInformationW.argtypes = [
    ctypes.wintypes.HANDLE,  # hServer
    ctypes.wintypes.DWORD,   # SessionId
    ctypes.wintypes.DWORD,   # WTSInfoClass
    ctypes.POINTER(ctypes.wintypes.LPWSTR),  # ppBuffer
    ctypes.POINTER(ctypes.wintypes.DWORD),   # pBytesReturned
]
wtsapi32.WTSQuerySessionInformationW.restype = ctypes.wintypes.BOOL

# WTSFreeMemory
wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
wtsapi32.WTSFreeMemory.restype = None


# ─── Windows Token / Process Creation APIs via ctypes ───────────────────────

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("lpReserved", ctypes.wintypes.LPWSTR),
        ("lpDesktop", ctypes.wintypes.LPWSTR),
        ("lpTitle", ctypes.wintypes.LPWSTR),
        ("dwX", ctypes.wintypes.DWORD),
        ("dwY", ctypes.wintypes.DWORD),
        ("dwXSize", ctypes.wintypes.DWORD),
        ("dwYSize", ctypes.wintypes.DWORD),
        ("dwXCountChars", ctypes.wintypes.DWORD),
        ("dwYCountChars", ctypes.wintypes.DWORD),
        ("dwFillAttribute", ctypes.wintypes.DWORD),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("wShowWindow", ctypes.wintypes.WORD),
        ("cbReserved2", ctypes.wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", ctypes.wintypes.HANDLE),
        ("hStdOutput", ctypes.wintypes.HANDLE),
        ("hStdError", ctypes.wintypes.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.wintypes.HANDLE),
        ("hThread", ctypes.wintypes.HANDLE),
        ("dwProcessId", ctypes.wintypes.DWORD),
        ("dwThreadId", ctypes.wintypes.DWORD),
    ]

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

# WTSQueryUserToken
wtsapi32.WTSQueryUserToken.argtypes = [
    ctypes.wintypes.DWORD,   # SessionId
    ctypes.POINTER(ctypes.wintypes.HANDLE)  # phToken
]
wtsapi32.WTSQueryUserToken.restype = ctypes.wintypes.BOOL

# CreateProcessAsUserW
advapi32.CreateProcessAsUserW.argtypes = [
    ctypes.wintypes.HANDLE,  # hToken
    ctypes.wintypes.LPCWSTR, # lpApplicationName
    ctypes.wintypes.LPWSTR,  # lpCommandLine
    ctypes.c_void_p,         # lpProcessAttributes
    ctypes.c_void_p,         # lpThreadAttributes
    ctypes.wintypes.BOOL,    # bInheritHandles
    ctypes.wintypes.DWORD,   # dwCreationFlags
    ctypes.c_void_p,         # lpEnvironment
    ctypes.wintypes.LPCWSTR, # lpCurrentDirectory
    ctypes.POINTER(STARTUPINFOW), # lpStartupInfo
    ctypes.POINTER(PROCESS_INFORMATION) # lpProcessInformation
]
advapi32.CreateProcessAsUserW.restype = ctypes.wintypes.BOOL

# WaitForSingleObject
kernel32.WaitForSingleObject.argtypes = [
    ctypes.wintypes.HANDLE,  # hHandle
    ctypes.wintypes.DWORD   # dwMilliseconds
]
kernel32.WaitForSingleObject.restype = ctypes.wintypes.DWORD

# GetExitCodeProcess
kernel32.GetExitCodeProcess.argtypes = [
    ctypes.wintypes.HANDLE,  # hProcess
    ctypes.POINTER(ctypes.wintypes.DWORD) # lpExitCode
]
kernel32.GetExitCodeProcess.restype = ctypes.wintypes.BOOL

# TerminateProcess
kernel32.TerminateProcess.argtypes = [
    ctypes.wintypes.HANDLE,  # hProcess
    ctypes.wintypes.UINT    # uExitCode
]
kernel32.TerminateProcess.restype = ctypes.wintypes.BOOL

# CloseHandle
kernel32.CloseHandle.argtypes = [
    ctypes.wintypes.HANDLE  # hObject
]
kernel32.CloseHandle.restype = ctypes.wintypes.BOOL


def get_session_idle_via_helper(session_id):
    """
    Spawns pbv_helper.exe in the user's WTS session using WTSQueryUserToken
    and CreateProcessAsUserW. Waits for completion (3s timeout) and reads the exit code.
    Returns idle_seconds on success, or raises an Exception.
    """
    h_token = ctypes.wintypes.HANDLE()
    if not wtsapi32.WTSQueryUserToken(session_id, ctypes.byref(h_token)):
        err = ctypes.get_last_error()
        raise OSError(f"WTSQueryUserToken failed for session {session_id} with error {err}")

    try:
        # Resolve path to pbv_helper.exe
        base_dir = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
        helper_path = os.path.join(base_dir, "pbv_helper.exe")
        
        # If running in python development mode, support running the python script directly
        if not os.path.exists(helper_path) and not getattr(sys, 'frozen', False):
            helper_script_path = os.path.join(base_dir, "pbv_helper.py")
            if os.path.exists(helper_script_path):
                cmd_line = ctypes.create_unicode_buffer(f'"{sys.executable}" "{helper_script_path}"')
            else:
                raise FileNotFoundError(f"Helper not found at {helper_path}")
        else:
            if not os.path.exists(helper_path):
                raise FileNotFoundError(f"Helper not found at {helper_path}")
            cmd_line = ctypes.create_unicode_buffer(f'"{helper_path}"')

        # Initialize structures
        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.lpDesktop = "winsta0\\default"
        
        pi = PROCESS_INFORMATION()

        # Spawn helper in the user's session context
        success = advapi32.CreateProcessAsUserW(
            h_token,
            None,
            cmd_line,
            None, None,
            False,
            0x08000000, # CREATE_NO_WINDOW
            None, None,
            ctypes.byref(si),
            ctypes.byref(pi)
        )

        if not success:
            err = ctypes.get_last_error()
            raise OSError(f"CreateProcessAsUserW failed with error {err}")

        try:
            # Wait with a 3-second timeout
            res = kernel32.WaitForSingleObject(pi.hProcess, 3000)
            if res == 0x00000102: # WAIT_TIMEOUT
                log.warning("Helper process for session %d timed out. Terminating...", session_id)
                kernel32.TerminateProcess(pi.hProcess, 999999)
                raise TimeoutError("Helper process timed out")
            elif res != 0x00000000: # Not WAIT_OBJECT_0
                err = ctypes.get_last_error()
                raise OSError(f"WaitForSingleObject failed with error {err}")

            # Get exit code
            exit_code = ctypes.wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code)):
                err = ctypes.get_last_error()
                raise OSError(f"GetExitCodeProcess failed with error {err}")

            if exit_code.value == 999999:
                raise RuntimeError("Helper reported internal failure (exit code 999999)")

            return float(exit_code.value)

        finally:
            kernel32.CloseHandle(pi.hProcess)
            kernel32.CloseHandle(pi.hThread)

    finally:
        kernel32.CloseHandle(h_token)


def _query_session_string(session_id, info_class):
    """Query a string value from a WTS session."""
    buf = ctypes.wintypes.LPWSTR()
    size = ctypes.wintypes.DWORD()

    if wtsapi32.WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE, session_id, info_class,
        ctypes.byref(buf), ctypes.byref(size)
    ):
        value = buf.value or ""
        wtsapi32.WTSFreeMemory(buf)
        return value
    return ""


def _query_session_protocol(session_id):
    """
    Query the client protocol type for a session.
    Returns: 'console', 'rdp', or 'unknown'
    Protocol values: 0 = Console, 2 = RDP
    """
    buf = ctypes.wintypes.LPWSTR()
    size = ctypes.wintypes.DWORD()

    if wtsapi32.WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE, session_id, WTSClientProtocolType,
        ctypes.byref(buf), ctypes.byref(size)
    ):
        # Protocol is returned as a USHORT (2 bytes)
        proto = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ushort)).contents.value
        wtsapi32.WTSFreeMemory(buf)
        if proto == 0:
            return "console"
        elif proto == 2:
            return "rdp"
        else:
            return "unknown"
    return "unknown"


def _query_session_idle_seconds(session_id):
    """
    Query the idle time for a session using WTSINFO struct.
    Returns idle seconds as a float, or 0.0 on failure.
    """
    buf = ctypes.wintypes.LPWSTR()
    size = ctypes.wintypes.DWORD()

    if wtsapi32.WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE, session_id, WTSSessionInfo,
        ctypes.byref(buf), ctypes.byref(size)
    ):
        if size.value >= ctypes.sizeof(WTSINFO):
            info = ctypes.cast(buf, ctypes.POINTER(WTSINFO)).contents
            current_time = info.CurrentTime.QuadPart
            last_input = info.LastInputTime.QuadPart

            wtsapi32.WTSFreeMemory(buf)

            if last_input > 0 and current_time > last_input:
                # FILETIME is in 100-nanosecond intervals
                idle_seconds = (current_time - last_input) / 10_000_000.0
                return idle_seconds
            return 0.0
        wtsapi32.WTSFreeMemory(buf)
    return 0.0


def get_active_sessions():
    """
    Enumerate all active user sessions on this machine.
    Works from SYSTEM context — detects console, RDP, and disconnected sessions.

    Returns a list of dicts:
    [
        {"username": "gabor.abbas", "idle_seconds": 0.0, "session_type": "console"},
        {"username": "andras.foldvary", "idle_seconds": 300.0, "session_type": "rdp"},
    ]
    """
    sessions = []
    session_info_ptr = ctypes.POINTER(WTS_SESSION_INFO)()
    count = ctypes.wintypes.DWORD()

    if not wtsapi32.WTSEnumerateSessionsW(
        WTS_CURRENT_SERVER_HANDLE, 0, 1,
        ctypes.byref(session_info_ptr), ctypes.byref(count)
    ):
        log.error("WTSEnumerateSessionsW failed: %s", ctypes.get_last_error())
        return sessions

    try:
        for i in range(count.value):
            si = session_info_ptr[i]

            # Skip non-active sessions (only keep Active and Disconnected)
            if si.State not in ACTIVE_STATES:
                continue

            # Get username for this session
            username = _query_session_string(si.SessionId, WTSUserName)
            if not username:
                continue  # System sessions without a user

            # Get session type (console/rdp)
            session_type = _query_session_protocol(si.SessionId)

            # Mark disconnected sessions
            if si.State == WTS_DISCONNECTED:
                session_type = "disconnected"

            # Get idle time via session helper, falling back to WTS query on error
            try:
                idle_seconds = get_session_idle_via_helper(si.SessionId)
            except Exception as e:
                # Log at info level so it's visible, but fallback gracefully
                log.info("Session %d helper query failed (%s), falling back to WTS query", si.SessionId, e)
                idle_seconds = _query_session_idle_seconds(si.SessionId)

            sessions.append({
                "username": username,
                "idle_seconds": round(idle_seconds, 1),
                "session_type": session_type,
            })

    finally:
        wtsapi32.WTSFreeMemory(session_info_ptr)

    return sessions


# ─── Network info (unchanged from original) ────────────────────────────────

def get_network_info():
    """
    Finds the interface with an IP in the 10.10.101.x range.
    Returns (hostname, ip, mac) or None if not found.
    """
    hostname = socket.gethostname()
    interfaces = psutil.net_if_addrs()

    for iface_name, addrs in interfaces.items():
        ip_address = None
        mac_address = None

        for addr in addrs:
            if addr.family == socket.AF_INET:
                if addr.address.startswith(TARGET_SUBNET_PREFIX):
                    ip_address = addr.address
            elif addr.family == psutil.AF_LINK:  # MAC address
                mac_address = addr.address.upper()

        if ip_address and mac_address:
            # Normalize MAC to AA:BB:CC... format (Windows uses - sometimes)
            mac_address = mac_address.replace('-', ':')
            return hostname, ip_address, mac_address

    return None


# ─── Registration ──────────────────────────────────────────────────────────

def register():
    info = get_network_info()
    if not info:
        log.warning("No network interface found with IP starting with %s", TARGET_SUBNET_PREFIX)
        return

    name, ip, mac = info
    active_users = get_active_sessions()

    payload = {
        "name": name,
        "ip": ip,
        "mac": mac,
        "active_users": active_users,
    }

    user_summary = ", ".join(
        f"{u['username']}({u['session_type']})" for u in active_users
    ) if active_users else "no users"

    log.info("Registering %s (%s) - %s | Users: %s", name, ip, mac, user_summary)

    try:
        response = requests.post(SERVER_URL, json=payload, timeout=15)
        if response.status_code == 200:
            log.info("Successfully registered!")
        else:
            log.error("Failed to register. Status: %d - %s", response.status_code, response.text)
    except Exception as e:
        log.error("Connection failed: %s", e)


if __name__ == "__main__":
    register()
