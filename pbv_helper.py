import sys
import ctypes
from ctypes.wintypes import DWORD

# Define LASTINPUTINFO structure
class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", DWORD)
    ]

def get_idle_seconds():
    # Load user32.dll and kernel32.dll
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    # Initialize LASTINPUTINFO structure
    lii = LASTINPUTINFO()
    lii.cbSize = ctypes.sizeof(LASTINPUTINFO)

    # Query last input info
    if not user32.GetLastInputInfo(ctypes.byref(lii)):
        return -1

    # Query current tick count (milliseconds since system boot)
    current_tick = kernel32.GetTickCount()

    # Calculate difference, handling 32-bit unsigned rollover
    # using modulo 2^32 arithmetic
    idle_ms = (current_tick - lii.dwTime) & 0xFFFFFFFF
    
    # Return in seconds
    return int(idle_ms / 1000)

if __name__ == "__main__":
    idle_seconds = get_idle_seconds()
    if idle_seconds < 0:
        # Exit with a special error code (999999) if query fails
        sys.exit(999999)
    
    # Exit with the idle seconds as the process exit code
    sys.exit(idle_seconds)
