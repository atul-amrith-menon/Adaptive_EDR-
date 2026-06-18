import ctypes
import os
import sys
import time
import psutil

# Windows API Constants
PROCESS_ALL_ACCESS = 0x000F0000 | 0x00100000 | 0xFFFF
# Correct value: 0x00020000 (0x00020002 is HANDLE_LIST, which caused error 87)
PROC_THREAD_ATTRIBUTE_PARENT_PROCESS = 0x00020000

# Define ctypes structures
class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_ulong),
        ("dwY", ctypes.c_ulong),
        ("dwXSize", ctypes.c_ulong),
        ("dwYSize", ctypes.c_ulong),
        ("dwXCountChars", ctypes.c_ulong),
        ("dwYCountChars", ctypes.c_ulong),
        ("dwFillAttribute", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("wShowWindow", ctypes.c_ushort),
        ("cbReserved2", ctypes.c_ushort),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]

class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", STARTUPINFO),
        ("lpAttributeList", ctypes.c_void_p),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_ulong),
        ("dwThreadId", ctypes.c_ulong),
    ]

# Setup Windows API function signatures for 64-bit compatibility
kernel32 = ctypes.windll.kernel32

kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
kernel32.OpenProcess.restype = ctypes.c_void_p

kernel32.InitializeProcThreadAttributeList.argtypes = [
    ctypes.c_void_p, 
    ctypes.c_ulong, 
    ctypes.c_ulong, 
    ctypes.POINTER(ctypes.c_size_t)
]
kernel32.InitializeProcThreadAttributeList.restype = ctypes.c_bool

kernel32.UpdateProcThreadAttribute.argtypes = [
    ctypes.c_void_p, 
    ctypes.c_ulong, 
    ctypes.c_size_t, 
    ctypes.c_void_p, 
    ctypes.c_size_t, 
    ctypes.c_void_p, 
    ctypes.c_void_p
]
kernel32.UpdateProcThreadAttribute.restype = ctypes.c_bool

kernel32.CreateProcessW.argtypes = [
    ctypes.c_wchar_p, 
    ctypes.c_wchar_p, 
    ctypes.c_void_p, 
    ctypes.c_void_p,
    ctypes.c_bool, 
    ctypes.c_ulong, 
    ctypes.c_void_p, 
    ctypes.c_wchar_p,
    ctypes.c_void_p, 
    ctypes.c_void_p
]
kernel32.CreateProcessW.restype = ctypes.c_bool

kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = ctypes.c_bool

def spawn_spoofed(parent_pid, target_cmd):
    # Get handle to parent process
    h_parent = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, parent_pid)
    if not h_parent:
        print(f"Failed to open parent process PID {parent_pid}")
        return False

    # Initialize attribute list
    size = ctypes.c_size_t(0)
    kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    
    attr_list = ctypes.create_string_buffer(size.value)
    if not kernel32.InitializeProcThreadAttributeList(attr_list, 1, 0, ctypes.byref(size)):
        print("Failed to initialize attribute list")
        kernel32.CloseHandle(h_parent)
        return False

    # Update parent process attribute
    lp_parent_handle = ctypes.c_void_p(h_parent)
    if not kernel32.UpdateProcThreadAttribute(
        attr_list, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
        ctypes.byref(lp_parent_handle), ctypes.sizeof(lp_parent_handle),
        None, None
    ):
        print("Failed to update parent process attribute")
        kernel32.CloseHandle(h_parent)
        return False

    # Setup STARTUPINFOEX
    si = STARTUPINFOEXW()
    si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
    si.lpAttributeList = ctypes.cast(attr_list, ctypes.c_void_p)

    pi = PROCESS_INFORMATION()

    # Create process with EXTENDED_STARTUPINFO_PRESENT
    EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    CREATE_NEW_CONSOLE = 0x00000010
    
    # Command line argument must be a mutable buffer
    cmd_buffer = ctypes.create_unicode_buffer(target_cmd)

    success = kernel32.CreateProcessW(
        None, cmd_buffer, None, None, True,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE,
        None, None, ctypes.byref(si), ctypes.byref(pi)
    )

    if success:
        print(f"Successfully spawned spoofed process with PID {pi.dwProcessId}")
        kernel32.CloseHandle(pi.hProcess)
        kernel32.CloseHandle(pi.hThread)
    else:
        print(f"CreateProcessW failed: {kernel32.GetLastError()}")
    
    kernel32.CloseHandle(h_parent)
    return success

if __name__ == "__main__":
    if sys.platform != "win32":
        print("This test script is only supported on Windows.")
        sys.exit(1)

    # Find msedge.exe process
    edge_pids = [p.pid for p in psutil.process_iter() if p.name().lower() == "msedge.exe"]
    if not edge_pids:
        print("msedge.exe is not running. Starting dummy msedge.exe...")
        os.system("start msedge.exe")
        time.sleep(3)
        edge_pids = [p.pid for p in psutil.process_iter() if p.name().lower() == "msedge.exe"]

    if edge_pids:
        parent_pid = edge_pids[0]
        print(f"Spoofing parent to msedge.exe (PID {parent_pid})")
        spawn_spoofed(parent_pid, "powershell.exe -NoExit -Command \"Write-Host 'Spoofed PowerShell spawned from Edge!'\"")
    else:
        print("Could not find or start msedge.exe")
