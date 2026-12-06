import ctypes, os
from ctypes import wintypes

# vẫn add dll dirs như code của bạn
for d in (r"D:\UIT\NT219_MMH\nt219_lab\lab3\build\window_gcc\lib",
          r"C:\msys64\mingw64\bin"):
    if os.path.isdir(d):
        os.add_dll_directory(d)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.LoadLibraryExW.restype  = wintypes.HMODULE
k32.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]

path = r"D:\UIT\NT219_MMH\nt219_lab\lab3\build\window_gcc\lib\librsa_core.dll"
# DEFAULT_DIRS = APP_DIR | SYSTEM32 | USER_DIRS (gồm các dir đã add_dll_directory)
# DLL_LOAD_DIR = thư mục chứa chính DLL đang load
flags = 0x1000 | 0x0100
h = k32.LoadLibraryExW(path, None, flags)
if not h:
    err = ctypes.get_last_error()
    print(f"WINERROR = {err} : {ctypes.FormatError(err)}")
else:
    print("LOAD OK")