#pragma once

// DLL side (NT_BUILD_DLL) exports; any other includer (C, test, P/Invoke headers) imports.
#if defined(_WIN32)
    #if defined(NT_BUILD_DLL)
        #define NT_API extern "C" __declspec(dllexport)
    #else
        #define NT_API extern "C" __declspec(dllimport)
    #endif
#else
    #define NT_API extern "C" __attribute__((visibility("default")))
#endif