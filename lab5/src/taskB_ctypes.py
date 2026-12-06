import ctypes, os, sys

NT_ALG_OK, NT_ALG_XOF, NT_ALG_LEGACY = 1, 2, 4
NT_MAX_XOF = 1 << 20


def _load(libdir):
    if sys.platform == "win32":
        os.add_dll_directory(libdir)                           # folder with nt_hash.dll
        for d in os.environ.get("OPENSSL_BIN", "").split(os.pathsep):
            if d:
                os.add_dll_directory(d)                        # folder with libcrypto-3-x64.dll
        return ctypes.CDLL(os.path.join(libdir, "nt_hash.dll"))
    name = "libnt_hash.dylib" if sys.platform == "darwin" else "libnt_hash.so"
    return ctypes.CDLL(os.path.join(libdir, name))


_LIBDIR = os.environ.get("NT_HASH_DIR", os.path.join(os.path.dirname(__file__), "..", "build", "bin"))
_lib = _load(os.path.abspath(_LIBDIR))

c_size_p = ctypes.POINTER(ctypes.c_size_t)


_lib.nt_digest.argtypes = [
    ctypes.c_char_p, 
    ctypes.c_char_p, 
    ctypes.c_size_t, 
    ctypes.c_char_p, 
    c_size_p 

]
_lib.nt_digest.restype = ctypes.c_int
_lib.nt_digest_file.argtypes = [
    ctypes.c_char_p, 
    ctypes.c_char_p, 
    ctypes.c_char_p, 
    c_size_p
]
_lib.nt_digest_file.restype = ctypes.c_int
_lib.nt_openssl_version.argtypes = []
_lib.nt_openssl_version.restype = ctypes.c_char_p
_lib.nt_list_algs.argtypes = [
    ctypes.c_char_p, 
    ctypes.c_size_t, 
    c_size_p
]
_lib.nt_list_algs.restype = ctypes.c_int
_lib.nt_alg_flags.argtypes = [ctypes.c_char_p]
_lib.nt_alg_flags.restype = ctypes.c_int
_lib.nt_ctx_new.argtypes = [
    ctypes.c_char_p, 
    ctypes.c_size_t
]
_lib.nt_ctx_new.restype = ctypes.c_void_p                      # a pointer: NOT the default int
_lib.nt_ctx_update.argtypes = [
    ctypes.c_void_p, 
    ctypes.c_char_p, 
    ctypes.c_size_t
]
_lib.nt_ctx_update.restype = ctypes.c_int
_lib.nt_ctx_final.argtypes = [
    ctypes.c_void_p, 
    ctypes.c_char_p, 
    c_size_p
]
_lib.nt_ctx_final.restype = ctypes.c_int
_lib.nt_ctx_copy.argtypes = [ctypes.c_void_p]
_lib.nt_ctx_copy.restype = ctypes.c_void_p
_lib.nt_ctx_size.argtypes = [ctypes.c_void_p]
_lib.nt_ctx_size.restype = ctypes.c_size_t
_lib.nt_ctx_free.argtypes = [ctypes.c_void_p]
_lib.nt_ctx_free.restype = None


def openssl_version() -> str:
    return _lib.nt_openssl_version().decode()


def alg_flags(alg: str) -> int:
    return _lib.nt_alg_flags(alg.encode())


def list_algs() -> list:
    need = ctypes.c_size_t(0)
    _lib.nt_list_algs(None, 0, ctypes.byref(need))             # first call: size only
    buf = ctypes.create_string_buffer(need.value)
    if not _lib.nt_list_algs(buf, len(buf), ctypes.byref(need)):
        raise RuntimeError("nt_list_algs failed")
    return buf.value.decode().split()


def digest(alg: str, data: bytes, outlen: int = 32) -> bytes:
    """outlen matters only for SHAKE."""
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest(alg.encode(), data, len(data), out, ctypes.byref(n)):
        raise ValueError(f"nt_digest failed for {alg}")
    return out.raw[: n.value]


def digest_file(alg: str, path: str, outlen: int = 32) -> bytes:
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest_file(alg.encode(), path.encode(), out, ctypes.byref(n)):
        raise ValueError(f"nt_digest_file failed for {alg} {path}")
    return out.raw[: n.value]


class Hash:
    def __init__(self, alg: str, outlen: int = 0, _h=None):
        self._h = _h or _lib.nt_ctx_new(alg.encode(), outlen)
        if not self._h:
            raise ValueError(f"nt_ctx_new failed for {alg}")
        self._alg = alg

    def update(self, data: bytes):
        if not _lib.nt_ctx_update(self._h, data, len(data)):
            raise ValueError("update failed")

    def copy(self):
        h = _lib.nt_ctx_copy(self._h)
        if not h:
            raise ValueError("copy failed")
        return Hash(self._alg, _h=h)

    def digest(self) -> bytes:
        c = self.copy()                # keep self usable, like hashlib
        out = ctypes.create_string_buffer(max(_lib.nt_ctx_size(c._h), 64))
        cap = ctypes.c_size_t(len(out))
        if not _lib.nt_ctx_final(c._h, out, ctypes.byref(cap)):
            raise ValueError("final failed")
        return out.raw[: cap.value]

    def hexdigest(self) -> str:
        return self.digest().hex()

    def __del__(self):
        h = getattr(self, "_h", None)
        if h:
            _lib.nt_ctx_free(h)
            self._h = None