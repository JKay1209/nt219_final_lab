import ctypes
import hashlib
from timeit import timeit
import os
import sys
from ctypes import c_char_p, c_int, c_size_t, c_void_p
from pathlib import Path

NT_ALG_OK, NT_ALG_XOF, NT_ALG_LEGACY = 1, 2, 4
NT_MAX_XOF = 1 << 20


def _load():
    build = Path(__file__).resolve().parents[1] / "build"
    if sys.platform == "win32":
        name = "hash_digest_core.dll"
        folders = ["window_gcc/lib", "window_clang/lib", "window_msvc/lib/Release"]
    else:
        name = "libhash_digest_core.dylib" if sys.platform == "darwin" else "libhash_digest_core.so"
        folders = ["ubuntu_gcc/lib", "ubuntu_clang/lib"]
    directories = [build / f for f in folders]
    if os.getenv("NT_HASH_DIR"):
        directories = [Path(os.environ["NT_HASH_DIR"]).resolve()]
    for directory in directories:
        path = directory / name
        if path.is_file():
            return ctypes.CDLL(str(path))
    raise FileNotFoundError("Chưa tìm thấy hash_digest_core. Hãy build Lab5 hoặc đặt NT_HASH_DIR.")


_lib = _load()


size_ptr = ctypes.POINTER(c_size_t)

# Signatures of the Task A C API. Each context is an opaque pointer.
_lib.nt_digest.argtypes = [c_char_p, c_char_p, c_size_t, c_void_p, size_ptr]
_lib.nt_digest.restype = c_int
_lib.nt_digest_file.argtypes = [c_char_p, c_char_p, c_void_p, size_ptr]
_lib.nt_digest_file.restype = c_int
_lib.nt_openssl_version.argtypes = []
_lib.nt_openssl_version.restype = c_char_p
_lib.nt_list_algs.argtypes = [c_void_p, c_size_t, size_ptr]
_lib.nt_list_algs.restype = c_int
_lib.nt_alg_flags.argtypes = [c_char_p]
_lib.nt_alg_flags.restype = c_int
_lib.nt_ctx_new.argtypes = [c_char_p, c_size_t]
_lib.nt_ctx_new.restype = c_void_p
_lib.nt_ctx_update.argtypes = [c_void_p, c_char_p, c_size_t]
_lib.nt_ctx_update.restype = c_int
_lib.nt_ctx_final.argtypes = [c_void_p, c_void_p, size_ptr]
_lib.nt_ctx_final.restype = c_int
_lib.nt_ctx_copy.argtypes = [c_void_p]
_lib.nt_ctx_copy.restype = c_void_p
_lib.nt_ctx_size.argtypes = [c_void_p]
_lib.nt_ctx_size.restype = c_size_t
_lib.nt_ctx_free.argtypes = [c_void_p]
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
    if not 0 <= outlen <= NT_MAX_XOF:
        raise ValueError("Invalid output size")
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest(alg.encode(), data, len(data), out, ctypes.byref(n)):
        raise ValueError(f"nt_digest failed for {alg}")
    return out.raw[: n.value]


def digest_file(alg: str, path: str, outlen: int = 32) -> bytes:
    if not 0 <= outlen <= NT_MAX_XOF:
        raise ValueError("Invalid output size")
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest_file(alg.encode(), os.fsencode(path), out, ctypes.byref(n)):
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

    def final(self) -> bytes:
        out = ctypes.create_string_buffer(_lib.nt_ctx_size(self._h))
        cap = ctypes.c_size_t(len(out))
        if not _lib.nt_ctx_final(self._h, out, ctypes.byref(cap)):
            raise ValueError("final failed")
        return out.raw[: cap.value]

    def digest(self) -> bytes:
        return self.copy().final()  # keep the original usable, like hashlib

    def hexdigest(self) -> str:
        return self.digest().hex()

    def __del__(self):
        h = getattr(self, "_h", None)
        if h:
            _lib.nt_ctx_free(h)
            self._h = None

_lib.nt_pki_gen_key.argtypes = [c_char_p]
_lib.nt_pki_gen_key.restype = c_int
_lib.nt_pki_gen_csr.argtypes = [c_char_p, c_char_p]
_lib.nt_pki_gen_csr.restype = c_int
_lib.nt_pki_gen_key_ex.argtypes = [c_char_p, c_char_p]
_lib.nt_pki_gen_key_ex.restype = c_int
_lib.nt_pki_gen_csr_ex.argtypes = [c_char_p, c_char_p, c_char_p]
_lib.nt_pki_gen_csr_ex.restype = c_int
_lib.nt_pki_verify_csr.argtypes = [c_char_p]
_lib.nt_pki_verify_csr.restype = c_int


def generate_key(directory, algorithm="ecdsa384"):
    if _lib.nt_pki_gen_key_ex(os.fsencode(directory), algorithm.encode()):
        raise ValueError("Không thể tạo khóa. Kiểm tra quyền ghi và tệp khóa đã tồn tại.")


def generate_csr(directory, domain, algorithm="ecdsa384"):
    if _lib.nt_pki_gen_csr_ex(os.fsencode(directory), domain.encode(), algorithm.encode()):
        raise ValueError("Không tạo được CSR. Kiểm tra tên miền, khóa và quyền ghi.")


def verify_csr(path):
    if _lib.nt_pki_verify_csr(os.fsencode(path)):
        raise ValueError("Không đọc được CSR hoặc chữ ký không hợp lệ.")


# Task B2: compare the DLL and hashlib on the same input bytes.
def check_hashes():
    algorithms = [
        ("SHA224", "sha224", 0), ("SHA256", "sha256", 0),
        ("SHA384", "sha384", 0), ("SHA512", "sha512", 0),
        ("SHA2-512/224", "sha512_224", 0), ("SHA512-256", "sha512_256", 0),
        ("SHA3-224", "sha3_224", 0), ("SHA3-256", "sha3_256", 0),
        ("SHA3-384", "sha3_384", 0), ("SHA3-512", "sha3_512", 0),
        ("SHAKE128", "shake_128", 16), ("SHAKE256", "shake_256", 64),
    ]
    messages = [b"", b"abc", os.urandom(1000), b"a" * 1_000_000]
    lines = [openssl_version()]
    for alg, ref, length in algorithms:
        for msg in messages:
            h = hashlib.new(ref, msg)
            expected = h.digest(length) if length else h.digest()
            ctx = Hash(alg, length)
            ctx.update(msg[:17])
            ctx.update(msg[17:])
            if digest(alg, msg, length) != expected or ctx.final() != expected:
                raise ValueError(f"{alg} sai kết quả với {len(msg)} byte")
        lines.append(f"{alg:14} OK    {len(expected):2} byte")
    lines.append(f"Đạt {len(algorithms) * len(messages)} trường hợp cho cả hai cách gọi DLL.")
    return "\n".join(lines)


# Task B3: each iteration hashes one independent 64-byte message.
def benchmark(runs=100_000):
    msg = b"x" * 64
    empty = Hash("SHA256")

    def via_context():
        ctx = empty.copy()
        ctx.update(msg)
        return ctx.final()

    methods = [
        ("DLL · nt_digest", lambda: digest("SHA256", msg)),
        ("DLL · copy/update/final", via_context),
        ("Python · hashlib", lambda: hashlib.sha256(msg).digest()),
    ]
    lines = [f"SHA-256   /   64 byte   /   {runs:,} lượt", ""]
    for name, function in methods:
        if function() != hashlib.sha256(msg).digest():
            raise ValueError(f"Sai kết quả SHA-256 ở {name}")
        elapsed = timeit(function, number=runs)
        lines.append(f"{name:26} {runs / elapsed:12,.0f} băm/s   {elapsed * 1e6 / runs:6.2f} µs/lượt")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(check_hashes())
    print(benchmark())
