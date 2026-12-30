import hashlib
import os
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent  
LAB_ROOT = BASE_DIR.parents[1]  # lab5/src -> lab5 

HASHCLASH_BIN = (
    LAB_ROOT
    / "hashclash"
    / "bin"
    / "md5_fastcoll.exe"
)


def _find_hashclash_bin() -> Path:
    if HASHCLASH_BIN.is_file():
        return HASHCLASH_BIN
    
    # Hoặc: exe_name = "md5_fastcoll.exe" if sys.platform.startswith("win") else "md5_fastcoll"
    exe_name = "md5_fastcoll.exe" if os.name == "nt" else "md5_fastcoll"

    for parent in Path(__file__).resolve().parents:
        for candidate in (
            parent / "libs" / "hashclash" / "bin" / exe_name,
            parent / "libs" / "hashclash" / exe_name,
        ):
            if candidate.is_file():
                return candidate

    return HASHCLASH_BIN


def generate_collision(out_dir: str):
    """Chạy md5_fastcoll, trả về (msg1_path, msg2_path)."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    msg1 = out_path / "msg1.bin"
    msg2 = out_path / "msg2.bin"

    binary = _find_hashclash_bin()
    if not binary.is_file():
        raise FileNotFoundError(f"Chưa build HashClash: {binary}")

    result = subprocess.run(
        [str(binary), "-o", str(msg1), str(msg2)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        stderr = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"md5_fastcoll thất bại: {stderr}")

    if not (msg1.is_file() and msg2.is_file()):
        raise RuntimeError("md5_fastcoll chạy xong nhưng không tạo đủ msg1.bin và msg2.bin.")

    return str(msg1), str(msg2)


def verify_collision(msg1: str, msg2: str) -> bool:
    data1 = Path(msg1).read_bytes()
    data2 = Path(msg2).read_bytes()
    h1 = hashlib.md5(data1, usedforsecurity=False).hexdigest()
    h2 = hashlib.md5(data2, usedforsecurity=False).hexdigest()
    print(f"MD5(msg1) = {h1}")
    print(f"MD5(msg2) = {h2}")
    return h1 == h2 and data1 != data2


if __name__ == "__main__":
    out_dir = LAB_ROOT / "outputs" / "window" / "md5collision_demo"
    m1, m2 = generate_collision(str(out_dir))
    assert verify_collision(m1, m2)
    print("Collision OK — hai nội dung khác nhau, MD5 giống nhau.")