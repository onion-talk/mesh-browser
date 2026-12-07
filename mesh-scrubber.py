import os
import shutil
import stat
import subprocess
import time

SRC = os.path.expanduser("~/Mesh-Share")
BASE = os.path.dirname(os.path.abspath(__file__))
CLEAN = os.path.join(BASE, ".clean-share")
TMP = os.path.join(BASE, ".scrub-tmp")
SAFE_TEXT = {".txt", ".md", ".csv", ".json", ".log"}
EPOCH_2000 = (946684800, 946684800)


def ensure_dirs():
    os.makedirs(SRC, exist_ok=True)
    os.makedirs(CLEAN, mode=0o700, exist_ok=True)
    os.makedirs(TMP, mode=0o700, exist_ok=True)


def _is_safe_filename(name: str) -> bool:
    if not name or name in (".", "..") or name.startswith("."):
        return False
    return not ("/" in name or "\\" in name or "\x00" in name)


def _is_within_root(root_dir: str, target_path: str) -> bool:
    root_real = os.path.realpath(root_dir)
    target_real = os.path.realpath(target_path)
    try:
        return os.path.commonpath([root_real, target_real]) == root_real and target_real != root_real
    except ValueError:
        return False


def _remove_clean_copy(dst_path: str):
    if os.path.lexists(dst_path) and not os.path.islink(dst_path):
        try:
            os.remove(dst_path)
        except OSError:
            pass


def _copy_regular_nofollow(src_path: str, tmp_path: str):
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    src_fd = os.open(src_path, open_flags)
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("refusing non-regular file")
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        dst_fd = os.open(tmp_path, tmp_flags, 0o600)
        try:
            with os.fdopen(src_fd, "rb") as rf:
                src_fd = -1
                with os.fdopen(dst_fd, "wb") as wf:
                    dst_fd = -1
                    shutil.copyfileobj(rf, wf)
        finally:
            if dst_fd >= 0:
                os.close(dst_fd)
    finally:
        if src_fd >= 0:
            os.close(src_fd)


def scrub_one(name: str) -> bool:
    if not _is_safe_filename(name):
        print(f"[BLOCKED - unsafe filename] {name!r}", flush=True)
        return False

    ensure_dirs()
    src_path = os.path.join(SRC, name)
    dst_path = os.path.join(CLEAN, name)
    tmp_path = os.path.join(TMP, name)
    ext = os.path.splitext(name)[1].lower()

    if os.path.islink(src_path):
        _remove_clean_copy(dst_path)
        print(f"[BLOCKED - symlink] {name}", flush=True)
        return False

    if not _is_within_root(SRC, src_path):
        _remove_clean_copy(dst_path)
        print(f"[BLOCKED - path escape] {name}", flush=True)
        return False

    if os.path.islink(dst_path) or os.path.islink(tmp_path):
        print(f"[BLOCKED - destination symlink] {name}", flush=True)
        return False

    try:
        _copy_regular_nofollow(src_path, tmp_path)
        try:
            res = subprocess.run(
                ["mat2", "--inplace", tmp_path],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            mat2_rc = res.returncode
        except FileNotFoundError:
            mat2_rc = 127
        if mat2_rc == 0:
            os.utime(tmp_path, EPOCH_2000)
            os.replace(tmp_path, dst_path)
            print(f"[SCRUBBED] {name}", flush=True)
            return True
        elif ext in SAFE_TEXT:
            os.utime(tmp_path, EPOCH_2000)
            os.replace(tmp_path, dst_path)
            print(f"[TEXT OK]  {name}", flush=True)
            return True
        else:
            os.remove(tmp_path)
            _remove_clean_copy(dst_path)
            print(f"[BLOCKED - cannot strip metadata] {name}", flush=True)
            return False
    except (OSError, subprocess.SubprocessError) as e:
        if os.path.lexists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        print(f"[ERR] {name}: {e}", flush=True)
        return False


def scan_once(seen: dict):
    ensure_dirs()
    current = {}
    for name in os.listdir(SRC):
        if not _is_safe_filename(name):
            continue
        p = os.path.join(SRC, name)
        if os.path.islink(p):
            _remove_clean_copy(os.path.join(CLEAN, name))
            print(f"[BLOCKED - symlink] {name}", flush=True)
            continue
        if not _is_within_root(SRC, p):
            _remove_clean_copy(os.path.join(CLEAN, name))
            print(f"[BLOCKED - path escape] {name}", flush=True)
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            current[name] = (st.st_mtime_ns, st.st_size)

    # Scrub new or modified files
    for name, sig in current.items():
        if seen.get(name) != sig:
            scrub_one(name)
            seen[name] = sig

    # Remove deleted or rejected files from the clean vault
    for name in list(seen.keys()):
        if name not in current:
            _remove_clean_copy(os.path.join(CLEAN, name))
            del seen[name]


def main():
    ensure_dirs()
    seen = {}
    while True:
        try:
            scan_once(seen)
        except OSError as exc:
            print(f"[ERR] scan loop: {exc}", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
