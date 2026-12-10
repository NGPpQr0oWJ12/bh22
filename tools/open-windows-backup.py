"""Authenticate or open a local BH22 snapshot protected by Windows DPAPI."""

import argparse
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def unseal(content):
    storage = (ctypes.c_ubyte * len(content)).from_buffer_copy(content)
    raw = Blob(len(content), ctypes.cast(storage, ctypes.POINTER(ctypes.c_ubyte)))
    result = Blob()
    api = ctypes.windll.crypt32.CryptUnprotectData
    if not api(ctypes.byref(raw), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("DPAPI")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.windll.kernel32.LocalFree(result.data)


def process(source, key_file, output):
    key = unseal(key_file.read_bytes())
    if len(key) != 32:
        raise ValueError("Неизвестный формат ключа.")
    with source.open("rb") as cipher:
        if cipher.read(8) != b"BH22GCM1":
            raise ValueError("Неизвестный формат архива.")
        iv = cipher.read(12)
        cipher.seek(-16, os.SEEK_END)
        end = cipher.tell()
        tag = cipher.read(16)
        cipher.seek(20)
        remaining = end - 20
        if remaining <= 0:
            raise ValueError("Архив пуст.")
        decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
        while remaining:
            chunk = cipher.read(min(remaining, 256 * 1024))
            if not chunk:
                raise ValueError("Архив повреждён.")
            remaining -= len(chunk)
            clear = decryptor.update(chunk)
            if output:
                output.write(clear)
        final = decryptor.finalize()
        if output:
            output.write(final)


def main():
    cli = argparse.ArgumentParser(description="Проверить закрытую копию BH22 на исходном компьютере Windows")
    cli.add_argument("archive", type=Path, help="Файл страны с расширением .aesgcm")
    cli.add_argument("--out", type=Path, help="Извлечь закрытый архив .tar.gz в указанный защищённый каталог")
    args = cli.parse_args()
    if sys.platform != "win32":
        cli.error("Открытие через DPAPI поддерживается на исходном Windows-компьютере.")
    key = args.archive.with_suffix(".key.dpapi")
    try:
        process(args.archive, key, None)
        if args.out:
            with args.out.open("xb") as output:
                try:
                    process(args.archive, key, output)
                except BaseException:
                    output.close()
                    args.out.unlink(missing_ok=True)
                    raise
        print("Подлинность зашифрованной копии подтверждена.")
        return 0
    except Exception as error:
        print(f"Не удалось открыть копию ({type(error).__name__}).", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
