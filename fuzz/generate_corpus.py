"""Create bounded nonsecret seed inputs for all FileEncrypt fuzz targets."""
import base64
import zlib
from pathlib import Path
from zipfile import ZipFile, ZIP_STORED

path = Path(__file__).parent / "corpus" / "zip_reader" / "one-entry.zip"
path.parent.mkdir(parents=True, exist_ok=True)
with ZipFile(path, "w", compression=ZIP_STORED) as archive:
    archive.writestr("0123456789abcdef0123456789abcdef.fenc", b"FENC\x03")
print(path)

corpus = Path(__file__).parent / "corpus"


def seed(target, name, data):
    destination = corpus / target / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    print(destination)


for version in range(1, 8):
    header = b"FENC" + bytes([version]) + bytes(2048)
    seed("encrypted_formats", f"header-v{version}", header)
    seed("cancellation", f"partial-v{version}", header)


def encoded(size):
    return base64.b64encode(bytes(size))


seed("key_formats", "plain-v1", b"FileEncrypt-Key-v1\n" + encoded(32) + b"\n")
seed("key_formats", "protected-v2", b"\n".join([
    b"FileEncrypt-Key-v2", b"pbkdf2-sha256:600000", encoded(16), encoded(32), encoded(64), b"",
]))
seed("key_formats", "recoverable-v3", b"\n".join([
    b"FileEncrypt-Key-v3", b"pbkdf2-sha256:600000", encoded(16), encoded(32), encoded(32), encoded(64), encoded(64), b"",
]))
seed("key_formats", "access-record", b"\n".join([
    b"FileEncrypt-Emergency-Access-v1", b"pbkdf2-sha256:600000", encoded(16), encoded(32), encoded(32), b"",
]))
for name in [b"a.txt", b"../escape", b"/absolute", b"nested/file.txt", b"a\x00.txt"]:
    seed("authenticated_metadata", f"name-{name.hex()}", bytes([0, len(name)]) + name + b"content")
    # The harness's decoded-size metadata comes from the first name byte.
    content = b"x" * (name[0] * 256)
    seed("authenticated_metadata", f"compressed-{name.hex()}", bytes([1, len(name)]) + name + zlib.compress(content))
