import hashlib, hmac, io, os, subprocess, sys, tarfile, tempfile

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import gzip

here = os.path.dirname(os.path.abspath(__file__))
raw = os.environ.get("LEDGER_KEY", "").strip()
if len(raw) != 64:
    sys.exit("LEDGER_KEY: missing or wrong length")
key = bytes.fromhex(raw)
blob = open(os.path.join(here, "data", "z.bin"), "rb").read()
body, tag = blob[:-32], blob[-32:]
if not hmac.compare_digest(tag, hmac.new(hashlib.sha256(key + b"mac").digest(), body, hashlib.sha256).digest()):
    sys.exit("LEDGER_KEY: does not match")
dec = Cipher(algorithms.AES(hashlib.sha256(key + b"enc").digest()), modes.CBC(body[:16])).decryptor()
unpad = padding.PKCS7(128).unpadder()
data = gzip.decompress(unpad.update(dec.update(body[16:]) + dec.finalize()) + unpad.finalize())
work = tempfile.mkdtemp()
tarfile.open(fileobj=io.BytesIO(data)).extractall(work, filter="data")
main = next(os.path.join(r, f) for r, _, fs in os.walk(work) for f in fs if f.startswith("narz"))
sys.exit(subprocess.run([sys.executable, main, os.path.join(here, "data"), *sys.argv[1:]]).returncode)
