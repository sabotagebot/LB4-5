import os

import pytest

from aeslab import config
from aeslab.engine import Params
from aeslab.errors import (AuthTagError, BadContainer, BadParameter, HmacError, KeyRetired,
                           NonceReuse, TruncatedFile, WrongPassword)
from aeslab.service import AesService

PW = "correct horse battery 42"


@pytest.fixture()
def svc(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "PBKDF2_ITERATIONS", 1000)   # прискорення тестів
    s = AesService(str(tmp_path / "ks.json"))
    s.ks.new_key("t", PW, iterations=1000)
    return s


def roundtrip(svc, tmp_path, data, **kw):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(data)
    svc.encrypt("t", PW, str(src), str(enc), Params(**kw))
    svc.decrypt(PW, str(enc), str(dec), Params(aad=kw.get("aad", "")))
    return dec.read_bytes()


@pytest.mark.parametrize("mode", config.MODES)
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 4096, config.CHUNK_SIZE + 3])
def test_roundtrip(svc, tmp_path, mode, size):
    data = os.urandom(size)
    assert roundtrip(svc, tmp_path, data, mode=mode) == data


@pytest.mark.parametrize("bits", config.ALLOWED_KEY_BITS)
def test_key_sizes(svc, tmp_path, bits):
    svc.ks.new_key(f"k{bits}", PW, bits, iterations=1000)
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"x" * 100)
    info = svc.encrypt(f"k{bits}", PW, str(src), str(enc), Params())
    assert info["header"]["alg"] == f"AES-{bits}-GCM"
    svc.decrypt(PW, str(enc), str(dec), Params())
    assert dec.read_bytes() == b"x" * 100


def test_cbc_ansix923_and_gcm_16(svc, tmp_path):
    assert roundtrip(svc, tmp_path, b"abc" * 50, mode="cbc", padding="ansix923") == b"abc" * 50
    assert roundtrip(svc, tmp_path, b"abc" * 50, mode="gcm", gcm_nonce_bytes=16) == b"abc" * 50


@pytest.mark.parametrize("mode,err", [("gcm", AuthTagError), ("cbc", HmacError), ("ctr", HmacError)])
def test_tamper_detected_and_no_plaintext(svc, tmp_path, mode, err):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"secret" * 1000)
    svc.encrypt("t", PW, str(src), str(enc), Params(mode=mode))
    b = bytearray(enc.read_bytes()); b[-40] ^= 1; enc.write_bytes(b)
    with pytest.raises(err):
        svc.decrypt(PW, str(enc), str(dec), Params())
    assert not dec.exists()


def test_header_change_detected(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"data" * 100)
    svc.encrypt("t", PW, str(src), str(enc), Params())
    b = enc.read_bytes().replace(b'"ts":', b'"tS":', 1)
    enc.write_bytes(b)
    with pytest.raises(AuthTagError):
        svc.decrypt(PW, str(enc), str(dec), Params())


def test_aad_mismatch(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"data")
    svc.encrypt("t", PW, str(src), str(enc), Params(aad="A"))
    with pytest.raises(AuthTagError):
        svc.decrypt(PW, str(enc), str(dec), Params(aad="B"))


def test_wrong_password(svc, tmp_path):
    src, enc = tmp_path / "p", tmp_path / "c"
    src.write_bytes(b"data")
    with pytest.raises(WrongPassword):
        svc.encrypt("t", "wrong password 123", str(src), str(enc), Params())


def test_truncated_and_garbage(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"data" * 10)
    svc.encrypt("t", PW, str(src), str(enc), Params(mode="cbc"))
    enc.write_bytes(enc.read_bytes()[:-33])
    with pytest.raises(TruncatedFile):
        svc.decrypt(PW, str(enc), str(dec), Params())
    enc.write_bytes(b"not a container at all")
    with pytest.raises(BadContainer):
        svc.decrypt(PW, str(enc), str(dec), Params())


def test_unique_nonces(svc, tmp_path):
    src = tmp_path / "p"; src.write_bytes(b"a")
    ivs = {svc.encrypt("t", PW, str(src), str(tmp_path / f"c{i}"), Params())["iv"] for i in range(200)}
    assert len(ivs) == 200
    meta = svc.ks.list_keys()[0]
    assert meta["uses"] == 200 and len(meta["nonces"]) == 200


def test_nonce_registry_blocks_reuse(svc):
    kid = svc.ks.list_keys()[0]["key_id"]
    svc.ks.register_use(kid, b"\x01" * 12)
    with pytest.raises(NonceReuse):
        svc.ks.register_use(kid, b"\x01" * 12)


def test_rotation_keeps_old_files_readable(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"old file")
    svc.encrypt("t", PW, str(src), str(enc), Params())
    new = svc.ks.rotate("t", PW)
    assert new["version"] == 2
    statuses = [k["status"] for k in svc.ks.list_keys()]
    assert statuses == ["decrypt-only", "active"]
    svc.decrypt(PW, str(enc), str(dec), Params())
    assert dec.read_bytes() == b"old file"


def test_usage_limit(svc, tmp_path):
    svc.ks.list_keys()[0]["max_uses"] = 2
    src = tmp_path / "p"; src.write_bytes(b"a")
    for i in range(2):
        svc.encrypt("t", PW, str(src), str(tmp_path / f"c{i}"), Params())
    with pytest.raises(KeyRetired):
        svc.encrypt("t", PW, str(src), str(tmp_path / "c3"), Params())


def test_password_change(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"x")
    svc.encrypt("t", PW, str(src), str(enc), Params())
    svc.ks.change_password("t", PW, "new password 456")
    svc.forget_keys()
    svc.decrypt("new password 456", str(enc), str(dec), Params())
    with pytest.raises(WrongPassword):
        AesService(svc.ks.path).decrypt(PW, str(enc), str(dec), Params())


def test_bad_params():
    with pytest.raises(BadParameter):
        Params(mode="ecb").validate()
    with pytest.raises(BadParameter):
        Params(gcm_nonce_bytes=8).validate()
