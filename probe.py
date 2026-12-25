#!/usr/bin/env python3
import base64, hashlib, json, os, subprocess, sys, time
from coincurve import PrivateKey

HOST = "0.spark.lightspark.com:443"
PROTOSET = "spark_descriptors.pb"
UA = "grpc-node-js/1.9.14"

def grpcurl(method, data=None, token=None, timeout=30):
    cmd = ["grpcurl", "-protoset", PROTOSET, "-max-time", str(timeout), "-user-agent", UA, "-emit-defaults=false"]
    if token: cmd += ["-H", "authorization: Bearer " + token]
    if data is not None: cmd += ["-d", json.dumps(data)]
    cmd += [HOST, method]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); break
    return bytes(out)

def pb_int(field, value): return varint((field << 3) | 0) + varint(value)
def pb_bytes(field, data): return varint((field << 3) | 2) + varint(len(data)) + data
def encode_challenge(version, timestamp, nonce, pubkey):
    b = b""
    if version: b += pb_int(1, version)
    if timestamp: b += pb_int(2, timestamp)
    if nonce: b += pb_bytes(3, nonce)
    if pubkey: b += pb_bytes(4, pubkey)
    return b

def main():
    priv = bytes.fromhex(os.environ["SO_KEY"])
    pk = PrivateKey(priv)
    pub = pk.public_key.format(compressed=True)
    pub_b64 = base64.b64encode(pub).decode()
    out = {"host": HOST, "pub": pub.hex(), "steps": {}}
    rc, so, se = grpcurl("spark.SparkService/get_signing_operator_list", {})
    out["steps"]["anon_so_list"] = {"rc": rc, "out": so[:500], "err": se[:400]}
    rc, so, se = grpcurl("spark_authn.SparkAuthnService/get_challenge", {"publicKey": pub_b64})
    out["steps"]["get_challenge"] = {"rc": rc, "out": so[:300], "err": se[:400]}
    if rc != 0:
        json.dump(out, open("results.json", "w"), indent=1); print(json.dumps(out)); return
    resp = json.loads(so); pc = resp["protectedChallenge"]; ch = pc["challenge"]
    nonce = base64.b64decode(ch["nonce"]); ts = int(ch["timestamp"]); ver = int(ch.get("version", 1))
    cpub = base64.b64decode(ch["publicKey"])
    digest = hashlib.sha256(encode_challenge(ver, ts, nonce, cpub)).digest()
    sig = pk.sign(digest, hasher=None)
    rc2, so2, se2 = grpcurl("spark_authn.SparkAuthnService/verify_challenge", {"protectedChallenge": pc, "signature": base64.b64encode(sig).decode(), "publicKey": pub_b64})
    out["steps"]["verify_challenge"] = {"rc": rc2, "err": se2[:400], "exp": (json.loads(so2).get("expirationTimestamp") if rc2 == 0 else None)}
    if rc2 != 0:
        json.dump(out, open("results.json", "w"), indent=1); print(json.dumps(out)); return
    tok = json.loads(so2)["sessionToken"]
    jobs = json.load(open("jobs_w1.json"))
    res = []
    for j in jobs:
        t0 = time.time()
        rc, so, se = grpcurl(j["method"], j["data"], tok, 30)
        res.append({"label": j["label"], "method": j["method"], "rc": rc, "out": so[:3000], "err": se[:1200], "sec": round(time.time()-t0, 2)})
        time.sleep(1.5)
    out["steps"]["writes"] = res
    json.dump(out, open("results.json", "w"), indent=1)
    print(json.dumps(out)[:2000])

if __name__ == "__main__":
    main()
