"""Lab-only libpq adapter. The pinned driver images already contain libpq."""
import ctypes as c
import json
import os
from pathlib import Path
import re
import time


pq = c.CDLL("libpq.so.5")
ptr, string, integer = c.c_void_p, c.c_char_p, c.c_int


def bind(name, result, *args):
    fn = getattr(pq, name)
    fn.argtypes = args
    fn.restype = result
    return fn


connect = bind("PQconnectdb", ptr, string)
status = bind("PQstatus", integer, ptr)
execute = bind("PQexecParams", ptr, ptr, string, integer, ptr, c.POINTER(string), ptr, ptr, integer)
result_status = bind("PQresultStatus", integer, ptr)
ntuples = bind("PQntuples", integer, ptr)
nfields = bind("PQnfields", integer, ptr)
get = bind("PQgetvalue", string, ptr, integer, integer)
clear = bind("PQclear", None, ptr)
finish = bind("PQfinish", None, ptr)

URI = "sip:m-alice@local.sip"
READ = b"SELECT username, password FROM directory.active WHERE tenant=$1 AND uri=$2 AND device=$3 LIMIT 2"
CHANGE = b"SELECT directory.change($1::boolean)"


def query(statement, params, control=False):
    user = b"directory_control" if control else b"directory_reader"
    conn = connect(b"host=/directory dbname=postgres connect_timeout=2 options='-c statement_timeout=1500' user=" + user)
    if not conn:
        raise RuntimeError("directory connection unavailable")
    try:
        if status(conn) != 0:
            raise RuntimeError("directory connection rejected")
        values = (string * len(params))(*(value.encode() for value in params))
        result = execute(conn, statement, len(params), None, values, None, None, 0)
        if not result:
            raise RuntimeError("directory query unavailable")
        try:
            if result_status(result) != 2:  # PGRES_TUPLES_OK
                raise RuntimeError("directory query rejected")
            if ntuples(result) > 1:
                raise RuntimeError("ambiguous directory entry")
            if ntuples(result) == 0:
                return None
            return tuple(get(result, 0, i).decode() for i in range(nfields(result)))
        finally:
            clear(result)
    finally:
        finish(conn)


def lookup(tenant="blue", uri=URI, device="browser"):
    answer = query(READ, [tenant, uri, device])
    if answer is None:
        return None
    username, password = answer
    assert username == "m-alice.blue" and re.fullmatch("[a-f0-9]{32}", password)
    return password


def change(enabled):
    if query(CHANGE, ["true" if enabled else "false"], control=True) != ("t",):
        raise RuntimeError("directory update failed")


def check_scope():
    assert lookup("green") is None
    assert lookup(uri="sip:m-bob@local.sip") is None
    assert lookup(device="desk") is None
    for sql in (b"SELECT username FROM directory.accounts LIMIT 1", b"SELECT directory.change(false)"):
        try:
            query(sql, [])
        except RuntimeError as error:
            assert str(error) == "directory query rejected"
        else:
            raise AssertionError("reader exceeded its scope")
    assert lookup()
    print("PASS PostgreSQL tenant, URI, device and role boundaries")


def publish(path, second_password=None):
    """A failed refresh must never renew the previous credential lease."""
    password = lookup()
    if password is None:
        return False
    accounts = [{"username": "m-alice.blue", "password": password}]
    if second_password:
        accounts.append({"username": "m-bob.green", "password": second_password})
    staged = path.with_suffix(".next")
    snapshot = {"version": 1, "created_at_unix": int(time.time()),
                "accounts": accounts}
    with os.fdopen(os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        json.dump(snapshot, stream)
    staged.replace(path)
    return True


if __name__ == "__main__":
    assert Path("/.dockerenv").exists() and set(os.listdir("/sys/class/net")) == {"lo"}
    check_scope()
    before = lookup()
    change(False)
    assert lookup() is None
    change(True)
    assert before != lookup()
    print("PASS PostgreSQL disable and rotate")
