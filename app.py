"""小程序服务中心 Hub：统一保存小程序 AppID/AppSecret、登录换 uid、订阅配额与推送。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional, Tuple

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from nacl.secret import SecretBox
from pydantic import BaseModel

DB_PATH = os.environ.get("HUB_DB", "/data/hub.db")
KEY_FILE = os.environ.get("HUB_MASTER_KEY_FILE", "/data/master.key")
WX_APPID = os.environ.get("HUB_WX_APPID", "").strip()
WX_SECRET = os.environ.get("HUB_WX_SECRET", "").strip()
WX_TEMPLATE_ID = os.environ.get("HUB_WX_TEMPLATE_ID", "").strip()
WX_STATE = os.environ.get("HUB_WX_STATE", "formal").strip() or "formal"
ADMIN_USER = os.environ.get("HUB_ADMIN_USER", "admin").strip() or "admin"
ADMIN_PASSWORD = os.environ.get("HUB_ADMIN_PASSWORD", "")
MOCK_WX = os.environ.get("HUB_MOCK_WX", "0") == "1"
DEFAULT_MAX_QUOTA = int(os.environ.get("HUB_DEFAULT_MAX_QUOTA", "50") or 50)
DEFAULT_DAILY_PUSH_LIMIT = int(os.environ.get("HUB_DEFAULT_DAILY_PUSH_LIMIT", "5000") or 5000)

_lock = threading.RLock()
_ADMIN_FAILS: Dict[str, Tuple[int, float]] = {}
_ADMIN_LOCK = threading.Lock()
ADMIN_MAX_FAILS = int(os.environ.get("HUB_ADMIN_MAX_FAILS", "5") or 5)
ADMIN_LOCK_SECONDS = int(os.environ.get("HUB_ADMIN_LOCK_SECONDS", "600") or 600)


def _db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db


def init_db() -> None:
    with _lock:
        db = _db()
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS gateways(
                gateway_id TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                secret_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                max_quota INTEGER NOT NULL DEFAULT 50,
                daily_push_limit INTEGER NOT NULL DEFAULT 5000,
                push_day TEXT NOT NULL DEFAULT '',
                push_count INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                last_seen REAL
            );
            CREATE TABLE IF NOT EXISTS subjects(
                gateway_id TEXT NOT NULL,
                uid TEXT NOT NULL,
                openid_enc TEXT NOT NULL,
                created_at REAL NOT NULL,
                last_seen REAL,
                PRIMARY KEY(gateway_id, uid)
            );
            CREATE TABLE IF NOT EXISTS quota(
                gateway_id TEXT NOT NULL,
                uid TEXT NOT NULL,
                template_id TEXT NOT NULL,
                available INTEGER NOT NULL DEFAULT 0,
                granted INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                updated_at REAL,
                PRIMARY KEY(gateway_id, uid, template_id)
            );
            CREATE TABLE IF NOT EXISTS quota_events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                gateway_id TEXT NOT NULL,
                uid TEXT NOT NULL,
                delta INTEGER NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                event_id TEXT NOT NULL DEFAULT ''
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_quota_events_unique
                ON quota_events(gateway_id, event_id) WHERE event_id <> '';
            CREATE TABLE IF NOT EXISTS wx_tokens(
                appid TEXT PRIMARY KEY,
                token_enc TEXT NOT NULL,
                expires_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS push_log(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                gateway_id TEXT NOT NULL,
                uid TEXT NOT NULL,
                template_id TEXT NOT NULL,
                page TEXT NOT NULL DEFAULT '',
                errcode INTEGER NOT NULL DEFAULT 0,
                errmsg TEXT NOT NULL DEFAULT '',
                ok INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_push_log_ts ON push_log(ts);
            CREATE TABLE IF NOT EXISTS admin_users(
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                updated_at REAL NOT NULL
            );
            """
        )
        db.commit()
        db.close()
    _seed_admin_from_env()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    return "scrypt$32768$8$1$" + base64.b64encode(salt).decode("ascii") + "$" + base64.b64encode(digest).decode("ascii")


def verify_password(password: str, encoded: str) -> bool:
    try:
        parts = str(encoded or "").split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.b64decode(parts[4])
        expected = base64.b64decode(parts[5])
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected), maxmem=64 * 1024 * 1024)
        return secrets.compare_digest(digest, expected)
    except Exception:
        return False


def _seed_admin_from_env() -> None:
    """首次启动用环境变量引导创建管理员；之后以数据库里的 scrypt 哈希为准。"""
    row = db_row("SELECT 1 FROM admin_users LIMIT 1")
    if row:
        return
    if ADMIN_USER and ADMIN_PASSWORD:
        db_run(
            "INSERT OR REPLACE INTO admin_users(username,password_hash,updated_at) VALUES(?,?,?)",
            (ADMIN_USER, hash_password(ADMIN_PASSWORD), time.time()),
        )


def db_row(sql: str, params: Tuple[Any, ...] = ()) -> Optional[sqlite3.Row]:
    with _lock:
        db = _db()
        try:
            return db.execute(sql, params).fetchone()
        finally:
            db.close()


def db_all(sql: str, params: Tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    with _lock:
        db = _db()
        try:
            return db.execute(sql, params).fetchall()
        finally:
            db.close()


def db_run(sql: str, params: Tuple[Any, ...] = ()) -> None:
    with _lock:
        db = _db()
        try:
            db.execute(sql, params)
            db.commit()
        finally:
            db.close()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _master_key() -> bytes:
    env_key = os.environ.get("HUB_MASTER_KEY", "").strip()
    if env_key:
        try:
            return base64.b64decode(env_key)
        except Exception:
            return hashlib.sha256(env_key.encode("utf-8")).digest()
    try:
        with open(KEY_FILE, "rb") as f:
            data = f.read().strip()
        if len(data) >= 32:
            return data[:32]
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(KEY_FILE) or ".", exist_ok=True)
    key = os.urandom(32)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    try:
        os.chmod(KEY_FILE, 0o600)
    except Exception:
        pass
    return key


def _box() -> SecretBox:
    return SecretBox(_master_key())


def enc_secret(value: str) -> str:
    if not value:
        return ""
    return base64.b64encode(_box().encrypt(value.encode("utf-8"))).decode("ascii")


def dec_secret(value: str) -> str:
    if not value:
        return ""
    return _box().decrypt(base64.b64decode(value.encode("ascii"))).decode("utf-8")


def uid_for(gateway_id: str, openid: str) -> str:
    key = hashlib.sha256(_master_key() + b":uid").digest()
    digest = hmac.new(key, f"{gateway_id}|{openid}".encode("utf-8"), hashlib.sha256).hexdigest()
    return "u_" + digest[:24]


def wx_configured() -> bool:
    return bool(WX_APPID and WX_SECRET and WX_TEMPLATE_ID)


# ------------------------------------------------------------------ WeChat API
async def wx_code2openid(code: str) -> str:
    if MOCK_WX:
        return "mock_" + hashlib.sha256(code.encode("utf-8")).hexdigest()[:24]
    if not (WX_APPID and WX_SECRET):
        raise HTTPException(status_code=503, detail="小程序登录配置未就绪")
    url = "https://api.weixin.qq.com/sns/jscode2session"
    params = {
        "appid": WX_APPID,
        "secret": WX_SECRET,
        "js_code": code,
        "grant_type": "authorization_code",
    }
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            resp = await client.get(url, params=params)
            body = resp.json()
    except Exception as error:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"微信登录接口请求失败：{error}") from error
    openid = str(body.get("openid") or "").strip()
    if not openid:
        errcode = body.get("errcode")
        errmsg = body.get("errmsg") or "微信登录失败"
        raise HTTPException(status_code=400, detail=f"微信登录失败（{errcode}）：{errmsg}")
    return openid


_token_lock = threading.Lock()


async def wx_access_token(force: bool = False) -> str:
    if MOCK_WX:
        return "mock-access-token"
    if not (WX_APPID and WX_SECRET):
        raise HTTPException(status_code=503, detail="小程序配置未就绪")
    now = time.time()
    if not force:
        row = db_row("SELECT token_enc, expires_at FROM wx_tokens WHERE appid=?", (WX_APPID,))
        if row and float(row["expires_at"] or 0) > now + 300:
            try:
                return dec_secret(row["token_enc"])
            except Exception:
                pass
    with _token_lock:
        if not force:
            row = db_row("SELECT token_enc, expires_at FROM wx_tokens WHERE appid=?", (WX_APPID,))
            if row and float(row["expires_at"] or 0) > now + 300:
                try:
                    return dec_secret(row["token_enc"])
                except Exception:
                    pass
        url = "https://api.weixin.qq.com/cgi-bin/token"
        params = {"grant_type": "client_credential", "appid": WX_APPID, "secret": WX_SECRET}
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                resp = await client.get(url, params=params)
                body = resp.json()
        except Exception as error:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"微信 token 请求失败：{error}") from error
        token = str(body.get("access_token") or "").strip()
        if not token:
            raise HTTPException(status_code=502, detail=f"微信 token 获取失败：{body.get('errcode')} {body.get('errmsg')}")
        expires = now + int(body.get("expires_in") or 7200)
        db_run(
            "INSERT INTO wx_tokens(appid,token_enc,expires_at,updated_at) VALUES(?,?,?,?) "
            "ON CONFLICT(appid) DO UPDATE SET token_enc=excluded.token_enc, expires_at=excluded.expires_at, updated_at=excluded.updated_at",
            (WX_APPID, enc_secret(token), expires, now),
        )
        return token


async def wx_send_subscribe(openid: str, template_id: str, page: str, data: Dict[str, Any]) -> Dict[str, Any]:
    if MOCK_WX:
        return {"errcode": 0, "errmsg": "ok"}
    body = {
        "touser": openid,
        "template_id": template_id,
        "page": page,
        "lang": "zh_CN",
        "data": data,
    }
    last = {"errcode": -1, "errmsg": ""}
    for attempt in range(2):
        token = await wx_access_token(force=attempt == 1)
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                resp = await client.post(
                    "https://api.weixin.qq.com/cgi-bin/message/subscribe/send",
                    params={"access_token": token},
                    json=body,
                )
                result = resp.json()
        except Exception as error:  # noqa: BLE001
            last = {"errcode": -1, "errmsg": str(error)}
            if attempt == 0:
                continue
            return last
        code = int(result.get("errcode") or 0)
        last = {"errcode": code, "errmsg": str(result.get("errmsg") or "")}
        if code in (40001, 42001, 42007) and attempt == 0:
            continue
        return last
    return last


# ------------------------------------------------------------------ gateway auth
def _gateway_signature(secret: str, method: str, path: str, timestamp: str, body: bytes) -> str:
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _verify_signature(secret: str, method: str, path: str, ts: str, body: bytes) -> str:
    return _gateway_signature(secret, method, path, ts, body)


async def auth_gateway(
    request: Request,
    x_hub_gateway_id: Optional[str] = Header(None, alias="X-Hub-Gateway-Id"),
    x_hub_timestamp: Optional[str] = Header(None, alias="X-Hub-Timestamp"),
    x_hub_signature: Optional[str] = Header(None, alias="X-Hub-Signature"),
) -> sqlite3.Row:
    if not x_hub_gateway_id or not x_hub_timestamp or not x_hub_signature:
        raise HTTPException(status_code=401, detail="missing gateway credentials")
    row = db_row("SELECT * FROM gateways WHERE gateway_id=?", (x_hub_gateway_id,))
    if not row or not int(row["enabled"] or 0):
        raise HTTPException(status_code=401, detail="gateway unauthorized")
    try:
        skew = abs(time.time() - float(x_hub_timestamp))
    except ValueError:
        raise HTTPException(status_code=401, detail="invalid timestamp")
    if skew > 300:
        raise HTTPException(status_code=401, detail="timestamp expired")
    body = await request.body()
    # 签名使用 Hub 内部 API 路径（不含部署前缀，包含查询字符串）
    path = request.url.path
    if request.url.query:
        path += "?" + request.url.query
    expected = _verify_signature(str(row["secret_hash"]), request.method, path, str(x_hub_timestamp), body)
    # secret_hash 存的是 sha256(secret)，签名必须用原始 secret；此处不支持反推，因此改为 HMAC(key=sha256(secret))
    # 网关侧也用 sha256(gateway_secret) 作为 HMAC key，Hub 无需保存明文 secret。
    if not secrets.compare_digest(expected, x_hub_signature.lower()):
        raise HTTPException(status_code=401, detail="invalid signature")
    if time.time() - float(row["last_seen"] or 0) > 30:
        db_run("UPDATE gateways SET last_seen=? WHERE gateway_id=?", (time.time(), x_hub_gateway_id))
    return row


# ------------------------------------------------------------------ app
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="MoviePilot Relay Hub", lifespan=lifespan)


@app.get("/healthz")
async def healthz():
    return {"ok": True, "wx_configured": wx_configured(), "gateways": len(db_all("SELECT 1 FROM gateways"))}


@app.get("/api/hub/v1/config")
async def hub_config(gw: sqlite3.Row = Depends(auth_gateway)):
    return {
        "success": True,
        "data": {
            "ready": wx_configured(),
            "appid": WX_APPID,
            "template_id": WX_TEMPLATE_ID,
            "state": WX_STATE if WX_STATE in ("developer", "trial", "formal") else "trial",
            "gateway_id": gw["gateway_id"],
        },
    }


def _json_or_400(request: Request, body: bytes) -> Dict[str, Any]:
    if not body:
        return {}
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception as error:
        raise HTTPException(status_code=400, detail=f"invalid json: {error}")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="invalid json object")
    return data


@app.post("/api/hub/v1/auth/exchange")
async def hub_auth_exchange(request: Request, gw: sqlite3.Row = Depends(auth_gateway)):
    payload = _json_or_400(request, await request.body())
    code = str(payload.get("code") or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="missing code")
    openid = await wx_code2openid(code)
    gateway_id = str(gw["gateway_id"])
    uid = uid_for(gateway_id, openid)
    now = time.time()
    db_run(
        "INSERT INTO subjects(gateway_id, uid, openid_enc, created_at, last_seen) VALUES(?,?,?,?,?) "
        "ON CONFLICT(gateway_id, uid) DO UPDATE SET openid_enc=excluded.openid_enc, last_seen=excluded.last_seen",
        (gateway_id, uid, enc_secret(openid), now, now),
    )
    data: Dict[str, Any] = {"uid": uid}
    if payload.get("legacy"):
        data["legacy_openid"] = openid
    return {"success": True, "data": data}


def _subject(gateway_id: str, uid: str) -> Optional[sqlite3.Row]:
    return db_row("SELECT * FROM subjects WHERE gateway_id=? AND uid=?", (gateway_id, uid))


@app.get("/api/hub/v1/quota")
async def hub_quota_get(uid: str = "", gw: sqlite3.Row = Depends(auth_gateway)):
    uid = str(uid or "").strip()
    if not uid or not _subject(str(gw["gateway_id"]), uid):
        raise HTTPException(status_code=404, detail="user not found")
    template_id = WX_TEMPLATE_ID or "default"
    row = db_row(
        "SELECT available, granted, used, updated_at FROM quota WHERE gateway_id=? AND uid=? AND template_id=?",
        (str(gw["gateway_id"]), uid, template_id),
    )
    return {
        "success": True,
        "data": {
            "uid": uid,
            "available": int(row["available"] if row else 0),
            "granted": int(row["granted"] if row else 0),
            "used": int(row["used"] if row else 0),
        },
    }


@app.post("/api/hub/v1/quota/grant")
async def hub_quota_grant(request: Request, gw: sqlite3.Row = Depends(auth_gateway)):
    payload = _json_or_400(request, await request.body())
    gateway_id = str(gw["gateway_id"])
    uid = str(payload.get("uid") or "").strip()
    if not uid or not _subject(gateway_id, uid):
        raise HTTPException(status_code=404, detail="user not found")
    try:
        count = max(1, min(int(payload.get("count") or 1), 10))
    except (TypeError, ValueError):
        count = 1
    template_id = WX_TEMPLATE_ID or "default"
    event_id = str(payload.get("event_id") or "").strip()[:80]
    max_quota = int(gw["max_quota"] or DEFAULT_MAX_QUOTA)
    now = time.time()
    with _lock:
        db = _db()
        try:
            if event_id and db.execute(
                "SELECT 1 FROM quota_events WHERE gateway_id=? AND event_id=?", (gateway_id, event_id)
            ).fetchone():
                row = db.execute(
                    "SELECT available, granted, used FROM quota WHERE gateway_id=? AND uid=? AND template_id=?",
                    (gateway_id, uid, template_id),
                ).fetchone()
                return {"success": True, "data": {"available": int(row["available"] if row else 0), "duplicate": True}}
            row = db.execute(
                "SELECT available, granted, used FROM quota WHERE gateway_id=? AND uid=? AND template_id=?",
                (gateway_id, uid, template_id),
            ).fetchone()
            available = int(row["available"] if row else 0)
            granted = int(row["granted"] if row else 0)
            used = int(row["used"] if row else 0)
            new_available = min(max_quota, available + count)
            delta = new_available - available
            if row:
                db.execute(
                    "UPDATE quota SET available=?, granted=granted+?, updated_at=? WHERE gateway_id=? AND uid=? AND template_id=?",
                    (new_available, max(0, delta), now, gateway_id, uid, template_id),
                )
            else:
                db.execute(
                    "INSERT INTO quota(gateway_id,uid,template_id,available,granted,used,updated_at) VALUES(?,?,?,?,?,?,?)",
                    (gateway_id, uid, template_id, new_available, max(0, delta), used, now),
                )
            db.execute(
                "INSERT INTO quota_events(ts,gateway_id,uid,delta,reason,event_id) VALUES(?,?,?,?,?,?)",
                (now, gateway_id, uid, count, "subscribe_grant", event_id),
            )
            db.commit()
        finally:
            db.close()
    return {"success": True, "data": {"available": new_available, "granted": granted + max(0, delta)}}


@app.post("/api/hub/v1/push/subscribe")
async def hub_push_subscribe(request: Request, gw: sqlite3.Row = Depends(auth_gateway)):
    payload = _json_or_400(request, await request.body())
    gateway_id = str(gw["gateway_id"])
    uid = str(payload.get("uid") or "").strip()
    data = payload.get("data")
    if not uid or not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="missing uid or data")
    if len(json.dumps(data, ensure_ascii=False)) > 4096:
        raise HTTPException(status_code=413, detail="subscribe data too large")
    subject = _subject(gateway_id, uid)
    if not subject:
        raise HTTPException(status_code=404, detail="user not found")
    if not wx_configured():
        raise HTTPException(status_code=503, detail="wechat subscribe not configured")
    template_id = WX_TEMPLATE_ID
    site_id = str(payload.get("site_id") or "").strip()
    page = "pages/chat/chat" + (f"?site={site_id}" if site_id else "")
    # 每天每网关发送上限
    today = time.strftime("%Y-%m-%d")
    max_daily = int(gw["daily_push_limit"] or DEFAULT_DAILY_PUSH_LIMIT)
    now = time.time()
    with _lock:
        db = _db()
        try:
            row = db.execute(
                "SELECT available, granted, used FROM quota WHERE gateway_id=? AND uid=? AND template_id=?",
                (gateway_id, uid, template_id),
            ).fetchone()
            available = int(row["available"] if row else 0)
            if available <= 0:
                db.execute(
                    "INSERT INTO push_log(ts,gateway_id,uid,template_id,page,errcode,errmsg,ok) VALUES(?,?,?,?,?,?,?,0)",
                    (now, gateway_id, uid, template_id, page, 43101, "quota empty"),
                )
                db.commit()
                return {"success": True, "data": {"errcode": 43101, "errmsg": "quota empty", "available": 0}}
            if row:
                cur = db.execute(
                    "UPDATE quota SET available=available-1, used=used+1, updated_at=? "
                    "WHERE gateway_id=? AND uid=? AND template_id=? AND available>0",
                    (now, gateway_id, uid, template_id),
                )
            else:
                cur = None
            if cur is not None and cur.rowcount <= 0:
                db.commit()
                return {"success": True, "data": {"errcode": 43101, "errmsg": "quota empty", "available": 0}}
            if str(gw["push_day"] or "") != today:
                db.execute(
                    "UPDATE gateways SET push_day=?, push_count=1 WHERE gateway_id=?", (today, gateway_id)
                )
                current_daily = 1
            else:
                current_daily = int(gw["push_count"] or 0) + 1
                if current_daily > max_daily:
                    db.execute(
                        "UPDATE quota SET available=available+1, used=MAX(0, used-1), updated_at=? WHERE gateway_id=? AND uid=? AND template_id=?",
                        (now, gateway_id, uid, template_id),
                    )
                    db.commit()
                    return {"success": True, "data": {"errcode": 45009, "errmsg": "gateway daily push limit", "available": available}}
                db.execute("UPDATE gateways SET push_count=? WHERE gateway_id=?", (current_daily, gateway_id))
            db.commit()
        finally:
            db.close()
    try:
        openid = dec_secret(str(subject["openid_enc"]))
    except Exception as error:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"openid decrypt failed: {error}") from error
    result = await wx_send_subscribe(openid, template_id, page, data)
    errcode = int(result.get("errcode") or 0)
    errmsg = str(result.get("errmsg") or "")
    # 处理配额：成功保留扣减；43101 清零；其他失败恢复
    if errcode == 0:
        pass
    elif errcode == 43101:
        db_run(
            "UPDATE quota SET available=0, updated_at=? WHERE gateway_id=? AND uid=? AND template_id=?",
            (time.time(), gateway_id, uid, template_id),
        )
    else:
        db_run(
            "UPDATE quota SET available=available+1, used=MAX(0, used-1), updated_at=? WHERE gateway_id=? AND uid=? AND template_id=?",
            (time.time(), gateway_id, uid, template_id),
        )
    db_run(
        "INSERT INTO push_log(ts,gateway_id,uid,template_id,page,errcode,errmsg,ok) VALUES(?,?,?,?,?,?,?,?)",
        (time.time(), gateway_id, uid, template_id, page, errcode, errmsg, 1 if errcode == 0 else 0),
    )
    row = db_row(
        "SELECT available FROM quota WHERE gateway_id=? AND uid=? AND template_id=?",
        (gateway_id, uid, template_id),
    )
    remaining = int(row["available"] if row else 0)
    return {
        "success": True,
        "data": {
            "errcode": errcode,
            "errmsg": errmsg,
            "available": remaining if errcode != 43101 else 0,
        },
    }


# ------------------------------------------------------------------ admin auth
def admin_required(
    request: Request, authorization: Optional[str] = Header(None)
) -> str:
    if not db_row("SELECT 1 FROM admin_users LIMIT 1") and not ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="hub admin account not initialized")
    ip = ""
    forwarded = request.headers.get("x-forwarded-for") or ""
    if forwarded:
        ip = forwarded.split(",", 1)[0].strip()
    if not ip:
        ip = request.client.host if request.client else "unknown"
    now = time.time()
    with _ADMIN_LOCK:
        rec = _ADMIN_FAILS.get(ip)
        if rec and rec[0] >= ADMIN_MAX_FAILS and now < rec[1]:
            retry = max(1, int(rec[1] - now))
            raise HTTPException(status_code=429, detail=f"登录失败次数过多，请 {retry} 秒后再试")
        if rec and rec[1] > 0 and now >= rec[1]:
            _ADMIN_FAILS.pop(ip, None)
            rec = None
    def fail() -> None:
        with _ADMIN_LOCK:
            cur = _ADMIN_FAILS.get(ip)
            count = (cur[0] if cur else 0) + 1
            if count >= ADMIN_MAX_FAILS:
                _ADMIN_FAILS[ip] = (count, time.time() + ADMIN_LOCK_SECONDS)
            else:
                _ADMIN_FAILS[ip] = (count, 0.0)
    if not authorization or not authorization.lower().startswith("basic "):
        fail()
        raise HTTPException(status_code=401, detail="admin auth required", headers={"WWW-Authenticate": "Basic"})
    try:
        raw = base64.b64decode(authorization.split(" ", 1)[1]).decode("utf-8")
        user, password = raw.split(":", 1)
    except Exception:
        fail()
        raise HTTPException(status_code=401, detail="invalid admin auth", headers={"WWW-Authenticate": "Basic"})
    row = db_row("SELECT password_hash FROM admin_users WHERE username=?", (user,))
    if row:
        ok = verify_password(password, str(row["password_hash"]))
    else:
        # 兼容数据库尚未初始化完成时，仅用环境变量引导；后续请求都以数据库为准
        has_any = db_row("SELECT 1 FROM admin_users LIMIT 1")
        ok = (not has_any) and bool(ADMIN_PASSWORD) and secrets.compare_digest(user, ADMIN_USER) and secrets.compare_digest(password, ADMIN_PASSWORD)
        if ok and not has_any and ADMIN_PASSWORD:
            db_run(
                "INSERT OR REPLACE INTO admin_users(username,password_hash,updated_at) VALUES(?,?,?)",
                (user, hash_password(password), time.time()),
            )
    if not ok:
        fail()
        raise HTTPException(status_code=401, detail="invalid admin auth", headers={"WWW-Authenticate": "Basic"})
    with _ADMIN_LOCK:
        _ADMIN_FAILS.pop(ip, None)
    return user


@app.get("/api/hub-admin/overview")
async def admin_overview(_: str = Depends(admin_required)):
    rows = db_all("SELECT gateway_id,name,domain,notes,enabled,max_quota,daily_push_limit,push_day,push_count,created_at,last_seen FROM gateways ORDER BY created_at DESC")
    gateways = [dict(r) for r in rows]
    return {
        "success": True,
        "data": {
            "appid": WX_APPID,
            "template_id": WX_TEMPLATE_ID,
            "wx_state": WX_STATE,
            "ready": wx_configured(),
            "gateways": gateways,
            "totals": {
                "gateways": len(gateways),
                "subjects": len(db_all("SELECT 1 FROM subjects")),
                "quota_available": sum(
                    int(r["available"] or 0) for r in db_all("SELECT available FROM quota")
                ),
            },
        },
    }


class AdminAccountUpdate(BaseModel):
    current_password: str
    new_password: str


@app.put("/api/hub-admin/account")
async def admin_update_account(body: AdminAccountUpdate, _: str = Depends(admin_required)):
    current = str(body.current_password or "")
    new_password = str(body.new_password or "")
    if len(new_password) < 8:
        raise HTTPException(status_code=400, detail="新密码至少 8 位")
    row = db_row("SELECT username, password_hash FROM admin_users ORDER BY updated_at DESC LIMIT 1")
    if not row:
        raise HTTPException(status_code=500, detail="管理员账号不存在")
    if not verify_password(current, str(row["password_hash"])):
        raise HTTPException(status_code=400, detail="当前密码不正确")
    db_run(
        "UPDATE admin_users SET password_hash=?, updated_at=? WHERE username=?",
        (hash_password(new_password), time.time(), row["username"]),
    )
    return {"success": True, "data": {"username": row["username"], "changed": True}}


class GatewayCreate(BaseModel):
    name: str
    domain: str = ""
    notes: str = ""
    max_quota: int = 50
    daily_push_limit: int = 5000


@app.post("/api/hub-admin/gateways")
async def admin_create_gateway(body: GatewayCreate, _: str = Depends(admin_required)):
    name = str(body.name or "").strip()[:80]
    if not name:
        raise HTTPException(status_code=400, detail="网关名称不能为空")
    gateway_id = "gw_" + secrets.token_hex(6)
    secret = "hgs_" + secrets.token_urlsafe(24)
    now = time.time()
    db_run(
        "INSERT INTO gateways(gateway_id,name,domain,notes,secret_hash,enabled,max_quota,daily_push_limit,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (
            gateway_id,
            name,
            str(body.domain or "").strip()[:255],
            str(body.notes or "").strip()[:500],
            sha256_hex(secret),
            1,
            max(1, min(int(body.max_quota or 50), 500)),
            max(1, int(body.daily_push_limit or 5000)),
            now,
        ),
    )
    return {"success": True, "data": {"gateway_id": gateway_id, "gateway_secret": secret}}


class GatewayUpdate(BaseModel):
    name: Optional[str] = None
    domain: Optional[str] = None
    notes: Optional[str] = None
    enabled: Optional[bool] = None
    max_quota: Optional[int] = None
    daily_push_limit: Optional[int] = None


@app.put("/api/hub-admin/gateways/{gateway_id}")
async def admin_update_gateway(gateway_id: str, body: GatewayUpdate, _: str = Depends(admin_required)):
    row = db_row("SELECT * FROM gateways WHERE gateway_id=?", (gateway_id,))
    if not row:
        raise HTTPException(status_code=404, detail="gateway not found")
    updates: Dict[str, Any] = {}
    if body.name is not None:
        updates["name"] = str(body.name).strip()[:80]
    if body.domain is not None:
        updates["domain"] = str(body.domain).strip()[:255]
    if body.notes is not None:
        updates["notes"] = str(body.notes).strip()[:500]
    if body.enabled is not None:
        updates["enabled"] = 1 if body.enabled else 0
    if body.max_quota is not None:
        updates["max_quota"] = max(1, min(int(body.max_quota), 500))
    if body.daily_push_limit is not None:
        updates["daily_push_limit"] = max(1, int(body.daily_push_limit))
    if updates:
        cols = ", ".join(f"{k}=?" for k in updates)
        db_run(f"UPDATE gateways SET {cols} WHERE gateway_id=?", tuple(updates.values()) + (gateway_id,))
    return {"success": True}


@app.post("/api/hub-admin/gateways/{gateway_id}/rotate-secret")
async def admin_rotate_secret(gateway_id: str, _: str = Depends(admin_required)):
    row = db_row("SELECT gateway_id FROM gateways WHERE gateway_id=?", (gateway_id,))
    if not row:
        raise HTTPException(status_code=404, detail="gateway not found")
    secret = "hgs_" + secrets.token_urlsafe(24)
    db_run("UPDATE gateways SET secret_hash=? WHERE gateway_id=?", (sha256_hex(secret), gateway_id))
    return {"success": True, "data": {"gateway_id": gateway_id, "gateway_secret": secret}}


@app.get("/api/hub-admin/gateways/{gateway_id}/quotas")
async def admin_gateway_quotas(gateway_id: str, _: str = Depends(admin_required)):
    rows = db_all(
        "SELECT q.uid, q.template_id, q.available, q.granted, q.used, q.updated_at, s.last_seen "
        "FROM quota q LEFT JOIN subjects s ON s.gateway_id=q.gateway_id AND s.uid=q.uid "
        "WHERE q.gateway_id=? ORDER BY q.updated_at DESC LIMIT 200",
        (gateway_id,),
    )
    return {"success": True, "data": {"items": [dict(r) for r in rows]}}


@app.get("/admin", response_class=HTMLResponse)
async def admin_page(_: str = Depends(admin_required)):
    return ADMIN_HTML


ADMIN_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relay Hub 管理</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f1117;color:#e5e7eb;margin:0;padding:24px}
h1{font-size:20px} .card{background:#181b24;border:1px solid #2a2f3a;border-radius:12px;padding:16px;margin:14px 0}
input,button{padding:8px 10px;border-radius:8px;border:1px solid #374151;background:#111827;color:#e5e7eb}
button{cursor:pointer;background:#4f46e5;border-color:#4f46e5} .muted{color:#9ca3af;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px} th,td{text-align:left;padding:8px;border-bottom:1px solid #2a2f3a}
code{background:#111827;padding:2px 6px;border-radius:6px;word-break:break-all}
</style></head><body>
<h1>Relay Hub 管理</h1>
<div id="status" class="muted">加载中...</div>
<div class="card">
  <h3>修改管理员密码</h3>
  <input id="curpass" type="password" placeholder="当前密码">
  <input id="newpass" type="password" placeholder="新密码（至少 8 位）">
  <button onclick="changePassword()">修改密码</button>
</div>
<div class="card">
  <h3>新增网关</h3>
  <input id="name" placeholder="网关名称（如 张三的家庭 NAS）">
  <input id="domain" placeholder="域名（如 https://gw.example.com）">
  <input id="notes" placeholder="备注">
  <button onclick="createGateway()">创建</button>
  <div id="created" class="muted" style="margin-top:10px"></div>
</div>
<div class="card">
  <h3>网关列表</h3>
  <table><thead><tr><th>ID</th><th>名称</th><th>域名</th><th>启用</th><th>操作</th></tr></thead>
  <tbody id="rows"></tbody></table>
</div>
<script>
const HUB_BASE = location.pathname.replace(/\/admin\/?.*$/, '');
async function api(path, opts){
  const r = await fetch(HUB_BASE + path, Object.assign({headers:{'Content-Type':'application/json'}}, opts||{}));
  const j = await r.json(); if(!r.ok) throw new Error(j.detail||('HTTP '+r.status)); return j;
}
async function load(){
  const j = await api('/api/hub-admin/overview'); const d = j.data;
  document.getElementById('status').textContent =
    `AppID: ${d.appid||'未配置'} · 模板: ${d.template_id||'未配置'} · 状态: ${d.ready?'就绪':'未配置'} · 网关 ${d.totals.gateways} · 用户 ${d.totals.subjects}`;
  document.getElementById('rows').innerHTML = d.gateways.map(g=>`<tr>
    <td><code>${g.gateway_id}</code></td><td>${g.name}</td><td>${g.domain||''}</td>
    <td>${g.enabled?'是':'否'}</td>
    <td><button onclick="toggle('${g.gateway_id}',${g.enabled?0:1})">${g.enabled?'禁用':'启用'}</button>
    <button onclick="rotate('${g.gateway_id}')">重置密钥</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">暂无网关</td></tr>';
}
async function changePassword(){
  try{
    await api('/api/hub-admin/account',{method:'PUT',body:JSON.stringify({
      current_password:document.getElementById('curpass').value,
      new_password:document.getElementById('newpass').value
    })});
    alert('密码已修改，请关闭页面重新打开并用新密码登录');
  }catch(e){alert(e.message)}
}
async function createGateway(){
  try{
    const j = await api('/api/hub-admin/gateways',{method:'POST',body:JSON.stringify({
      name:document.getElementById('name').value,
      domain:document.getElementById('domain').value,
      notes:document.getElementById('notes').value
    })});
    document.getElementById('created').innerHTML =
      `网关 ID：<code>${j.data.gateway_id}</code><br>Gateway Secret（只显示一次）：<code>${j.data.gateway_secret}</code>`;
    load();
  }catch(e){alert(e.message)}
}
async function toggle(id,enabled){
  await api('/api/hub-admin/gateways/'+id,{method:'PUT',body:JSON.stringify({enabled:!!enabled})}); load();
}
async function rotate(id){
  if(!confirm('重置后原密钥立即失效，确定？')) return;
  const j = await api('/api/hub-admin/gateways/'+id+'/rotate-secret',{method:'POST'});
  alert('新的 Gateway Secret（只显示一次）：\\n'+j.data.gateway_secret);
}
load();
</script></body></html>"""
