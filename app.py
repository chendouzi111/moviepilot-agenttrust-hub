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
DEFAULT_MAX_QUOTA = int(os.environ.get("HUB_DEFAULT_MAX_QUOTA", "200") or 200)
DEFAULT_DAILY_PUSH_LIMIT = int(os.environ.get("HUB_DEFAULT_DAILY_PUSH_LIMIT", "5000") or 5000)

_lock = threading.RLock()
_ADMIN_FAILS: Dict[str, Tuple[int, float]] = {}
_ADMIN_LOCK = threading.Lock()
ADMIN_MAX_FAILS = int(os.environ.get("HUB_ADMIN_MAX_FAILS", "5") or 5)
ADMIN_LOCK_SECONDS = int(os.environ.get("HUB_ADMIN_LOCK_SECONDS", "600") or 600)
ADMIN_COOKIE = "hub_admin_session"
ADMIN_SESSION_TTL = int(os.environ.get("HUB_ADMIN_SESSION_TTL", str(12 * 3600)) or 12 * 3600)
ADMIN_COOKIE_SECURE = os.environ.get("HUB_COOKIE_SECURE", "1") not in ("0", "false", "no")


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
                max_quota INTEGER NOT NULL DEFAULT 200,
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
            CREATE TABLE IF NOT EXISTS admin_sessions(
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                csrf TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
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
def _client_ip(request: Request) -> str:
    """获取真实客户端 IP：优先 Nginx X-Real-IP，其次 XFF 最后一跳（防止客户端伪造首跳绕过锁定）。"""
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        return real
    forwarded = request.headers.get("x-forwarded-for") or ""
    if forwarded:
        ip = forwarded.split(",")[-1].strip()
        if ip:
            return ip
    return request.client.host if request.client else "unknown"


def _check_lock(ip: str) -> None:
    now = time.time()
    with _ADMIN_LOCK:
        rec = _ADMIN_FAILS.get(ip)
        if rec and rec[0] >= ADMIN_MAX_FAILS and now < rec[1]:
            retry = max(1, int(rec[1] - now))
            raise HTTPException(status_code=429, detail=f"登录失败次数过多，请 {retry} 秒后再试")
        if rec and rec[1] > 0 and now >= rec[1]:
            _ADMIN_FAILS.pop(ip, None)


def _record_fail(ip: str) -> None:
    with _ADMIN_LOCK:
        cur = _ADMIN_FAILS.get(ip)
        count = (cur[0] if cur else 0) + 1
        if count >= ADMIN_MAX_FAILS:
            _ADMIN_FAILS[ip] = (count, time.time() + ADMIN_LOCK_SECONDS)
        else:
            _ADMIN_FAILS[ip] = (count, 0.0)


def _clear_fail(ip: str) -> None:
    with _ADMIN_LOCK:
        _ADMIN_FAILS.pop(ip, None)


def _verify_admin(username: str, password: str) -> bool:
    row = db_row("SELECT password_hash FROM admin_users WHERE username=?", (username,))
    if row:
        return verify_password(password, str(row["password_hash"]))
    has_any = db_row("SELECT 1 FROM admin_users LIMIT 1")
    ok = (not has_any) and bool(ADMIN_PASSWORD) and secrets.compare_digest(username, ADMIN_USER) and secrets.compare_digest(password, ADMIN_PASSWORD)
    if ok and not has_any and ADMIN_PASSWORD:
        db_run(
            "INSERT OR REPLACE INTO admin_users(username,password_hash,updated_at) VALUES(?,?,?)",
            (username, hash_password(password), time.time()),
        )
    return ok


def _session_from_cookie(request: Request) -> Optional[Dict[str, str]]:
    token = request.cookies.get(ADMIN_COOKIE) or ""
    if not token:
        return None
    token_hash = sha256_hex(token)
    row = db_row("SELECT username, csrf, expires_at FROM admin_sessions WHERE token_hash=?", (token_hash,))
    if not row:
        return None
    if float(row["expires_at"] or 0) < time.time():
        db_run("DELETE FROM admin_sessions WHERE token_hash=?", (token_hash,))
        return None
    return {"username": str(row["username"]), "csrf": str(row["csrf"]), "method": "cookie"}


def admin_required(
    request: Request, authorization: Optional[str] = Header(None)
) -> Dict[str, str]:
    if not db_row("SELECT 1 FROM admin_users LIMIT 1") and not ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="hub admin account not initialized")
    sess = _session_from_cookie(request)
    if sess:
        return sess
    if authorization and authorization.lower().startswith("basic "):
        ip = _client_ip(request)
        _check_lock(ip)
        try:
            raw = base64.b64decode(authorization.split(" ", 1)[1]).decode("utf-8")
            user, password = raw.split(":", 1)
        except Exception:
            _record_fail(ip)
            raise HTTPException(status_code=401, detail="invalid admin auth")
        if not _verify_admin(user, password):
            _record_fail(ip)
            raise HTTPException(status_code=401, detail="invalid admin auth")
        _clear_fail(ip)
        return {"username": user, "csrf": "", "method": "basic"}
    raise HTTPException(status_code=401, detail="请先登录管理页")


def admin_write_required(
    request: Request, admin: Dict[str, str] = Depends(admin_required)
) -> Dict[str, str]:
    if admin.get("method") == "cookie":
        header_csrf = str(request.headers.get("x-csrf-token") or "")
        if not header_csrf or not secrets.compare_digest(header_csrf, str(admin.get("csrf") or "")):
            raise HTTPException(status_code=403, detail="CSRF 校验失败，请刷新页面重试")
    return admin


class AdminLogin(BaseModel):
    username: str
    password: str


@app.post("/api/hub-admin/login")
async def admin_login(request: Request, body: AdminLogin):
    ip = _client_ip(request)
    _check_lock(ip)
    username = str(body.username or "").strip()
    password = str(body.password or "")
    if not username or not password or not _verify_admin(username, password):
        _record_fail(ip)
        raise HTTPException(status_code=401, detail="账号或密码错误")
    _clear_fail(ip)
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = time.time()
    db_run("DELETE FROM admin_sessions WHERE expires_at < ?", (now,))
    db_run(
        "INSERT INTO admin_sessions(token_hash, username, csrf, created_at, expires_at) VALUES(?,?,?,?,?)",
        (sha256_hex(token), username, csrf, now, now + ADMIN_SESSION_TTL),
    )
    resp = JSONResponse({"success": True, "data": {"username": username, "csrf": csrf}})
    resp.set_cookie(
        ADMIN_COOKIE,
        token,
        max_age=ADMIN_SESSION_TTL,
        httponly=True,
        secure=ADMIN_COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return resp


@app.get("/api/hub-admin/me")
async def admin_me(admin: Dict[str, str] = Depends(admin_required)):
    return {"success": True, "data": {"username": admin["username"], "csrf": admin.get("csrf", "")}}


@app.post("/api/hub-admin/logout")
async def admin_logout(request: Request):
    token = request.cookies.get(ADMIN_COOKIE) or ""
    if token:
        db_run("DELETE FROM admin_sessions WHERE token_hash=?", (sha256_hex(token),))
    resp = JSONResponse({"success": True})
    resp.delete_cookie(ADMIN_COOKIE, path="/")
    return resp


@app.get("/api/hub-admin/overview")
async def admin_overview(_: Dict[str, str] = Depends(admin_required)):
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
async def admin_update_account(body: AdminAccountUpdate, admin: Dict[str, str] = Depends(admin_write_required)):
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
    db_run("DELETE FROM admin_sessions WHERE username=?", (row["username"],))
    return {"success": True, "data": {"username": row["username"], "changed": True}}


class GatewayCreate(BaseModel):
    name: str
    domain: str = ""
    notes: str = ""
    max_quota: int = 200
    daily_push_limit: int = 5000


@app.post("/api/hub-admin/gateways")
async def admin_create_gateway(body: GatewayCreate, _: Dict[str, str] = Depends(admin_write_required)):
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
async def admin_update_gateway(gateway_id: str, body: GatewayUpdate, _: Dict[str, str] = Depends(admin_write_required)):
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
async def admin_rotate_secret(gateway_id: str, _: Dict[str, str] = Depends(admin_write_required)):
    row = db_row("SELECT gateway_id FROM gateways WHERE gateway_id=?", (gateway_id,))
    if not row:
        raise HTTPException(status_code=404, detail="gateway not found")
    secret = "hgs_" + secrets.token_urlsafe(24)
    db_run("UPDATE gateways SET secret_hash=? WHERE gateway_id=?", (sha256_hex(secret), gateway_id))
    return {"success": True, "data": {"gateway_id": gateway_id, "gateway_secret": secret}}


@app.get("/api/hub-admin/gateways/{gateway_id}/quotas")
async def admin_gateway_quotas(gateway_id: str, _: Dict[str, str] = Depends(admin_required)):
    rows = db_all(
        "SELECT q.uid, q.template_id, q.available, q.granted, q.used, q.updated_at, s.last_seen "
        "FROM quota q LEFT JOIN subjects s ON s.gateway_id=q.gateway_id AND s.uid=q.uid "
        "WHERE q.gateway_id=? ORDER BY q.updated_at DESC LIMIT 200",
        (gateway_id,),
    )
    return {"success": True, "data": {"items": [dict(r) for r in rows]}}


@app.get("/admin", response_class=HTMLResponse)
async def admin_page():
    return ADMIN_HTML


ADMIN_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Relay Hub · 小程序服务中心</title>
<style>
:root{
  --bg:#080b14; --panel:rgba(21,26,42,.72); --panel2:rgba(28,34,55,.62);
  --line:rgba(255,255,255,.09); --line2:rgba(255,255,255,.14);
  --text:#f3f5fb; --muted:#a7b2cc; --dim:#7f8ba8;
  --accent:#7c5cff; --accent2:#4aa8ff; --ok:#3ddc97; --warn:#ffb454; --bad:#ff6b81;
  --radius:18px;
}
*{box-sizing:border-box}
html{color-scheme:dark}
html,body{height:100%}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,.14);border-radius:99px;border:2px solid transparent;background-clip:content-box}
::-webkit-scrollbar-track{background:transparent}
body{
  margin:0;background:var(--bg);color:var(--text);
  font-family:"SF Pro Display",-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased;overflow-x:hidden;
}
body:before{
  content:"";position:fixed;inset:0;z-index:-3;
  background:
    radial-gradient(900px 600px at 12% 8%,rgba(124,92,255,.26),transparent 60%),
    radial-gradient(760px 520px at 88% 18%,rgba(74,168,255,.20),transparent 62%),
    radial-gradient(720px 560px at 50% 110%,rgba(61,220,151,.10),transparent 60%),
    linear-gradient(160deg,#080b14 0%,#0b1020 55%,#090c16 100%);
}
body:after{
  content:"";position:fixed;inset:0;z-index:-2;pointer-events:none;opacity:.35;
  background-image:radial-gradient(rgba(255,255,255,.16) 1px,transparent 1px);
  background-size:34px 34px;
  mask-image:linear-gradient(180deg,rgba(0,0,0,.5),transparent 70%);
}
.orb{position:fixed;border-radius:50%;filter:blur(56px);opacity:.5;z-index:-1;pointer-events:none}
.orb.o1{width:280px;height:280px;left:-80px;top:-60px;background:#7c5cff}
.orb.o2{width:260px;height:260px;right:-70px;top:12%;background:#2f9bff;opacity:.35}
.orb.o3{width:300px;height:300px;left:40%;bottom:-160px;background:#2fe3a2;opacity:.15}
.hidden{display:none!important}
button{font-family:inherit}
input,button{outline:none}

/* ---------- 登录 ---------- */
.login-wrap{min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:18px 18px;position:relative}
.login-card{
  width:100%;max-width:408px;padding:28px 28px 20px;border-radius:24px;
  background:linear-gradient(180deg,rgba(27,33,54,.88),rgba(15,19,34,.88));
  border:1px solid var(--line2);
  box-shadow:0 30px 80px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.08);
  backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px);
  animation:pop .45s cubic-bezier(.2,.8,.2,1);
}
@keyframes pop{from{opacity:0;transform:translateY(12px) scale(.98)}to{opacity:1;transform:none}}
.brand{display:flex;flex-direction:column;align-items:center;text-align:center;gap:7px;margin-bottom:20px}
.logo{
  width:54px;height:54px;border-radius:17px;display:grid;place-items:center;
  background:linear-gradient(140deg,#906bff 0%,#5d7bff 55%,#3bb7ff 100%);
  box-shadow:0 12px 32px rgba(103,110,255,.45),inset 0 1px 0 rgba(255,255,255,.35);
  font-weight:800;font-size:20px;letter-spacing:.5px;color:#fff;
}
.brand h1{margin:2px 0 0;font-size:21px;letter-spacing:.3px;font-weight:700}
.brand p{margin:0;color:var(--muted);font-size:12.5px}
.brand .badge{
  margin-top:2px;display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;
  background:rgba(124,92,255,.13);border:1px solid rgba(124,92,255,.26);color:#c9bcff;font-size:11.5px;letter-spacing:.4px;
}
.brand .badge i{width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok);display:inline-block}
.field{margin-bottom:12px}
.field label{display:block;font-size:12.5px;color:#c5cfe6;margin:0 0 7px 2px;letter-spacing:.2px}
.input-box{
  display:flex;align-items:center;gap:10px;padding:0 13px;height:46px;border-radius:13px;
  background:rgba(8,12,24,.72);border:1px solid var(--line);
  transition:border-color .2s,box-shadow .2s,background .2s;
}
.input-box:focus-within{border-color:rgba(124,92,255,.75);box-shadow:0 0 0 4px rgba(124,92,255,.14);background:rgba(8,12,24,.9)}
.input-box svg{flex:0 0 auto;width:17px;height:17px;color:#7e8aa8}
.input-box input{
  flex:1;background:transparent;border:0;color:var(--text);font-size:15px;height:100%;
  letter-spacing:.2px;
}
.input-box input::placeholder{color:#6c7996}
.pw-toggle{background:none;border:0;color:#7e8aa8;cursor:pointer;padding:4px;display:grid;place-items:center}
.pw-toggle:hover{color:#c7d0e6}
.login-btn{
  width:100%;height:46px;border:0;border-radius:13px;margin-top:5px;cursor:pointer;
  background:linear-gradient(135deg,#8b6cff 0%,#5a78ff 55%,#3aa9ff 100%);
  color:#fff;font-size:15px;font-weight:600;letter-spacing:1px;
  box-shadow:0 12px 28px rgba(91,111,255,.36),inset 0 1px 0 rgba(255,255,255,.25);
  transition:transform .15s,box-shadow .15s,filter .15s;
}
.login-btn:hover{filter:brightness(1.06);box-shadow:0 16px 34px rgba(91,111,255,.44)}
.login-btn:active{transform:translateY(1px) scale(.995)}
.login-btn:disabled{opacity:.6;cursor:wait;transform:none}
.err{min-height:20px;margin:10px 2px 0;color:#ff8fa0;font-size:12.5px;text-align:center}
.login-foot{margin-top:13px;padding-top:13px;border-top:1px solid var(--line);text-align:center;color:var(--dim);font-size:11px;line-height:1.65}
.login-foot b{color:#9ea9c4;font-weight:500}

/* ---------- 控制台 ---------- */
.app{max-width:1120px;margin:0 auto;padding:22px 20px 48px}
.nav{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:6px 2px 22px}
.nav-brand{display:flex;align-items:center;gap:12px;min-width:0}
.logo.sm{width:42px;height:42px;border-radius:13px;font-size:16px;box-shadow:0 8px 20px rgba(103,110,255,.35)}
.nav-brand h2{margin:0;font-size:17px;font-weight:650;letter-spacing:.2px}
.nav-brand small{display:block;color:var(--muted);font-size:11.5px;margin-top:2px}
.nav-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:flex-end}
.chip{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;border:1px solid var(--line);background:rgba(18,23,40,.65);color:#c3cce1;font-size:12px}
.chip .dot{width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}
.btn{border:1px solid var(--line2);border-radius:11px;background:rgba(22,28,46,.75);color:#e7ebf7;padding:9px 14px;font-size:13px;cursor:pointer;transition:.15s}
.btn:hover{border-color:rgba(255,255,255,.25);background:rgba(33,41,66,.85)}
.btn.primary{border:0;background:linear-gradient(135deg,#8b6cff,#5a78ff);box-shadow:0 8px 20px rgba(91,111,255,.32);font-weight:600}
.btn.primary:hover{filter:brightness(1.07)}
.btn.danger{color:#ff9dac;border-color:rgba(255,107,129,.28);background:rgba(255,107,129,.08)}
.btn.small{padding:6px 10px;font-size:12px;border-radius:9px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.stat{padding:16px 16px 14px;border-radius:16px;background:var(--panel);border:1px solid var(--line);backdrop-filter:blur(16px);box-shadow:inset 0 1px 0 rgba(255,255,255,.04)}
.stat .k{color:var(--muted);font-size:12px;letter-spacing:.3px}
.stat .v{margin-top:7px;font-size:25px;font-weight:700;letter-spacing:.2px}
.stat .v.small{font-size:14px;font-weight:560;word-break:break-all;line-height:1.55;margin-top:8px;color:#dbe2f4}
.grid{display:grid;grid-template-columns:1.25fr .85fr;gap:12px;margin-bottom:12px}
.card{border-radius:var(--radius);background:var(--panel);border:1px solid var(--line);padding:19px 18px;backdrop-filter:blur(18px);box-shadow:0 14px 36px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.04)}
.card h3{margin:0 0 14px;font-size:14px;font-weight:650;display:flex;align-items:center;gap:8px}
.card h3 .tag{font-size:10.5px;color:#a9b5d0;border:1px solid var(--line);padding:2px 7px;border-radius:999px;font-weight:400}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:11px}
.form-grid .span2{grid-column:span 2}
.mini-field label{display:block;font-size:11.5px;color:var(--muted);margin:0 0 5px 1px}
.mini-field input{width:100%;height:40px;border-radius:11px;border:1px solid var(--line);background:rgba(8,12,24,.65);color:var(--text);padding:0 11px;font-size:13px}
.mini-field input:focus{border-color:rgba(124,92,255,.7);box-shadow:0 0 0 3px rgba(124,92,255,.12)}
.card-actions{margin-top:13px;display:flex;align-items:center;gap:10px}
.hint{color:var(--dim);font-size:11.5px;line-height:1.6}
.table-wrap{overflow-x:auto;margin:0 -4px;padding:0 4px}
table{width:100%;border-collapse:separate;border-spacing:0 8px;font-size:12.5px}
thead th{text-align:left;padding:0 10px 2px;color:var(--dim);font-weight:500;font-size:11px;letter-spacing:.4px;white-space:nowrap}
tbody tr{background:rgba(12,16,30,.55);transition:.15s}
tbody tr:hover{background:rgba(24,31,54,.7)}
tbody td{padding:12px 10px;vertical-align:middle;border-top:1px solid rgba(255,255,255,.04);border-bottom:1px solid rgba(255,255,255,.04)}
tbody td:first-child{border-left:1px solid rgba(255,255,255,.04);border-radius:12px 0 0 12px}
tbody td:last-child{border-right:1px solid rgba(255,255,255,.04);border-radius:0 12px 12px 0}
.gid{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#b9c5e2;background:rgba(255,255,255,.04);padding:3px 6px;border-radius:6px;white-space:nowrap}
.gname{font-weight:600;color:#eef1fa}
.gsub{color:var(--dim);font-size:11px;margin-top:3px;word-break:break-all}
.status{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;padding:4px 8px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.status.on{color:#7cf0c0;border-color:rgba(61,220,151,.25);background:rgba(61,220,151,.08)}
.status.off{color:#9aa5bf;background:rgba(255,255,255,.03)}
.status i{width:5px;height:5px;border-radius:50%;background:currentColor}
.row-actions{display:flex;gap:6px;flex-wrap:wrap}
.empty{padding:26px 10px;text-align:center;color:var(--dim);font-size:12.5px}
.toast{
  position:fixed;left:50%;bottom:30px;transform:translate(-50%,14px);z-index:80;
  padding:10px 16px;border-radius:999px;background:rgba(18,24,42,.94);border:1px solid var(--line2);
  color:#e9edf9;font-size:12.5px;box-shadow:0 12px 30px rgba(0,0,0,.4);opacity:0;pointer-events:none;transition:.25s;
}
.toast.show{opacity:1;transform:translate(-50%,0)}
.toast.bad{border-color:rgba(255,107,129,.4);color:#ffb3bf}
.modal-mask{position:fixed;inset:0;z-index:70;background:rgba(4,6,12,.72);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:18px}
.modal{width:100%;max-width:520px;border-radius:22px;padding:24px 22px;background:linear-gradient(180deg,rgba(29,35,58,.98),rgba(15,19,34,.98));border:1px solid var(--line2);box-shadow:0 30px 80px rgba(0,0,0,.55);animation:pop .3s ease}
.modal h3{margin:0 0 6px;font-size:16px}
.modal p{margin:0 0 14px;color:var(--muted);font-size:12.5px;line-height:1.6}
.secret-box{background:rgba(5,8,16,.75);border:1px solid var(--line);border-radius:12px;padding:12px 13px;margin-bottom:10px}
.secret-box .lab{color:var(--dim);font-size:11px;margin-bottom:4px}
.secret-box .val{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:#dfe6fb;word-break:break-all;line-height:1.6}
.modal-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:14px}
.section-title{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:2px}
.section-title h3{margin-bottom:0}
@media (max-height:620px){
  .login-wrap{align-items:flex-start;padding-top:14px}
  .login-card{padding:22px 24px 16px}
  .brand{gap:5px;margin-bottom:15px}
  .brand .badge{display:none}
  .logo{width:46px;height:46px;border-radius:14px;font-size:17px}
  .brand h1{font-size:19px}
  .field{margin-bottom:10px}
  .login-foot{margin-top:10px;padding-top:10px}
}
@media (max-width:860px){
  .stats{grid-template-columns:1fr 1fr}
  .grid{grid-template-columns:1fr}
}
@media (max-width:560px){
  .app{padding:16px 13px 40px}
  .nav{padding-bottom:16px}
  .nav-brand small{display:none}
  .stats{gap:9px}
  .stat{padding:13px 13px 12px;border-radius:14px}
  .stat .v{font-size:21px}
  .login-card{padding:28px 21px 21px;border-radius:22px}
  .table-wrap table{min-width:700px}
  .form-grid{grid-template-columns:1fr}
  .form-grid .span2{grid-column:span 1}
}
</style>
</head>
<body>
<div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>

<section id="loginView" class="login-wrap">
  <form class="login-card" id="loginForm" autocomplete="on">
    <div class="brand">
      <div class="logo">HUB</div>
      <h1>Relay Hub</h1>
      <p>小程序服务中心 · 多网关共享小程序控制台</p>
      <span class="badge"><i></i> 安全连接已启用</span>
    </div>
    <div class="field">
      <label for="username">管理员账号</label>
      <div class="input-box">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.2 3.6-7 8-7s8 2.8 8 7" stroke-linecap="round"/></svg>
        <input id="username" name="username" type="text" placeholder="请输入管理员账号" autocomplete="username" autocapitalize="none" spellcheck="false">
      </div>
    </div>
    <div class="field">
      <label for="password">登录密码</label>
      <div class="input-box">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-linecap="round"/></svg>
        <input id="password" name="password" type="password" placeholder="请输入登录密码" autocomplete="current-password">
        <button type="button" class="pw-toggle" id="pwToggle" aria-label="显示密码">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" width="17" height="17"><path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z"/><circle cx="12" cy="12" r="2.8"/></svg>
        </button>
      </div>
    </div>
    <button class="login-btn" id="loginBtn" type="submit">登录控制台</button>
    <div class="err" id="loginErr"></div>
    <div class="login-foot">
      <b>HTTPS 加密连接</b> · 账号密码仅保存为数据库哈希<br>
      连续失败 5 次将锁定 10 分钟
    </div>
  </form>
</section>

<section id="appView" class="app hidden">
  <nav class="nav">
    <div class="nav-brand">
      <div class="logo sm">HUB</div>
      <div>
        <h2>Relay Hub 控制台</h2>
        <small>多网关共享小程序 · 登录、配额与订阅推送中心</small>
      </div>
    </div>
    <div class="nav-actions">
      <span class="chip"><span class="dot"></span><span id="navUser">管理员</span></span>
      <button class="btn" id="logoutBtn" type="button">退出登录</button>
    </div>
  </nav>

  <div class="stats">
    <div class="stat"><div class="k">已注册网关</div><div class="v" id="statGateways">0</div></div>
    <div class="stat"><div class="k">已识别用户</div><div class="v" id="statSubjects">0</div></div>
    <div class="stat"><div class="k">订阅剩余总次数</div><div class="v" id="statQuota">0</div></div>
    <div class="stat"><div class="k">小程序 AppID / 模板</div><div class="v small" id="statApp">加载中…</div></div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>新增网关 <span class="tag">Gateway</span></h3>
      <div class="form-grid">
        <div class="mini-field"><label>网关名称</label><input id="newName" placeholder="例如：张三的家庭 NAS"></div>
        <div class="mini-field"><label>网关域名</label><input id="newDomain" placeholder="https://gw.example.com"></div>
        <div class="mini-field span2"><label>备注（可选）</label><input id="newNotes" placeholder="例如：朋友家的群晖"></div>
      </div>
      <div class="card-actions">
        <button class="btn primary" id="createBtn" type="button">创建网关</button>
        <span class="hint">创建后生成只显示一次的 Gateway Secret</span>
      </div>
    </div>
    <div class="card">
      <h3>修改管理员密码 <span class="tag">Security</span></h3>
      <div class="form-grid">
        <div class="mini-field"><label>当前密码</label><input id="curPass" type="password" autocomplete="current-password" placeholder="当前登录密码"></div>
        <div class="mini-field"><label>新密码</label><input id="newPass" type="password" autocomplete="new-password" placeholder="至少 8 位"></div>
      </div>
      <div class="card-actions">
        <button class="btn" id="changePwBtn" type="button">修改密码</button>
        <span class="hint">修改后当前登录会失效，需要重新登录</span>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="section-title">
      <h3>网关列表 <span class="tag" id="gwCount">0</span></h3>
      <button class="btn small" id="refreshBtn" type="button">刷新</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>网关</th><th>域名</th><th>状态</th><th>最近连接</th><th>配额上限</th><th>操作</th>
        </tr></thead>
        <tbody id="gatewayRows"></tbody>
      </table>
    </div>
    <div id="emptyGateways" class="empty hidden">还没有网关，点击上方「创建网关」开始接入。</div>
  </div>
</section>

<div class="toast" id="toast"></div>

<div class="modal-mask hidden" id="secretMask">
  <div class="modal">
    <h3 id="secretTitle">网关凭据</h3>
    <p id="secretDesc">请立即复制保存，关闭后将不再显示完整密钥。</p>
    <div class="secret-box"><div class="lab">Gateway ID</div><div class="val" id="secretGid"></div></div>
    <div class="secret-box"><div class="lab">Gateway Secret</div><div class="val" id="secretVal"></div></div>
    <div class="modal-actions">
      <button class="btn" id="copySecretBtn" type="button">复制两组凭据</button>
      <button class="btn primary" id="closeSecretBtn" type="button">我已保存</button>
    </div>
  </div>
</div>

<script>
const HUB_BASE = location.pathname.replace(/\/admin\/?.*$/, '');
const API_BASE = HUB_BASE + '/api/hub-admin';
let csrf = '';
let currentSecret = null;
const $ = (id) => document.getElementById(id);

async function api(path, opts) {
  const options = Object.assign({credentials: 'same-origin'}, opts || {});
  const headers = Object.assign({'Content-Type': 'application/json'}, options.headers || {});
  if (options.method && options.method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  options.headers = headers;
  const resp = await fetch(API_BASE + path, options);
  let body = {};
  try { body = await resp.json(); } catch (e) {}
  if (resp.status === 401 && path !== '/login') {
    showLogin();
    throw new Error(body.detail || '请先登录');
  }
  if (!resp.ok || body.success === false) {
    throw new Error(body.detail || body.message || ('请求失败（' + resp.status + '）'));
  }
  return body.data === undefined ? body : body.data;
}

function toast(text, bad) {
  const el = $('toast');
  el.textContent = text;
  el.className = 'toast show' + (bad ? ' bad' : '');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => { el.className = 'toast'; }, 2600);
}

function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"]/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

function timeAgo(ts) {
  if (!ts) return '从未';
  const diff = Math.max(0, Date.now() / 1000 - Number(ts));
  if (diff < 60) return '刚刚';
  if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
  if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
  return Math.floor(diff / 86400) + ' 天前';
}

function showLogin() {
  csrf = '';
  $('appView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  setTimeout(() => $('username').focus(), 60);
}

function showApp(username) {
  $('loginView').classList.add('hidden');
  $('appView').classList.remove('hidden');
  $('navUser').textContent = username || '管理员';
  loadOverview();
}

async function boot() {
  try {
    const me = await api('/me');
    csrf = me.csrf || '';
    showApp(me.username);
  } catch (e) {
    showLogin();
  }
}

$('loginForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('loginBtn');
  const err = $('loginErr');
  err.textContent = '';
  const username = $('username').value.trim();
  const password = $('password').value;
  if (!username || !password) { err.textContent = '请输入账号和密码'; return; }
  btn.disabled = true; btn.textContent = '正在验证…';
  try {
    const data = await api('/login', {method: 'POST', body: JSON.stringify({username, password})});
    csrf = data.csrf || '';
    $('password').value = '';
    showApp(data.username);
  } catch (e) {
    err.textContent = e.message || '登录失败';
  } finally {
    btn.disabled = false; btn.textContent = '登录控制台';
  }
});

$('pwToggle').addEventListener('click', () => {
  const input = $('password');
  input.type = input.type === 'password' ? 'text' : 'password';
  input.focus();
});

$('logoutBtn').addEventListener('click', async () => {
  try { await api('/logout', {method: 'POST'}); } catch (e) {}
  showLogin();
});

async function loadOverview() {
  try {
    const data = await api('/overview');
    $('statGateways').textContent = data.totals.gateways;
    $('statSubjects').textContent = data.totals.subjects;
    $('statQuota').textContent = data.totals.quota_available;
    $('statApp').textContent = (data.appid || '未配置') + ' / ' + (data.template_id || '未配置');
    $('gwCount').textContent = data.gateways.length;
    renderGateways(data.gateways || []);
  } catch (e) {
    toast(e.message || '加载失败', true);
  }
}

function renderGateways(list) {
  const rows = $('gatewayRows');
  $('emptyGateways').classList.toggle('hidden', list.length > 0);
  rows.innerHTML = list.map((g) => {
    const online = g.last_seen && (Date.now() / 1000 - Number(g.last_seen) < 120);
    return '<tr>' +
      '<td><div class="gname">' + esc(g.name) + '</div><div class="gid">' + esc(g.gateway_id) + '</div>' +
        (g.notes ? '<div class="gsub">' + esc(g.notes) + '</div>' : '') + '</td>' +
      '<td>' + (g.domain ? '<span class="gsub" style="margin:0">' + esc(g.domain) + '</span>' : '<span class="gsub" style="margin:0">未填写</span>') + '</td>' +
      '<td><span class="status ' + (g.enabled ? 'on' : 'off') + '"><i></i>' + (g.enabled ? '已启用' : '已禁用') + '</span></td>' +
      '<td><span class="gsub" style="margin:0">' + (online ? '<span class="status on" style="margin-right:6px"><i></i>在线</span>' : '') + esc(timeAgo(g.last_seen)) + '</span></td>' +
      '<td>' + esc(g.max_quota) + ' 次</td>' +
      '<td><div class="row-actions">' +
        '<button class="btn small" data-action="toggle" data-id="' + esc(g.gateway_id) + '" data-enabled="' + (g.enabled ? '1' : '0') + '">' + (g.enabled ? '禁用' : '启用') + '</button>' +
        '<button class="btn small danger" data-action="rotate" data-id="' + esc(g.gateway_id) + '">重置密钥</button>' +
      '</div></td>' +
    '</tr>';
  }).join('');
}

$('gatewayRows').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-action]');
  if (!btn) return;
  const id = btn.getAttribute('data-id');
  const action = btn.getAttribute('data-action');
  if (action === 'toggle') {
    const enabled = btn.getAttribute('data-enabled') !== '1';
    try {
      await api('/gateways/' + encodeURIComponent(id), {method: 'PUT', body: JSON.stringify({enabled})});
      toast(enabled ? '网关已启用' : '网关已禁用');
      loadOverview();
    } catch (e) { toast(e.message, true); }
  } else if (action === 'rotate') {
    if (!confirm('重置后原 Gateway Secret 会立即失效，确定继续？')) return;
    try {
      const data = await api('/gateways/' + encodeURIComponent(id) + '/rotate-secret', {method: 'POST'});
      showSecret('新的网关凭据', '旧密钥已失效，请把新密钥填到对应网关配置中。', data.gateway_id, data.gateway_secret);
      loadOverview();
    } catch (e) { toast(e.message, true); }
  }
});

function showSecret(title, desc, gid, secret) {
  currentSecret = {gid, secret};
  $('secretTitle').textContent = title;
  $('secretDesc').textContent = desc;
  $('secretGid').textContent = gid;
  $('secretVal').textContent = secret;
  $('secretMask').classList.remove('hidden');
}

$('closeSecretBtn').addEventListener('click', () => {
  $('secretMask').classList.add('hidden');
  currentSecret = null;
});

$('copySecretBtn').addEventListener('click', async () => {
  if (!currentSecret) return;
  const text = 'Gateway ID: ' + currentSecret.gid + '\nGateway Secret: ' + currentSecret.secret;
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制到剪贴板');
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast('已复制到剪贴板'); } catch (err) { toast('复制失败，请手动选择复制', true); }
    document.body.removeChild(ta);
  }
});

$('createBtn').addEventListener('click', async () => {
  const name = $('newName').value.trim();
  const domain = $('newDomain').value.trim();
  const notes = $('newNotes').value.trim();
  if (!name) { toast('请填写网关名称', true); return; }
  if (domain && !/^https:\/\//i.test(domain)) { toast('网关域名必须以 https:// 开头', true); return; }
  const btn = $('createBtn');
  btn.disabled = true;
  try {
    const data = await api('/gateways', {method: 'POST', body: JSON.stringify({name, domain, notes})});
    $('newName').value = ''; $('newDomain').value = ''; $('newNotes').value = '';
    showSecret('网关创建成功', 'Gateway Secret 只显示这一次，请复制后填到网关配置中。', data.gateway_id, data.gateway_secret);
    loadOverview();
  } catch (e) { toast(e.message || '创建失败', true); }
  finally { btn.disabled = false; }
});

$('changePwBtn').addEventListener('click', async () => {
  const current = $('curPass').value;
  const next = $('newPass').value;
  if (!current || !next) { toast('请填写当前密码和新密码', true); return; }
  if (next.length < 8) { toast('新密码至少 8 位', true); return; }
  try {
    await api('/account', {method: 'PUT', body: JSON.stringify({current_password: current, new_password: next})});
    $('curPass').value = ''; $('newPass').value = '';
    toast('密码已修改，请重新登录');
    setTimeout(() => showLogin(), 700);
  } catch (e) { toast(e.message, true); }
});

$('refreshBtn').addEventListener('click', () => { loadOverview(); toast('已刷新'); });

window.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape' && !$('secretMask').classList.contains('hidden')) {
    $('secretMask').classList.add('hidden');
    currentSecret = null;
  }
});

boot();
</script>
</body>
</html>
"""
