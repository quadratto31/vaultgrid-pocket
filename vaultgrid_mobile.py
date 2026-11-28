# -*- coding: utf-8 -*-
"""
VaultGrid Pocket — Jednoduchý osobní cloud pro telefony i počítače 
Žádné složité správcovské tabulky: jen čisté složky, fotogalerie, přetažení souborů myší,
rychlé poznámky, sdílení jedním kliknutím a offline trezor bez internetu.
"""
import os
import re
import time
import hmac
import json
import html
import hashlib
import secrets
import urllib.request
import urllib.parse
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, Form, UploadFile, File, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from supabase import create_client, Client
from huggingface_hub import HfApi

app = FastAPI(title="VaultGrid Pocket", version="2.0-UNIVERSAL")

SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY")
HF_TOKEN = os.environ.get("HF_TOKEN")
HF_REPO_ID = os.environ.get("HF_REPO_ID")

supabase: Client | None = create_client(SUPABASE_URL, SUPABASE_KEY) if (SUPABASE_URL and SUPABASE_KEY) else None
hf_api = HfApi(token=HF_TOKEN) if HF_TOKEN else None

VIDEO_EXTENSIONS = {"mp4", "mov", "avi", "webm", "mkv"}
AUDIO_EXTENSIONS = {"mp3", "wav", "flac", "ogg", "m4a"}
IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp", "svg", "heic"}
TEXT_EXTENSIONS = {"txt", "md", "py", "html", "css", "js", "json", "csv", "xml", "yml", "yaml", "log"}

SYSTEM_PROVIDERS = {
    "vault_chat", "system_lock", "vault_ota_module", "vault_note_item", "vault_pool",
    "vault_quota", "vault_audit", "vault_backup_profile", "vault_backup_snapshot",
    "vault_drop", "vault_rule", "vault_api_token", "vault_watch_progress",
    "vault_file_tag", "vault_leecher_log", "vault_raid_folder", "vault_raid_mirror",
    "vault_chunk_manifest", "vault_page"
}

def normalize_remote_url(raw_url: str) -> str:
    if not raw_url or not raw_url.startswith(("http://", "https://")):
        return raw_url
    parsed = urllib.parse.urlsplit(raw_url)
    safe_path = urllib.parse.quote(urllib.parse.unquote(parsed.path), safe="/:@!$&'()*+,;=-._~")
    safe_query = urllib.parse.quote(urllib.parse.unquote(parsed.query), safe="=&?/:@!$'()*+,;=-._~")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, safe_path, safe_query, parsed.fragment))

def build_hf_public_url(repo_id: str, repo_path: str) -> str:
    clean_path = repo_path.lstrip("/")
    encoded_path = urllib.parse.quote(clean_path, safe="/:@!$&'()*+,;=-._~")
    return f"https://huggingface.co/datasets/{repo_id}/resolve/main/{encoded_path}"

def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, dklen=64)
    return dk[:32], dk[32:]

def _keystream_xor(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    pos = 0
    total = len(data)
    while pos < total:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        chunk_len = min(32, total - pos)
        for i in range(chunk_len):
            out[pos + i] = data[pos + i] ^ block[i]
        pos += chunk_len
        counter += 1
    return bytes(out)

def vaultcrypt_encrypt(raw_data: bytes, password: str) -> bytes:
    magic = b"VGCRYPT1"
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(password, salt)
    ciphertext = _keystream_xor(raw_data, enc_key, nonce)
    tag = hmac.new(mac_key, magic + salt + nonce + ciphertext, hashlib.sha256).digest()
    return magic + salt + nonce + tag + ciphertext

def vaultcrypt_decrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < 72 or not blob.startswith(b"VGCRYPT1"):
        raise ValueError("Neplatný formát zamčeného souboru.")
    magic, salt, nonce, tag, ciphertext = blob[:8], blob[8:24], blob[24:40], blob[40:72], blob[72:]
    enc_key, mac_key = _derive_keys(password, salt)
    expected_tag = hmac.new(mac_key, magic + salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Zadali jste nesprávné heslo k souboru.")
    return _keystream_xor(ciphertext, enc_key, nonce)

def is_system_record(item: dict) -> bool:
    fname = item.get("filename", "")
    provider = item.get("storage_provider", "")
    return (provider in SYSTEM_PROVIDERS or fname.startswith(".slozkové_meta_") or fname.startswith(".vault_"))

def verify_user(username: str, password: str) -> dict | None:
    if not (supabase and username and password):
        return None
    try:
        res = supabase.table("nxt_users").select("*").eq("username", username).execute()
        if res.data and res.data[0].get("password") == password:
            return res.data[0]
    except Exception:
        pass
    return None

def get_active_write_repo() -> str:
    if HF_REPO_ID:
        return HF_REPO_ID
    if supabase:
        res = supabase.table("nxt_files").select("*").eq("storage_provider", "vault_pool").eq("is_deleted", False).execute()
        for row in (res.data or []):
            data = json.loads(row.get("file_url", "{}"))
            if data.get("repo_id"):
                return data["repo_id"]
    return ""

def get_user_quota_bytes(target_user: str) -> int:
    if not supabase:
        return 0
    try:
        res = supabase.table("nxt_files").select("*").eq("owner", target_user).eq("storage_provider", "vault_quota").eq("is_deleted", False).execute()
        if res.data:
            return int(res.data[-1].get("size", 0))
    except Exception:
        pass
    return 0

# --- PWA MANIFEST, IKONY & SERVICE WORKER ---
ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#2563eb"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="112" fill="url(#bg)"/>
  <rect x="112" y="128" width="288" height="104" rx="24" fill="none" stroke="#ffffff" stroke-width="26"/>
  <rect x="112" y="280" width="288" height="104" rx="24" fill="none" stroke="#60a5fa" stroke-width="26"/>
  <circle cx="168" cy="180" r="16" fill="#34d399"/>
  <circle cx="168" cy="332" r="16" fill="#60a5fa"/>
</svg>"""

@app.get("/icon.svg")
def pwa_icon_svg():
    return Response(content=ICON_SVG, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

@app.get("/manifest.webmanifest")
def pwa_manifest():
    manifest = {
        "name": "VaultGrid Pocket",
        "short_name": "VaultGrid",
        "description": "Jednoduchý osobní cloud pro vaše fotky, dokumenty a soubory.",
        "start_url": "/?source=pwa",
        "scope": "/",
        "display": "standalone",
        "background_color": "#090b0e",
        "theme_color": "#090b0e",
        "icons": [
            {"src": "/icon.svg", "sizes": "192x192", "type": "image/svg+xml", "purpose": "any maskable"},
            {"src": "/icon.svg", "sizes": "512x512", "type": "image/svg+xml", "purpose": "any maskable"},
        ],
        "share_target": {
            "action": "/share-target",
            "method": "POST",
            "enctype": "multipart/form-data",
            "params": {
                "title": "title",
                "text": "text",
                "url": "url",
                "files": [{"name": "media", "accept": ["*/*"]}]
            }
        }
    }
    return Response(content=json.dumps(manifest, ensure_ascii=False), media_type="application/manifest+json")

SW_JS = """
const CACHE_NAME = 'vaultgrid-pocket-v2';
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE_NAME).then((c) => c.addAll(['/', '/manifest.webmanifest', '/icon.svg'])));
  self.skipWaiting();
});
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method === 'POST' && url.pathname === '/share-target') {
    event.respondWith((async () => {
      try {
        const formData = await event.request.formData();
        const files = formData.getAll('media');
        const db = await new Promise((resolve, reject) => {
          const req = indexedDB.open('vg_share_queue', 1);
          req.onupgradeneeded = () => req.result.createObjectStore('queue', { autoIncrement: true });
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        const tx = db.transaction('queue', 'readwrite');
        for (const f of files) {
          if (f && f.size > 0) tx.objectStore('queue').add({ name: f.name || ('sdileno_' + Date.now()), type: f.type, file: f });
        }
        await new Promise((res) => { tx.oncomplete = res; });
        return Response.redirect('/?shared=1', 303);
      } catch (err) { return Response.redirect('/?shared_err=1', 303); }
    })());
    return;
  }
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/')) return;
  event.respondWith(
    fetch(event.request).then((res) => {
      if (res && res.status === 200 && url.origin === location.origin) {
        const clone = res.clone();
        caches.open(CACHE_NAME).then((c) => c.put(event.request, clone));
      }
      return res;
    }).catch(() => caches.match(event.request).then((c) => c || caches.match('/')))
  );
});
"""

@app.get("/sw.js")
def pwa_service_worker():
    return Response(content=SW_JS, media_type="application/javascript", headers={"Service-Worker-Allowed": "/"})

@app.post("/share-target", response_class=HTMLResponse)
async def fallback_share_target():
    return HTMLResponse('<meta http-equiv="refresh" content="0;url=/?shared=1">')

# --- JEDNODUCHÉ API PRO MOBIL I POČÍTAČ ---
@app.post("/api/mobile/bootstrap")
def api_mobile_bootstrap(username: str = Form(...), password: str = Form(...)):
    user = verify_user(username, password)
    if not user:
        return JSONResponse({"ok": False, "error": "Neplatné přihlašovací údaje."}, status_code=401)

    rows = supabase.table("nxt_files").select("*").eq("owner", username).eq("is_deleted", False).execute().data or []
    files = []
    folders = {"/", "/Fotky", "/Dokumenty", "/Stažené", "/Poznámky"}

    for r in rows:
        if r.get("storage_provider") in SYSTEM_PROVIDERS:
            continue
        fld = r.get("folder", "/")
        if fld:
            folders.add(fld)
        if not is_system_record(r):
            ext = r["filename"].split(".")[-1].lower() if "." in r["filename"] else ""
            ftype = "file"
            if ext in IMAGE_EXTENSIONS:
                ftype = "image"
            elif ext in VIDEO_EXTENSIONS:
                ftype = "video"
            elif ext in AUDIO_EXTENSIONS:
                ftype = "audio"
            elif ext == "pdf":
                ftype = "pdf"
            elif ext in TEXT_EXTENSIONS:
                ftype = "text"
            files.append({
                "id": r["id"],
                "filename": r["filename"],
                "folder": fld,
                "size": int(r.get("size", 0)),
                "file_url": normalize_remote_url(r.get("file_url", "#")),
                "type": ftype,
                "encrypted": r["filename"].endswith(".vgenc"),
            })

    files.sort(key=lambda x: x["id"], reverse=True)
    return JSONResponse({
        "ok": True,
        "username": username,
        "used_bytes": sum(f["size"] for f in files),
        "quota_bytes": get_user_quota_bytes(username),
        "folders": sorted(list(folders)),
        "files": files
    })

@app.post("/api/mobile/upload")
async def api_mobile_upload(
    username: str = Form(...), password: str = Form(...), folder: str = Form("/Fotky"),
    encrypt_pass: str = Form(""), file: UploadFile = File(...)
):
    user = verify_user(username, password)
    if not user:
        return JSONResponse({"ok": False, "error": "Neautorizováno"}, status_code=401)
    raw_bytes = await file.read()
    if not raw_bytes:
        return JSONResponse({"ok": False, "error": "Prázdný soubor"}, status_code=400)

    final_name = file.filename or f"soubor_{int(time.time())}.bin"
    final_bytes = raw_bytes
    if encrypt_pass.strip():
        final_bytes = vaultcrypt_encrypt(raw_bytes, encrypt_pass.strip())
        final_name = final_name + ".vgenc"

    clean_folder = "/" + folder.strip("/") if folder.strip("/") else "/Fotky"
    repo_id = get_active_write_repo()
    repo_path = f"{username}{clean_folder}/{final_name}".replace("//", "/")

    if hf_api and repo_id:
        hf_api.upload_file(path_or_fileobj=final_bytes, path_in_repo=repo_path, repo_id=repo_id, repo_type="dataset")
        public_url = build_hf_public_url(repo_id, repo_path)
    else:
        public_url = "#"

    supabase.table("nxt_files").insert({
        "owner": username, "filename": final_name, "storage_provider": "huggingface",
        "file_url": public_url, "folder": clean_folder, "size": len(final_bytes), "is_deleted": False
    }).execute()
    return JSONResponse({"ok": True, "filename": final_name, "folder": clean_folder})

@app.post("/api/mobile/create-folder")
def api_mobile_create_folder(username: str = Form(...), password: str = Form(...), name: str = Form(...)):
    user = verify_user(username, password)
    if not user:
        return JSONResponse({"ok": False}, status_code=401)
    clean_name = name.strip().replace("/", "")
    if not clean_name:
        return JSONResponse({"ok": False}, status_code=400)
    new_path = f"/{clean_name}"
    supabase.table("nxt_files").insert({
        "owner": username, "filename": f".slozkové_meta_{clean_name}", "storage_provider": "system",
        "file_url": "#", "folder": new_path, "size": 0, "is_deleted": False
    }).execute()
    return JSONResponse({"ok": True, "folder": new_path})

@app.post("/api/mobile/delete")
def api_mobile_delete(username: str = Form(...), password: str = Form(...), file_id: int = Form(...)):
    if not verify_user(username, password):
        return JSONResponse({"ok": False}, status_code=401)
    supabase.table("nxt_files").update({"is_deleted": True}).eq("id", file_id).eq("owner", username).execute()
    return JSONResponse({"ok": True})

@app.post("/api/mobile/quick-note")
def api_mobile_quick_note(username: str = Form(...), password: str = Form(...), title: str = Form(""), content: str = Form(...)):
    if not verify_user(username, password):
        return JSONResponse({"ok": False}, status_code=401)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_title = re.sub(r"[^a-zA-Z0-9áčďéěíňóřšťúůýžÁČĎÉĚÍŇÓŘŠŤÚŮÝŽ_-]", "_", title.strip()) or f"poznamka_{ts}"
    fname = f"{safe_title}.md"
    raw = f"# {title.strip() or 'Moje poznámka'}\n\n{content.strip()}\n".encode("utf-8")
    repo_id = get_active_write_repo()
    repo_path = f"{username}/Poznámky/{fname}"
    if hf_api and repo_id:
        hf_api.upload_file(path_or_fileobj=raw, path_in_repo=repo_path, repo_id=repo_id, repo_type="dataset")
        purl = build_hf_public_url(repo_id, repo_path)
    else:
        purl = "#"
    supabase.table("nxt_files").insert({
        "owner": username, "filename": fname, "storage_provider": "huggingface",
        "file_url": purl, "folder": "/Poznámky", "size": len(raw), "is_deleted": False
    }).execute()
    return JSONResponse({"ok": True})

@app.post("/api/mobile/vaultdrop")
def api_mobile_vaultdrop(request: Request, username: str = Form(...), password: str = Form(...), file_id: int = Form(...)):
    if not verify_user(username, password):
        return JSONResponse({"ok": False}, status_code=401)
    rec = (supabase.table("nxt_files").select("*").eq("id", file_id).eq("owner", username).execute().data or [None])[0]
    if not rec:
        return JSONResponse({"ok": False}, status_code=404)
    token = secrets.token_urlsafe(10)
    exp_str = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%d %H:%M UTC")
    meta = json.dumps({"type": "download", "token": token, "file_id": file_id, "label": rec["filename"], "expires_at": exp_str}, ensure_ascii=False)
    supabase.table("nxt_files").insert({
        "owner": username, "filename": token, "storage_provider": "vault_drop",
        "file_url": meta, "folder": "/_drops", "size": 0, "is_deleted": False
    }).execute()
    base = str(request.base_url).rstrip("/")
    if "onrender.com" in base and base.startswith("http://"):
        base = "https://" + base[len("http://"):]
    return JSONResponse({"ok": True, "share_url": f"{base}/drop/{token}", "filename": rec["filename"]})

@app.get("/drop/{token}", response_class=HTMLResponse)
def mobile_public_drop(token: str):
    if not supabase:
        return HTMLResponse("Offline", status_code=503)
    res = supabase.table("nxt_files").select("*").eq("storage_provider", "vault_drop").eq("filename", token).execute()
    if not res.data:
        return HTMLResponse("Odkaz již neexistuje.", status_code=404)
    meta = json.loads(res.data[0].get("file_url", "{}"))
    f_rec = (supabase.table("nxt_files").select("*").eq("id", meta.get("file_id")).execute().data or [None])[0]
    if not f_rec:
        return HTMLResponse("Soubor nenalezen.", status_code=404)
    safe_dl = html.escape(normalize_remote_url(f_rec["file_url"]))
    return HTMLResponse(f"""<!DOCTYPE html><html lang="cs"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{html.escape(f_rec['filename'])}</title>
    <style>body{{margin:0;background:#090b0e;color:#f3f4f6;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px;}}
    .card{{background:#131720;border:1px solid #262d3d;border-radius:22px;padding:30px;max-width:420px;width:100%;text-align:center;}}
    .btn{{display:block;background:#2563eb;color:#fff;text-decoration:none;padding:15px;border-radius:14px;font-weight:700;margin-top:18px;}}</style></head>
    <body><div class="card"><h2>Sdílený soubor z VaultGridu</h2><p style="font-size:16px;">{html.escape(f_rec['filename'])}</p>
    <a href="{safe_dl}" download class="btn">Stáhnout soubor</a></div></body></html>""")

@app.post("/api/mobile/decrypt")
def api_mobile_decrypt(username: str = Form(...), password: str = Form(...), file_id: int = Form(...), decrypt_pass: str = Form(...)):
    if not verify_user(username, password):
        return Response("Unauthorized", status_code=401)
    rec = (supabase.table("nxt_files").select("*").eq("id", file_id).eq("owner", username).execute().data or [None])[0]
    if not rec:
        return Response("Not found", status_code=404)
    try:
        with urllib.request.urlopen(normalize_remote_url(rec["file_url"]), timeout=12) as resp:
            enc_bytes = resp.read()
        plain = vaultcrypt_decrypt(enc_bytes, decrypt_pass.strip())
        orig_name = rec["filename"][:-6] if rec["filename"].endswith(".vgenc") else rec["filename"]
        return Response(content=plain, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{orig_name}"'})
    except Exception as e:
        return Response(str(e), status_code=400)

# --- UNIVERZÁLNÍ UŽIVATELSKÉ ROZHRANÍ (MOBIL I POČÍTAČ PRO LAIKY) ---
@app.get("/", response_class=HTMLResponse)
def universal_consumer_app():
    return """<!DOCTYPE html>
<html lang="cs" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#090b0e">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="VaultGrid">
    <link rel="manifest" href="/manifest.webmanifest">
    <link rel="icon" href="/icon.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="/icon.svg">
    <title>VaultGrid Pocket — Váš osobní cloud</title>
    <style>
        :root {
            --bg: #090b0e;
            --surface: #131720;
            --surface-2: #1b212e;
            --border: #262e3f;
            --text: #f3f4f6;
            --muted: #9ca3af;
            --accent: #3b82f6;
            --accent-bg: rgba(59, 130, 246, 0.14);
            --success: #10b981;
            --danger: #ef4444;
            --safe-top: env(safe-area-inset-top, 0px);
            --safe-bottom: env(safe-area-inset-bottom, 0px);
        }
        html[data-theme="light"] {
            --bg: #f4f6f9;
            --surface: #ffffff;
            --surface-2: #f8fafc;
            --border: #e2e8f0;
            --text: #0f172a;
            --muted: #64748b;
            --accent: #2563eb;
            --accent-bg: rgba(37, 99, 235, 0.10);
        }
        * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
        body {
            margin: 0;
            background: var(--bg);
            color: var(--text);
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            font-size: 15px;
            line-height: 1.5;
            padding-top: calc(60px + var(--safe-top));
            padding-bottom: calc(80px + var(--safe-bottom));
        }

        /* UVÍTACÍ NAČÍTACÍ OBRAZOVKA (WELCOME SPLASH) */
        .welcome-splash {
            position: fixed; inset: 0; background: var(--bg); z-index: 95;
            display: flex; flex-direction: column; align-items: center; justify-content: center;
            padding: 24px; text-align: center; transition: opacity 0.45s ease, visibility 0.45s ease;
        }
        .welcome-splash.hidden { opacity: 0; visibility: hidden; pointer-events: none; }
        .splash-bar-wrap { width: 220px; height: 6px; background: var(--surface-2); border-radius: 6px; overflow: hidden; margin-top: 18px; }
        .splash-bar { height: 100%; width: 25%; background: linear-gradient(90deg, #2563eb, #38bdf8); transition: width 0.35s ease; }

        /* HORNÍ LIŠTA */
        .app-header {
            position: fixed; top: 0; left: 0; right: 0;
            height: calc(60px + var(--safe-top));
            padding: var(--safe-top) 20px 0 20px;
            background: rgba(9, 11, 14, 0.88);
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            border-bottom: 1px solid var(--border);
            display: flex; align-items: center; justify-content: space-between;
            z-index: 40;
        }
        html[data-theme="light"] .app-header { background: rgba(255, 255, 255, 0.92); }
        .header-title { font-size: 17px; font-weight: 800; display: flex; align-items: center; gap: 10px; }
        .status-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--success); }

        /* DESKTOP SIDEBAR + MOBILE TAB BAR (RESPONZIVNÍ ADAPTACE) */
        .desktop-sidebar { display: none; }
        .tab-bar {
            position: fixed; bottom: 0; left: 0; right: 0;
            height: calc(68px + var(--safe-bottom));
            padding-bottom: var(--safe-bottom);
            background: rgba(19, 23, 32, 0.94);
            backdrop-filter: blur(20px);
            border-top: 1px solid var(--border);
            display: grid; grid-template-columns: repeat(5, 1fr); align-items: center; z-index: 45;
        }
        html[data-theme="light"] .tab-bar { background: rgba(255, 255, 255, 0.95); }
        .tab-btn {
            background: none; border: none; color: var(--muted);
            display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px;
            font-size: 11px; font-weight: 600; padding: 6px 0; cursor: pointer;
        }
        .tab-btn.active { color: var(--accent); }
        .fab-upload {
            width: 48px; height: 48px; border-radius: 16px;
            background: linear-gradient(135deg, #2563eb, #3b82f6); color: #fff;
            display: flex; align-items: center; justify-content: center;
            box-shadow: 0 6px 18px rgba(37, 99, 235, 0.45); margin-top: -12px;
        }

        /* ADAPTACE PRO POČÍTAČE (>= 860px) */
        @media (min-width: 860px) {
            body { padding-left: 250px; padding-bottom: 30px; }
            .app-header { left: 250px; padding: 0 32px; }
            .tab-bar { display: none; }
            .desktop-sidebar {
                display: flex; flex-direction: column;
                position: fixed; top: 0; left: 0; bottom: 0; width: 250px;
                background: var(--surface); border-right: 1px solid var(--border);
                padding: 20px 14px; z-index: 50;
            }
            .desk-nav-btn {
                display: flex; align-items: center; gap: 12px; width: 100%;
                padding: 12px 14px; margin-bottom: 6px; border-radius: 12px;
                border: none; background: transparent; color: var(--muted);
                font-size: 14.5px; font-weight: 600; cursor: pointer; text-align: left;
            }
            .desk-nav-btn:hover { background: var(--surface-2); color: var(--text); }
            .desk-nav-btn.active { background: var(--accent-bg); color: var(--accent); }
            .page { max-width: 1080px !important; padding: 24px 32px !important; }
            .photo-grid { grid-template-columns: repeat(5, 1fr) !important; gap: 10px !important; }
            .files-responsive-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 12px; }
        }

        .page { display: none; padding: 16px; max-width: 680px; margin: 0 auto; }
        .page.active { display: block; animation: fadeIn 0.18s ease; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }

        .card { background: var(--surface); border: 1px solid var(--border); border-radius: 18px; padding: 20px; margin-bottom: 16px; }
        .card-title { font-size: 13px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 14px 0; }

        .quick-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
        .quick-item {
            background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 16px 8px;
            display: flex; flex-direction: column; align-items: center; gap: 8px; color: var(--text);
            font-size: 13px; font-weight: 600; cursor: pointer; transition: transform 0.12s;
        }
        .quick-item:hover { border-color: var(--accent); transform: translateY(-2px); }
        .quick-icon {
            width: 44px; height: 44px; border-radius: 13px; background: var(--accent-bg); color: var(--accent);
            display: flex; align-items: center; justify-content: center;
        }

        /* DRAG & DROP ZÓNA PRO POČÍTAČE */
        .pc-dropzone {
            border: 2px dashed var(--border); border-radius: 16px; padding: 28px 20px; text-align: center;
            background: var(--surface-2); cursor: pointer; margin-bottom: 14px; transition: all 0.15s;
        }
        .pc-dropzone:hover, .pc-dropzone.dragover { border-color: var(--accent); background: var(--accent-bg); }

        .file-row {
            display: flex; align-items: center; gap: 12px; padding: 12px 14px;
            background: var(--surface); border: 1px solid var(--border); border-radius: 15px;
            margin-bottom: 8px; cursor: pointer; transition: border-color 0.12s;
        }
        .file-row:hover { border-color: var(--accent); }
        .file-thumb {
            width: 46px; height: 46px; border-radius: 12px; background: var(--surface-2);
            display: flex; align-items: center; justify-content: center; flex-shrink: 0; overflow: hidden; color: var(--accent);
        }
        .file-thumb img { width: 100%; height: 100%; object-fit: cover; }
        .file-meta { flex: 1; min-width: 0; }
        .file-name { font-weight: 600; font-size: 14.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .file-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
        .more-btn {
            width: 38px; height: 38px; border-radius: 10px; border: none; background: transparent;
            color: var(--muted); display: flex; align-items: center; justify-content: center; cursor: pointer;
        }
        .more-btn:hover { background: var(--surface-2); color: var(--text); }

        .photo-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 5px; border-radius: 14px; overflow: hidden; }
        .photo-cell { aspect-ratio: 1 / 1; background: var(--surface-2); overflow: hidden; cursor: pointer; }
        .photo-cell img { width: 100%; height: 100%; object-fit: cover; display: block; transition: transform 0.2s; }
        .photo-cell:hover img { transform: scale(1.04); }

        input, select, textarea {
            width: 100%; padding: 13px 14px; border-radius: 13px; border: 1px solid var(--border);
            background: var(--surface-2); color: var(--text); font-size: 15px; font-family: inherit; outline: none;
        }
        input:focus, textarea:focus { border-color: var(--accent); }
        .btn {
            width: 100%; padding: 14px; border-radius: 14px; border: none; background: var(--accent); color: #fff;
            font-size: 15px; font-weight: 700; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 8px;
        }
        .btn:hover { opacity: 0.92; }
        .btn-sec { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
        .btn-danger { background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }

        .chips-row { display: flex; gap: 8px; overflow-x: auto; padding-bottom: 8px; margin-bottom: 12px; }
        .chip {
            padding: 8px 15px; border-radius: 20px; background: var(--surface); border: 1px solid var(--border);
            color: var(--muted); font-size: 13.5px; font-weight: 600; white-space: nowrap; cursor: pointer;
        }
        .chip.active { background: var(--accent); color: #fff; border-color: var(--accent); }

        .sheet-backdrop {
            position: fixed; inset: 0; background: rgba(0, 0, 0, 0.65); z-index: 60;
            display: none; align-items: flex-end; justify-content: center;
        }
        .sheet-backdrop.open { display: flex; }
        .bottom-sheet {
            width: 100%; max-width: 520px; background: var(--surface); border-radius: 22px 22px 0 0;
            border: 1px solid var(--border); padding: 16px 20px calc(24px + var(--safe-bottom)) 20px;
        }
        @media (min-width: 860px) {
            .sheet-backdrop { align-items: center; }
            .bottom-sheet { border-radius: 22px; padding: 24px; }
        }
        .sheet-action {
            width: 100%; padding: 14px; border-radius: 13px; border: none; background: var(--surface-2);
            color: var(--text); font-size: 15px; font-weight: 600; text-align: left; margin-bottom: 8px; cursor: pointer; display: block;
        }
        .sheet-action:hover { background: var(--accent-bg); }

        .lightbox {
            position: fixed; inset: 0; background: rgba(0,0,0,0.95); z-index: 80;
            display: none; flex-direction: column; padding-top: var(--safe-top); padding-bottom: var(--safe-bottom);
        }
        .lightbox.open { display: flex; }
        .lb-top { padding: 14px 20px; display: flex; justify-content: space-between; align-items: center; color: #fff; }
        .lb-body { flex: 1; display: flex; align-items: center; justify-content: center; overflow: auto; padding: 16px; }

        .toast {
            position: fixed; top: calc(70px + var(--safe-top)); left: 50%; transform: translateX(-50%);
            background: #1e293b; color: #fff; border: 1px solid #334155; padding: 10px 20px;
            border-radius: 24px; font-size: 14px; font-weight: 600; z-index: 98; display: none;
        }
        .login-overlay { position: fixed; inset: 0; background: var(--bg); z-index: 100; display: flex; align-items: center; justify-content: center; padding: 20px; }
    </style>
</head>
<body>

    <div id="toast" class="toast"></div>

    <!-- UVÍTACÍ NAČÍTACÍ OBRAZOVKA (PO PŘIHLÁŠENÍ) -->
    <div id="welcome-splash" class="welcome-splash hidden">
        <img src="/icon.svg" width="68" height="68" alt="VaultGrid" style="margin-bottom:16px;">
        <h2 id="splash-greeting" style="margin:0 0 6px 0; font-size:24px;">Vítejte zpět!</h2>
        <p id="splash-sub" style="color:var(--muted); margin:0; font-size:14.5px;">Načítáme vaše fotky, složky a soubory...</p>
        <div class="splash-bar-wrap"><div id="splash-bar" class="splash-bar"></div></div>
    </div>

    <!-- PŘIHLÁŠENÍ -->
    <div id="login-screen" class="login-overlay">
        <div class="card" style="width:100%; max-width:410px; padding:28px;">
            <div style="display:flex; align-items:center; gap:12px; margin-bottom:16px;">
                <img src="/icon.svg" width="48" height="48" alt="Icon">
                <div>
                    <div style="font-size:21px; font-weight:800;">VaultGrid Pocket</div>
                    <div style="font-size:13px; color:var(--muted);">Jednoduchý cloud pro mobil i počítač</div>
                </div>
            </div>
            <p style="color:var(--muted); font-size:14px; margin-top:0;">Přihlaste se svým účtem. Vaše fotky, dokumenty i poznámky budete mít okamžitě po ruce.</p>
            <form onsubmit="handleLogin(event)">
                <input type="text" id="login-user" placeholder="Uživatelské jméno" required autocomplete="username" style="margin-bottom:10px;">
                <input type="password" id="login-pass" placeholder="Heslo" required autocomplete="current-password" style="margin-bottom:16px;">
                <button type="submit" id="login-btn" class="btn">Přihlásit se</button>
            </form>
        </div>
    </div>

    <!-- LEVÉ MENU PRO POČÍTAČE (AUTOMATICKY SE ZOBRAZÍ NA PC) -->
    <aside class="desktop-sidebar">
        <div style="display:flex; align-items:center; gap:10px; padding:6px 10px 22px 10px;">
            <img src="/icon.svg" width="34" height="34" alt="Logo">
            <div>
                <div style="font-weight:800; font-size:16px;">VaultGrid</div>
                <div style="font-size:11.5px; color:var(--muted);">Osobní cloud</div>
            </div>
        </div>
        <button type="button" class="desk-nav-btn active" id="dnav-home" onclick="switchTab('home')">Domů & Přehled</button>
        <button type="button" class="desk-nav-btn" id="dnav-files" onclick="switchTab('files')">Moje složky a soubory</button>
        <button type="button" class="desk-nav-btn" id="dnav-upload" onclick="switchTab('upload')">Nahrát z počítače</button>
        <button type="button" class="desk-nav-btn" id="dnav-media" onclick="switchTab('media')">Fotogalerie & Videa</button>
        <button type="button" class="desk-nav-btn" id="dnav-offline" onclick="switchTab('offline')">Offline trezor & Účet</button>

        <div style="margin-top:auto; padding-top:14px; border-top:1px solid var(--border);">
            <button type="button" onclick="openNoteSheet()" class="btn btn-sec" style="margin-bottom:8px;">+ Rychlá poznámka</button>
            <button type="button" onclick="logout()" class="btn btn-danger" style="padding:10px;">Odhlásit se</button>
        </div>
    </aside>

    <!-- HORNÍ LIŠTA -->
    <header class="app-header">
        <div class="header-title">
            <span id="net-dot" class="status-dot"></span>
            <span id="header-text">VaultGrid</span>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
            <button type="button" onclick="syncAll(true)" class="more-btn" title="Obnovit soubory">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
            </button>
            <button type="button" onclick="toggleTheme()" class="more-btn" title="Přepnout světlý/tmavý vzhled">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/></svg>
            </button>
        </div>
    </header>

    <!-- KARTA 1: DOMŮ -->
    <main id="page-home" class="page active">
        <div class="card" style="background: linear-gradient(135deg, #172554, #1e3a8a); border-color: #2563eb; color: #fff;">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <div>
                    <div id="home-welcome-banner" style="font-size:14px; font-weight:600; opacity:0.95; margin-bottom:4px;">Vítejte ve svém cloudu!</div>
                    <div id="home-used" style="font-size:28px; font-weight:800;">0.0 MB</div>
                    <div id="home-quota" style="font-size:12.5px; opacity:0.85;">Prostor: Neomezený</div>
                </div>
                <div style="text-align:right;">
                    <div id="home-count" style="font-size:24px; font-weight:800;">0</div>
                    <div style="font-size:12px; opacity:0.85;">uložených položek</div>
                </div>
            </div>
        </div>

        <div class="quick-grid">
            <div class="quick-item" onclick="switchTab('upload')">
                <div class="quick-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg></div>
                <span>Nahrát soubory</span>
            </div>
            <div class="quick-item" onclick="triggerCamera()">
                <div class="quick-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg></div>
                <span>Vyfotit</span>
            </div>
            <div class="quick-item" onclick="openNoteSheet()">
                <div class="quick-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg></div>
                <span>Poznámka</span>
            </div>
            <div class="quick-item" onclick="switchTab('media')">
                <div class="quick-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg></div>
                <span>Fotogalerie</span>
            </div>
        </div>

        <div id="install-banner" class="card" style="display:none; border-color: var(--accent);">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:12px;">
                <div>
                    <div style="font-weight:700;">Nainstalovat aplikaci na plochu</div>
                    <div style="font-size:13px; color:var(--muted);">Otevírejte svůj cloud jedním kliknutím jako běžný program nebo aplikaci.</div>
                </div>
                <button type="button" onclick="installPWA()" class="btn" style="width:auto; padding:10px 18px;">Instalovat</button>
            </div>
        </div>

        <h3 class="card-title">Naposledy přidané</h3>
        <div id="home-recent" class="files-responsive-grid"></div>
    </main>

    <!-- KARTA 2: SOUBORY A SLOŽKY -->
    <main id="page-files" class="page">
        <div style="display:flex; gap:10px; margin-bottom:12px;">
            <input type="search" id="search-input" placeholder="Vyhledat podle názvu..." oninput="renderFilesList()">
            <button type="button" onclick="createNewFolderPrompt()" class="btn btn-sec" style="width:auto; padding:0 16px;">+ Nová složka</button>
        </div>
        <div id="folder-chips" class="chips-row"></div>
        <div id="files-list" class="files-responsive-grid"></div>
    </main>

    <!-- KARTA 3: NAHRÁT (PŘETAŽENÍM MYŠÍ NEBO Z MOBILU) -->
    <main id="page-upload" class="page">
        <div class="card">
            <h3 class="card-title">Nahrát fotky, videa nebo dokumenty</h3>
            <label style="font-size:13.5px; color:var(--muted);">Kam soubory uložit?</label>
            <select id="upload-folder" style="margin:6px 0 14px 0;">
                <option value="/Fotky">/Fotky</option>
                <option value="/Dokumenty">/Dokumenty</option>
                <option value="/Stažené">/Stažené</option>
                <option value="/">/ (Hlavní složka)</option>
            </select>

            <!-- Přetažení myší pro PC i kliknutí na mobilu -->
            <div class="pc-dropzone" id="pc-dropzone" onclick="document.getElementById('picker-files').click()">
                <div style="font-size:16px; font-weight:700; margin-bottom:6px;">Přetáhněte sem soubory myší nebo klikněte</div>
                <div style="font-size:13px; color:var(--muted);">Můžete vybrat libovolný počet fotek, dokumentů PDF nebo videí najednou.</div>
            </div>

            <label style="display:flex; align-items:center; gap:10px; margin-bottom:14px; font-size:14px; cursor:pointer;">
                <input type="checkbox" id="upload-enc-chk" style="width:20px; height:20px;" onchange="document.getElementById('upload-enc-pass').style.display = this.checked ? 'block' : 'none'">
                <span>Zamknout soubory vlastním heslem (soukromý trezor)</span>
            </label>
            <input type="password" id="upload-enc-pass" placeholder="Zadejte heslo pro odemčení..." style="display:none; margin-bottom:14px;">

            <input type="file" id="picker-files" multiple style="display:none;" onchange="handleSelectedFiles(this.files)">
            <input type="file" id="picker-camera" accept="image/*,video/*" capture="environment" style="display:none;" onchange="handleSelectedFiles(this.files)">

            <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
                <button type="button" onclick="document.getElementById('picker-files').click()" class="btn">Vybrat soubory</button>
                <button type="button" onclick="document.getElementById('picker-camera').click()" class="btn btn-sec">Vyfotit fotoaparátem</button>
            </div>

            <div id="upload-progress-box" style="display:none; margin-top:14px; padding:14px; background:var(--surface-2); border-radius:12px;">
                <div style="display:flex; justify-content:space-between; font-size:13.5px; margin-bottom:6px;">
                    <span id="up-status">Nahrávám...</span>
                    <span id="up-pct">0%</span>
                </div>
                <div style="height:9px; background:var(--bg); border-radius:6px; overflow:hidden;">
                    <div id="up-bar" style="height:100%; width:0%; background:var(--accent); transition:width 0.15s;"></div>
                </div>
            </div>
        </div>
    </main>

    <!-- KARTA 4: FOTOGALERIE A MÉDIA -->
    <main id="page-media" class="page">
        <h3 class="card-title">Vaše fotogalerie</h3>
        <div id="media-photos" class="photo-grid" style="margin-bottom:22px;"></div>
        <h3 class="card-title">Videa a hudba</h3>
        <div id="media-av" class="files-responsive-grid"></div>
    </main>

    <!-- KARTA 5: OFFLINE TREZOR -->
    <main id="page-offline" class="page">
        <div class="card">
            <h3 class="card-title">Offline trezor (dostupné i bez internetu)</h3>
            <p style="color:var(--muted); font-size:13.5px; margin-top:0;">
                Uložte si sem důležité doklady, letenky nebo PDF soubory. Otevřete je i v letadle nebo bez signálu.
            </p>
            <div id="offline-list"></div>
        </div>
        <button type="button" onclick="logout()" class="btn btn-danger">Odhlásit se z účtu</button>
    </main>

    <!-- SPODNÍ LIŠTA PRO MOBILNÍ TELEFONY -->
    <nav class="tab-bar">
        <button type="button" class="tab-btn active" id="nav-home" onclick="switchTab('home')">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>
            <span>Domů</span>
        </button>
        <button type="button" class="tab-btn" id="nav-files" onclick="switchTab('files')">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
            <span>Soubory</span>
        </button>
        <button type="button" class="tab-btn" id="nav-upload" onclick="switchTab('upload')">
            <div class="fab-upload"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg></div>
            <span>Nahrát</span>
        </button>
        <button type="button" class="tab-btn" id="nav-media" onclick="switchTab('media')">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
            <span>Galerie</span>
        </button>
        <button type="button" class="tab-btn" id="nav-offline" onclick="switchTab('offline')">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>Offline</span>
        </button>
    </nav>

    <!-- NABÍDKA AKCÍ PRO SOUBOR -->
    <div id="action-sheet" class="sheet-backdrop" onclick="if(event.target===this) closeSheet()">
        <div class="bottom-sheet">
            <div id="sheet-filename" style="font-weight:700; font-size:16px; margin-bottom:14px; word-break:break-word;"></div>
            <div id="sheet-buttons"></div>
        </div>
    </div>

    <!-- RYCHLÁ POZNÁMKA -->
    <div id="note-sheet" class="sheet-backdrop" onclick="if(event.target===this) this.classList.remove('open')">
        <div class="bottom-sheet">
            <div style="font-weight:700; font-size:17px; margin-bottom:12px;">Nová poznámka</div>
            <input type="text" id="note-title" placeholder="Nadpis poznámky..." style="margin-bottom:10px;">
            <textarea id="note-body" rows="5" placeholder="Napište text poznámky..." style="margin-bottom:12px;"></textarea>
            <button type="button" onclick="saveQuickNote()" class="btn">Uložit poznámku</button>
        </div>
    </div>

    <!-- PROHLÍŽEČ NA CELOU OBRAZOVKU -->
    <div id="lightbox" class="lightbox">
        <div class="lb-top">
            <span id="lb-title" style="font-weight:600; font-size:15px;"></span>
            <button type="button" onclick="closeLightbox()" style="background:#262e3f; color:#fff; border:none; padding:9px 16px; border-radius:10px; font-weight:700; cursor:pointer;">Zavřít (Esc)</button>
        </div>
        <div id="lb-body" class="lb-body"></div>
    </div>

    <script>
        let SESSION = {
            username: localStorage.getItem('vg_mob_user') || '',
            password: localStorage.getItem('vg_mob_pass') || ''
        };
        let STATE = {
            files: [],
            folders: ['/', '/Fotky', '/Dokumenty', '/Stažené', '/Poznámky'],
            currentFolder: 'ALL',
            usedBytes: 0,
            quotaBytes: 0
        };
        let deferredPrompt = null;

        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.register('/sw.js').catch(() => {});
        }
        window.addEventListener('beforeinstallprompt', (e) => {
            e.preventDefault();
            deferredPrompt = e;
            document.getElementById('install-banner').style.display = 'block';
        });
        async function installPWA() {
            if (!deferredPrompt) return;
            deferredPrompt.prompt();
            await deferredPrompt.userChoice;
            deferredPrompt = null;
            document.getElementById('install-banner').style.display = 'none';
        }

        // Klávesa Esc zavře náhled na počítači
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                closeLightbox();
                closeSheet();
                document.getElementById('note-sheet').classList.remove('open');
            }
        });

        // Drag & Drop podpora na počítači
        const dz = document.getElementById('pc-dropzone');
        if (dz) {
            ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('dragover'); }));
            ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('dragover'); }));
            dz.addEventListener('drop', (e) => {
                if (e.dataTransfer && e.dataTransfer.files.length) handleSelectedFiles(e.dataTransfer.files);
            });
        }

        function playWelcomeSplash(uname) {
            const splash = document.getElementById('welcome-splash');
            const greet = document.getElementById('splash-greeting');
            const bar = document.getElementById('splash-bar');
            greet.innerText = 'Vítejte zpět, ' + uname + '!';
            splash.classList.remove('hidden');
            setTimeout(() => { bar.style.width = '75%'; }, 150);
            setTimeout(() => { bar.style.width = '100%'; }, 550);
            setTimeout(() => { splash.classList.add('hidden'); }, 950);
        }

        function toggleTheme() {
            const cur = document.documentElement.getAttribute('data-theme') || 'dark';
            const next = cur === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            localStorage.setItem('vg_mob_theme', next);
        }
        (function() {
            const t = localStorage.getItem('vg_mob_theme');
            if (t) document.documentElement.setAttribute('data-theme', t);
        })();

        function showToast(msg) {
            const el = document.getElementById('toast');
            el.innerText = msg;
            el.style.display = 'block';
            clearTimeout(window._toastTimer);
            window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3000);
        }

        function formatBytes(bytes) {
            let v = Number(bytes || 0);
            const units = ['B', 'KB', 'MB', 'GB', 'TB'];
            let i = 0;
            while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
            return (i > 1 ? v.toFixed(2) : v.toFixed(1)) + ' ' + units[i];
        }

        function esc(str) {
            return String(str || '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
        }

        function switchTab(tab) {
            document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.desk-nav-btn').forEach(b => b.classList.remove('active'));
            document.getElementById('page-' + tab).classList.add('active');
            const mBtn = document.getElementById('nav-' + tab);
            const dBtn = document.getElementById('dnav-' + tab);
            if (mBtn) mBtn.classList.add('active');
            if (dBtn) dBtn.classList.add('active');
            if (tab === 'offline') renderOfflineList();
        }

        function triggerCamera() {
            switchTab('upload');
            setTimeout(() => document.getElementById('picker-camera').click(), 120);
        }

        function openNoteSheet() {
            document.getElementById('note-sheet').classList.add('open');
        }

        async function handleLogin(e) {
            e.preventDefault();
            const u = document.getElementById('login-user').value.trim();
            const p = document.getElementById('login-pass').value;
            const btn = document.getElementById('login-btn');
            btn.innerText = 'Přihlašování...';
            SESSION = { username: u, password: p };
            const ok = await syncAll(false);
            btn.innerText = 'Přihlásit se';
            if (ok) {
                localStorage.setItem('vg_mob_user', u);
                localStorage.setItem('vg_mob_pass', p);
                document.getElementById('login-screen').style.display = 'none';
                playWelcomeSplash(u);
                processIncomingSharedFiles();
            } else {
                showToast('Chybné uživatelské jméno nebo heslo');
            }
        }

        function logout() {
            localStorage.removeItem('vg_mob_user');
            localStorage.removeItem('vg_mob_pass');
            location.reload();
        }

        async function syncAll(notify = false) {
            if (!SESSION.username || !SESSION.password) return false;
            try {
                const fd = new FormData();
                fd.append('username', SESSION.username);
                fd.append('password', SESSION.password);
                const res = await fetch('/api/mobile/bootstrap', { method: 'POST', body: fd });
                if (!res.ok) return false;
                const data = await res.json();
                if (!data.ok) return false;

                STATE.files = data.files || [];
                STATE.folders = data.folders || ['/'];
                STATE.usedBytes = data.used_bytes || 0;
                STATE.quotaBytes = data.quota_bytes || 0;

                document.getElementById('header-text').innerText = 'VaultGrid • ' + SESSION.username;
                document.getElementById('home-welcome-banner').innerText = 'Dobrý den, ' + SESSION.username + '!';
                renderAll();
                if (notify) showToast('Soubory jsou aktuální');
                return true;
            } catch (e) { return false; }
        }

        function renderAll() {
            document.getElementById('home-used').innerText = formatBytes(STATE.usedBytes);
            document.getElementById('home-quota').innerText = STATE.quotaBytes > 0 ? ('Využito z ' + formatBytes(STATE.quotaBytes)) : 'Prostor: Neomezený';
            document.getElementById('home-count').innerText = STATE.files.length;

            const sel = document.getElementById('upload-folder');
            const prev = sel.value;
            sel.innerHTML = STATE.folders.map(f => `<option value="${esc(f)}">${esc(f)}</option>`).join('');
            if (STATE.folders.includes(prev)) sel.value = prev;

            const recent = STATE.files.slice(0, 8);
            document.getElementById('home-recent').innerHTML = recent.length
                ? recent.map(renderFileCard).join('')
                : '<div style="color:var(--muted); padding:20px;">Zatím zde nejsou žádné soubory. Klikněte na „Nahrát soubory“.</div>';

            const allChips = ['ALL', ...STATE.folders];
            document.getElementById('folder-chips').innerHTML = allChips.map(f => {
                const label = f === 'ALL' ? 'Všechny soubory' : f;
                const cls = STATE.currentFolder === f ? 'chip active' : 'chip';
                return `<div class="${cls}" onclick="selectFolder('${esc(f)}')">${esc(label)}</div>`;
            }).join('');

            renderFilesList();
            renderMediaTab();
        }

        function selectFolder(fld) {
            STATE.currentFolder = fld;
            renderAll();
        }

        function renderFilesList() {
            const q = (document.getElementById('search-input').value || '').trim().toLowerCase();
            let list = STATE.files;
            if (STATE.currentFolder !== 'ALL') list = list.filter(f => f.folder === STATE.currentFolder);
            if (q) list = list.filter(f => f.filename.toLowerCase().includes(q));
            document.getElementById('files-list').innerHTML = list.length
                ? list.map(renderFileCard).join('')
                : '<div style="color:var(--muted); padding:24px;">V této složce nic není.</div>';
        }

        function renderFileCard(f) {
            let thumb = `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;
            if (f.type === 'image' && !f.encrypted && f.file_url.startsWith('http')) {
                thumb = `<img src="${esc(f.file_url)}" loading="lazy">`;
            } else if (f.encrypted) {
                thumb = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" stroke-width="2.2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
            } else if (f.type === 'video') {
                thumb = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="2.2"><polygon points="5 3 19 12 5 21 5 3"/></svg>`;
            }
            return `
            <div class="file-row" onclick="previewFile(${f.id})">
                <div class="file-thumb">${thumb}</div>
                <div class="file-meta">
                    <div class="file-name">${esc(f.filename)}</div>
                    <div class="file-sub">${formatBytes(f.size)} • ${esc(f.folder)}</div>
                </div>
                <button type="button" class="more-btn" onclick="event.stopPropagation(); openFileSheet(${f.id})">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="12" cy="12" r="1"/><circle cx="12" cy="5" r="1"/><circle cx="12" cy="19" r="1"/></svg>
                </button>
            </div>`;
        }

        function renderMediaTab() {
            const photos = STATE.files.filter(f => f.type === 'image' && !f.encrypted && f.file_url.startsWith('http'));
            document.getElementById('media-photos').innerHTML = photos.length
                ? photos.map(p => `<div class="photo-cell" onclick="previewFile(${p.id})"><img src="${esc(p.file_url)}" loading="lazy"></div>`).join('')
                : '<div style="grid-column:1/-1; color:var(--muted); padding:14px;">Zatím žádné fotky.</div>';

            const av = STATE.files.filter(f => (f.type === 'video' || f.type === 'audio') && !f.encrypted);
            document.getElementById('media-av').innerHTML = av.length
                ? av.map(renderFileCard).join('')
                : '<div style="color:var(--muted); padding:14px;">Zatím žádná videa ani hudba.</div>';
        }

        async function handleSelectedFiles(fileList) {
            if (!fileList || !fileList.length) return;
            const folder = document.getElementById('upload-folder').value || '/Fotky';
            const encPass = document.getElementById('upload-enc-chk').checked ? document.getElementById('upload-enc-pass').value : '';
            const box = document.getElementById('upload-progress-box');
            const bar = document.getElementById('up-bar');
            const pct = document.getElementById('up-pct');
            const st = document.getElementById('up-status');
            box.style.display = 'block';

            for (let i = 0; i < fileList.length; i++) {
                const file = fileList[i];
                st.innerText = `Nahrávám (${i + 1}/${fileList.length}): ${file.name}`;
                bar.style.width = '0%';
                pct.innerText = '0%';

                await new Promise((resolve) => {
                    const xhr = new XMLHttpRequest();
                    const fd = new FormData();
                    fd.append('username', SESSION.username);
                    fd.append('password', SESSION.password);
                    fd.append('folder', folder);
                    fd.append('encrypt_pass', encPass);
                    fd.append('file', file);

                    xhr.upload.onprogress = (ev) => {
                        if (ev.lengthComputable) {
                            const p = Math.round((ev.loaded / ev.total) * 100);
                            bar.style.width = p + '%';
                            pct.innerText = p + '%';
                        }
                    };
                    xhr.onload = () => resolve();
                    xhr.onerror = () => resolve();
                    xhr.open('POST', '/api/mobile/upload');
                    xhr.send(fd);
                });
            }

            st.innerText = 'Hotovo! Vše je bezpečně uloženo.';
            showToast(`Uloženo položek: ${fileList.length}`);
            await syncAll(false);
        }

        async function processIncomingSharedFiles() {
            const params = new URLSearchParams(location.search);
            if (!params.has('shared')) return;
            history.replaceState({}, '', '/');
            try {
                const db = await new Promise((resolve, reject) => {
                    const req = indexedDB.open('vg_share_queue', 1);
                    req.onupgradeneeded = () => req.result.createObjectStore('queue', { autoIncrement: true });
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
                const tx = db.transaction('queue', 'readwrite');
                const store = tx.objectStore('queue');
                const items = await new Promise((res) => { const r = store.getAll(); r.onsuccess = () => res(r.result || []); });
                store.clear();
                if (items.length > 0) {
                    switchTab('upload');
                    const files = items.map(it => new File([it.file], it.name, { type: it.type || 'application/octet-stream' }));
                    await handleSelectedFiles(files);
                }
            } catch (e) {}
        }

        async function createNewFolderPrompt() {
            const name = prompt('Jak se má nová složka jmenovat? (např. Dovolená 2026)');
            if (!name || !name.trim()) return;
            const fd = new FormData();
            fd.append('username', SESSION.username);
            fd.append('password', SESSION.password);
            fd.append('name', name.trim());
            await fetch('/api/mobile/create-folder', { method: 'POST', body: fd });
            showToast('Složka vytvořena');
            await syncAll(false);
        }

        async function saveQuickNote() {
            const title = document.getElementById('note-title').value;
            const content = document.getElementById('note-body').value;
            if (!content.trim()) return;
            const fd = new FormData();
            fd.append('username', SESSION.username);
            fd.append('password', SESSION.password);
            fd.append('title', title);
            fd.append('content', content);
            await fetch('/api/mobile/quick-note', { method: 'POST', body: fd });
            document.getElementById('note-title').value = '';
            document.getElementById('note-body').value = '';
            document.getElementById('note-sheet').classList.remove('open');
            showToast('Poznámka uložena');
            await syncAll(false);
        }

        function openFileSheet(id) {
            const f = STATE.files.find(x => x.id === id);
            if (!f) return;
            document.getElementById('sheet-filename').innerText = f.filename;
            let btns = `
                <button class="sheet-action" onclick="closeSheet(); previewFile(${f.id})">Zobrazit náhled</button>
                <button class="sheet-action" onclick="closeSheet(); saveFileOffline(${f.id})">Uložit pro offline použití (bez internetu)</button>
                <button class="sheet-action" onclick="closeSheet(); shareVaultDrop(${f.id})">Zkopírovat odkaz ke sdílení</button>
            `;
            if (f.encrypted) {
                btns += `<button class="sheet-action" onclick="closeSheet(); decryptDownload(${f.id})">Odemknout heslem a stáhnout</button>`;
            } else {
                btns += `<a href="${esc(f.file_url)}" download="${esc(f.filename)}" class="sheet-action" style="text-decoration:none;" onclick="closeSheet()">Stáhnout do zařízení</a>`;
            }
            btns += `<button class="sheet-action" style="color:#f87171;" onclick="closeSheet(); deleteFile(${f.id})">Smazat soubor</button>`;
            document.getElementById('sheet-buttons').innerHTML = btns;
            document.getElementById('action-sheet').classList.add('open');
        }
        function closeSheet() { document.getElementById('action-sheet').classList.remove('open'); }

        async function shareVaultDrop(id) {
            const fd = new FormData();
            fd.append('username', SESSION.username);
            fd.append('password', SESSION.password);
            fd.append('file_id', id);
            const res = await fetch('/api/mobile/vaultdrop', { method: 'POST', body: fd });
            const data = await res.json();
            if (data.ok && data.share_url) {
                if (navigator.share) navigator.share({ title: data.filename, url: data.share_url }).catch(() => {});
                else { await navigator.clipboard.writeText(data.share_url); showToast('Odkaz ke sdílení zkopírován!'); }
            }
        }

        async function decryptDownload(id) {
            const pass = prompt('Zadejte heslo k tomuto zamčenému souboru:');
            if (!pass) return;
            const fd = new FormData();
            fd.append('username', SESSION.username);
            fd.append('password', SESSION.password);
            fd.append('file_id', id);
            fd.append('decrypt_pass', pass);
            const res = await fetch('/api/mobile/decrypt', { method: 'POST', body: fd });
            if (!res.ok) { showToast('Nesprávné heslo!'); return; }
            const blob = await res.blob();
            const f = STATE.files.find(x => x.id === id);
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = f ? f.filename.replace(/\.vgenc$/, '') : 'soubor';
            a.click();
        }

        async function deleteFile(id) {
            const fd = new FormData();
            fd.append('username', SESSION.username);
            fd.append('password', SESSION.password);
            fd.append('file_id', id);
            await fetch('/api/mobile/delete', { method: 'POST', body: fd });
            showToast('Soubor odstraněn');
            await syncAll(false);
        }

        async function previewFile(id) {
            const f = STATE.files.find(x => x.id === id);
            if (!f) return;
            if (f.encrypted) { decryptDownload(id); return; }
            const lb = document.getElementById('lightbox');
            const body = document.getElementById('lb-body');
            document.getElementById('lb-title').innerText = f.filename;

            if (f.type === 'image') body.innerHTML = `<img src="${esc(f.file_url)}" style="max-width:100%; max-height:100%; object-fit:contain;">`;
            else if (f.type === 'video') body.innerHTML = `<video src="${esc(f.file_url)}" controls autoplay playsinline style="max-width:100%; max-height:100%;"></video>`;
            else if (f.type === 'audio') body.innerHTML = `<audio src="${esc(f.file_url)}" controls autoplay style="width:80%; max-width:500px;"></audio>`;
            else if (f.type === 'pdf') body.innerHTML = `<iframe src="${esc(f.file_url)}" style="width:100%; height:100%; border:none; background:#fff; border-radius:8px;"></iframe>`;
            else if (f.type === 'text') {
                body.innerHTML = '<div style="color:#fff;">Načítání...</div>';
                lb.classList.add('open');
                const txt = await (await fetch(f.file_url)).text();
                body.innerHTML = `<pre style="color:#e5e7eb; font-family:monospace; font-size:14px; white-space:pre-wrap; width:100%; max-width:900px; height:100%; overflow:auto; margin:0; padding:16px; background:#111827; border-radius:12px;">${esc(txt)}</pre>`;
                return;
            } else {
                body.innerHTML = `<div style="text-align:center; color:#fff;"><p style="font-size:18px;">${esc(f.filename)} (${formatBytes(f.size)})</p><a href="${esc(f.file_url)}" download class="btn">Stáhnout soubor</a></div>`;
            }
            lb.classList.add('open');
        }
        function closeLightbox() { document.getElementById('lb-body').innerHTML = ''; document.getElementById('lightbox').classList.remove('open'); }

        function openOfflineDB() {
            return new Promise((resolve, reject) => {
                const req = indexedDB.open('vg_offline_vault', 1);
                req.onupgradeneeded = () => req.result.createObjectStore('files', { keyPath: 'id' });
                req.onsuccess = () => resolve(req.result);
                req.onerror = () => reject(req.error);
            });
        }
        async function saveFileOffline(id) {
            const f = STATE.files.find(x => x.id === id);
            if (!f) return;
            showToast('Ukládám do offline trezoru...');
            try {
                const blob = await (await fetch(f.file_url)).blob();
                const db = await openOfflineDB();
                const tx = db.transaction('files', 'readwrite');
                tx.objectStore('files').put({ id: f.id, filename: f.filename, type: f.type, size: blob.size, blob: blob });
                await new Promise(r => tx.oncomplete = r);
                showToast('Uloženo pro offline přístup');
            } catch (e) { showToast('Nepodařilo se uložit offline'); }
        }
        async function renderOfflineList() {
            const db = await openOfflineDB();
            const items = await new Promise(r => { const req = db.transaction('files', 'readonly').objectStore('files').getAll(); req.onsuccess = () => r(req.result || []); });
            const box = document.getElementById('offline-list');
            if (!items.length) {
                box.innerHTML = '<div style="color:var(--muted); padding:16px;">Zatím zde nemáte žádné offline soubory. U jakéhokoliv souboru klikněte na tři tečky (⋮) → Uložit pro offline použití.</div>';
                return;
            }
            box.innerHTML = items.map(it => `
                <div class="file-row" onclick="openOfflineItem(${it.id})">
                    <div class="file-thumb">OFF</div>
                    <div class="file-meta"><div class="file-name">${esc(it.filename)}</div><div class="file-sub">${formatBytes(it.size)} • Dostupné bez internetu</div></div>
                    <button type="button" class="more-btn" style="color:#f87171;" onclick="event.stopPropagation(); removeOfflineItem(${it.id})">✕</button>
                </div>`).join('');
        }
        async function openOfflineItem(id) {
            const db = await openOfflineDB();
            const it = await new Promise(r => { const req = db.transaction('files', 'readonly').objectStore('files').get(id); req.onsuccess = () => r(req.result); });
            if (!it) return;
            const url = URL.createObjectURL(it.blob);
            const lb = document.getElementById('lightbox');
            const body = document.getElementById('lb-body');
            document.getElementById('lb-title').innerText = '[OFFLINE] ' + it.filename;
            if (it.type === 'image') body.innerHTML = `<img src="${url}" style="max-width:100%; max-height:100%;">`;
            else if (it.type === 'pdf') body.innerHTML = `<iframe src="${url}" style="width:100%; height:100%; border:none; background:#fff;"></iframe>`;
            else body.innerHTML = `<a href="${url}" download="${esc(it.filename)}" class="btn">Otevřít soubor</a>`;
            lb.classList.add('open');
        }
        async function removeOfflineItem(id) {
            const db = await openOfflineDB();
            const tx = db.transaction('files', 'readwrite');
            tx.objectStore('files').delete(id);
            await new Promise(r => tx.oncomplete = r);
            renderOfflineList();
            showToast('Odebráno z offline trezoru');
        }

        (async function init() {
            if (SESSION.username && SESSION.password) {
                const ok = await syncAll(false);
                if (ok) {
                    document.getElementById('login-screen').style.display = 'none';
                    playWelcomeSplash(SESSION.username);
                    await processIncomingSharedFiles();
                }
            }
        })();
    </script>
</body>
</html>"""
