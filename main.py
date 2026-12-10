import os
import secrets
from pathlib import Path
from urllib.parse import urlencode, urlparse

import cloudinary
import cloudinary.uploader
import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

load_dotenv()

app = FastAPI()

SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_urlsafe(32))
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    same_site="lax",
    https_only=os.getenv("VERCEL") == "1",
)

META_APP_ID = os.getenv("META_APP_ID")
META_APP_SECRET = os.getenv("META_APP_SECRET")
CONFIG_ID = os.getenv("INSTAGRAM_CONFIG_ID", "4119378631698506")
ENV_REDIRECT_URI = os.getenv("REDIRECT_URI", "").strip()

cloudinary_url = os.getenv("CLOUDINARY_URL", "").strip()
if cloudinary_url:
    parsed = urlparse(cloudinary_url)
    cloudinary.config(
        cloud_name=parsed.hostname,
        api_key=parsed.username,
        api_secret=parsed.password,
        secure=True,
    )


def get_redirect_uri(request: Request) -> str:
    if ENV_REDIRECT_URI:
        return ENV_REDIRECT_URI
    base = str(request.base_url).rstrip("/")
    if base.startswith("http://") and "127.0.0.1" not in base and "localhost" not in base:
        base = base.replace("http://", "https://", 1)
    return f"{base}/auth/callback"


@app.get("/", response_class=HTMLResponse)
async def get_login_page():
    html_path = Path("templates/index.html")
    return html_path.read_text(encoding="utf-8")


@app.post("/login")
async def manual_login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    request.session["user"] = {
        "access_token": "DEMO_LOCAL_TOKEN",
        "ig_user_id": "DEMO_USER",
        "username": username.split("@")[0],
        "account_type": "LOCAL_DEMO (OAuth required to publish)",
    }
    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/auth/instagram")
async def login_with_instagram(request: Request):
    if not META_APP_ID or not META_APP_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Missing META_APP_ID or META_APP_SECRET in environment variables",
        )

    state = secrets.token_urlsafe(16)
    request.session["oauth_state"] = state
    redirect_uri = get_redirect_uri(request)

    params = {
        "client_id": META_APP_ID,
        "config_id": CONFIG_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "prompt": "login",
        "state": state,
    }
    auth_url = f"https://www.facebook.com/dialog/oauth?{urlencode(params)}"
    return RedirectResponse(url=auth_url)


@app.get("/auth/callback")
async def instagram_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
):
    if error:
        raise HTTPException(status_code=400, detail=f"{error}: {error_description}")

    saved_state = request.session.pop("oauth_state", None)
    if not state or state != saved_state:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")

    if not code:
        raise HTTPException(status_code=400, detail="Authorization code missing")

    redirect_uri = get_redirect_uri(request)

    async with httpx.AsyncClient() as client:
        # 1. Exchange code for Business Integration System User Access Token
        token_res = await client.get(
            "https://graph.facebook.com/v27.0/oauth/access_token",
            params={
                "client_id": META_APP_ID,
                "client_secret": META_APP_SECRET,
                "redirect_uri": redirect_uri,
                "code": code,
            },
        )
        token_data = token_res.json()

        if token_res.status_code != 200 or "access_token" not in token_data:
            raise HTTPException(status_code=400, detail=f"Token error: {token_data}")

        access_token = token_data["access_token"]

        # 2. Fetch assigned Instagram professional accounts shared during Unified Login
        ig_res = await client.get(
            "https://graph.facebook.com/v27.0/me/assigned_instagram_accounts",
            params={
                "fields": "id,username",
                "access_token": access_token,
            },
        )
        ig_data = ig_res.json()

    accounts = ig_data.get("data", [])
    if not accounts:
        raise HTTPException(
            status_code=400,
            detail=f"No Instagram account shared during login. Response: {ig_data}",
        )

    ig_account = accounts[0]
    request.session["user"] = {
        "access_token": access_token,
        "ig_user_id": ig_account["id"],
        "username": ig_account.get("username", "instagram_user"),
        "account_type": "UNIFIED_LOGIN_PROFESSIONAL",
    }

    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, status: str | None = None):
    user = request.session.get("user")
    if not user:
        return RedirectResponse(url="/", status_code=302)

    banner = ""
    if status:
        banner = f'<div class="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-700 text-xs">{status}</div>'

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <script src="https://cdn.tailwindcss.com"></script>
      <title>Publish • @{user['username']}</title>
    </head>
    <body class="bg-zinc-50 min-h-screen flex items-center justify-center p-4">
      <div class="bg-white border border-zinc-200 rounded-sm p-8 max-w-md w-full space-y-5 shadow-xs">
        <div class="flex items-center justify-between border-b border-zinc-100 pb-4">
          <div>
            <h1 class="text-base font-semibold text-zinc-900">@{user['username']}</h1>
            <p class="text-xs text-zinc-400">Account: {user['account_type']}</p>
          </div>
          <a href="/logout" class="text-xs font-semibold text-rose-500 hover:underline">Log out</a>
        </div>

        {banner}

        <form action="/publish" method="post" enctype="multipart/form-data" class="space-y-4">
          <div>
            <label class="block text-xs font-medium text-zinc-700 mb-1">Select Image from Computer (JPG / PNG)</label>
            <input
              type="file"
              name="image_file"
              accept="image/jpeg,image/png"
              required
              onchange="previewImage(event)"
              class="w-full text-xs text-zinc-600 file:mr-3 file:py-2 file:px-3 file:rounded-xs file:border-0 file:text-xs file:font-semibold file:bg-zinc-100 file:text-zinc-700 hover:file:bg-zinc-200 border border-zinc-300 rounded-xs cursor-pointer"
            />
            <img id="preview" class="hidden mt-3 max-h-56 w-full object-cover rounded-xs border border-zinc-200" alt="Selected preview" />
          </div>

          <div>
            <label class="block text-xs font-medium text-zinc-700 mb-1">Caption</label>
            <textarea
              name="caption"
              rows="3"
              placeholder="Write a caption..."
              class="w-full px-3 py-2 text-xs bg-zinc-50 border border-zinc-300 rounded-xs focus:outline-none focus:border-zinc-500"
            ></textarea>
          </div>

          <button
            type="submit"
            class="w-full py-2 rounded-lg text-sm font-semibold text-white bg-gradient-to-r from-amber-500 via-pink-500 to-purple-600 hover:opacity-95 transition"
          >
            Publish to Instagram
          </button>
        </form>
      </div>

      <script>
        function previewImage(event) {{
          const file = event.target.files[0];
          const preview = document.getElementById('preview');
          if (file) {{
            preview.src = URL.createObjectURL(file);
            preview.classList.remove('hidden');
          }}
        }}
      </script>
    </body>
    </html>
    """


@app.post("/publish")
async def publish_post(
    request: Request,
    image_file: UploadFile = File(...),
    caption: str = Form(""),
):
    user = request.session.get("user")
    if not user:
        return RedirectResponse(url="/", status_code=302)

    if image_file.content_type not in {"image/jpeg", "image/png"}:
        raise HTTPException(status_code=400, detail="Only JPEG and PNG images are supported.")

    if user["access_token"] == "DEMO_LOCAL_TOKEN":
        return RedirectResponse(
            url="/dashboard?status=Local+demo+mode:+connect+Instagram+OAuth+to+publish+live",
            status_code=302,
        )

    if not cloudinary_url:
        raise HTTPException(
            status_code=500,
            detail="Missing CLOUDINARY_URL in environment variables for image hosting",
        )

    # Upload directly to Cloudinary and force JPEG format so Instagram accepts PNGs too
    upload_result = cloudinary.uploader.upload(
        image_file.file,
        folder="instagram_uploads",
        format="jpg",
        resource_type="image",
    )
    public_image_url = upload_result["secure_url"]

    ig_user_id = user["ig_user_id"]
    access_token = user["access_token"]

    async with httpx.AsyncClient(timeout=30.0) as client:
        # Step 1: Create media container via graph.facebook.com
        container_res = await client.post(
            f"https://graph.facebook.com/v27.0/{ig_user_id}/media",
            data={
                "image_url": public_image_url,
                "caption": caption,
                "access_token": access_token,
            },
        )
        container_data = container_res.json()

        if container_res.status_code != 200 or "id" not in container_data:
            raise HTTPException(
                status_code=400,
                detail=f"Media container failed ({public_image_url}): {container_data}",
            )

        creation_id = container_data["id"]

        # Step 2: Publish media container
        publish_res = await client.post(
            f"https://graph.facebook.com/v27.0/{ig_user_id}/media_publish",
            data={
                "creation_id": creation_id,
                "access_token": access_token,
            },
        )
        publish_data = publish_res.json()

        if publish_res.status_code != 200 or "id" not in publish_data:
            raise HTTPException(
                status_code=400,
                detail=f"Publish failed: {publish_data}",
            )

    post_id = publish_data["id"]
    return RedirectResponse(
        url=f"/dashboard?status=Published+successfully!+Post+ID:+{post_id}",
        status_code=302,
    )


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/", status_code=302)