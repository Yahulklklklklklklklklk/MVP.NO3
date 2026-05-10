import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.database import Base, engine
from app.init_data import ensure_default_admin, ensure_default_sources
from app.routers import admin, auth, search, web

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

SESSION_SECRET_KEY = os.getenv("SESSION_SECRET_KEY")
if not SESSION_SECRET_KEY:
    raise RuntimeError("未设置 SESSION_SECRET_KEY 环境变量")

Base.metadata.create_all(bind=engine)
ensure_default_admin()
ensure_default_sources()

app = FastAPI(title="开源威胁情报智能分级搜索平台")

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET_KEY,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth.router)
app.include_router(web.router)
app.include_router(search.router)
app.include_router(admin.router)