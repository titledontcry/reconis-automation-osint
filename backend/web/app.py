import os
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from web.routes.scan import router

from fastapi.staticfiles import StaticFiles
from storage.db import init_db

app = FastAPI(title="Automated OSINT API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)

@app.on_event("startup")
def on_startup():
    init_db()

os.makedirs("output/screenshots", exist_ok=True)
app.mount("/screenshots", StaticFiles(directory="output/screenshots"), name="screenshots")
