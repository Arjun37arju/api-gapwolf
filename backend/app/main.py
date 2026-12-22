from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.exports import router as exports_router
from app.api.findings import router as findings_router
from app.api.retest import router as retest_router
from app.api.scans import router as scans_router
from app.api.targets import router as targets_router
from app.core.settings import settings

app = FastAPI(title="API-Gapwolf")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(targets_router)
app.include_router(scans_router)
app.include_router(findings_router)
app.include_router(exports_router)
app.include_router(retest_router)


@app.get("/health")
def health():
    return {"status": "ok"}
