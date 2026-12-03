from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.analysis import (
    router as analysis_router,
)

from app.api.cases import (
    router as cases_router,
)
from app.api.mac import router as mac_router, FRONTEND_DIRECTORY

from app.services.logging_service import (
    logger,
)
from app.utils.runtime_paths import get_cases_directory
from app.services.model_service import _model_variant


# ============================================================
# APPLICATION LIFESPAN
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    # --------------------------------------------------------
    # STARTUP
    # --------------------------------------------------------

    logger.info(
        "FORENXAI backend startup complete."
    )

    try:
        yield

    finally:

        # ----------------------------------------------------
        # SHUTDOWN
        # ----------------------------------------------------

        logger.info(
            "FORENXAI backend shutdown initiated."
        )


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="FORENXAI Backend",
    version="1.0.0",
    lifespan=lifespan
)


# ============================================================
# ROUTERS
# ============================================================

app.include_router(
    analysis_router
)

app.include_router(
    cases_router
)

app.include_router(mac_router)
app.mount("/mac/assets", StaticFiles(directory=FRONTEND_DIRECTORY, check_dir=False), name="mac-assets")


# ============================================================
# ROOT ENDPOINT
# ============================================================

@app.get("/")
def root():
    _model_variant()  # Do not identify an unsupported configured model as active.
    return {
        "application": "FORENXAI Backend",
        "status": "online",
        "model_id": "exploratory-five-class-xgboost-adaptive"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.get("/configuration/storage")
def storage_configuration():
    """Tell the local desktop app where this backend stores case evidence."""
    return {"cases_directory": str(get_cases_directory().resolve())}
