from fastapi import FastAPI

from . import models
from .auth import router as auth_router
from .database import Base, engine

# For this learning MVP. Use Alembic migrations before production.
Base.metadata.create_all(bind=engine)

app = FastAPI(title="xiongyong API", version="1.0.0")
app.include_router(auth_router, prefix="/api/v1")


@app.get("/health", tags=["health"])
def health():
    return {"status": "ok"}
