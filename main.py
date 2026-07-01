"""
main.py â€” CMAC Cusco Homebanking + Core
========================================
Seguridad aplicada (GuÃ­a Ciberseguridad â€” Lab 5):
  - CORS restringido a orÃ­genes conocidos (no mÃ¡s allow_origins=["*"])
  - Cabeceras de seguridad HTTP en cada respuesta
  - Modo debug desactivado en producciÃ³n (controlado por .env)
"""
import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.routes import (
    rtr_scoring, rtr_creditos, rtr_ahorros,
    rtr_dashboard, rtr_clientes, rtr_auth,
    rtr_homebanking, rtr_recuperaciones, rtr_simulador,
)

# â”€â”€ OrÃ­genes permitidos (Lab 5 â€” CORS restrictivo) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# En desarrollo: localhost con los puertos de Vite y FastAPI
# En producciÃ³n: cambia a los dominios reales del frontend
_ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "").split(",")
if not any(_ALLOWED_ORIGINS):
    _ALLOWED_ORIGINS = [
        "http://localhost:5173",   # Vite dev
        "http://localhost:5174",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
    ]

app = FastAPI(
    title="Homebanking â€” CMAC Cusco",
    description=(
        "Motor de scoring, cartera crediticia y KPIs institucionales â€” "
        "Caja Municipal de Ahorro y CrÃ©dito Cusco"
    ),
    version="2.0.0",
    # Deshabilitar docs en producciÃ³n (Lab 5)
    docs_url="/docs" if os.getenv("ENV", "dev") != "prod" else None,
    redoc_url="/redoc" if os.getenv("ENV", "dev") != "prod" else None,
)

# â”€â”€ CORS (Lab 5 â€” GuÃ­a Ciberseguridad) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)


# â”€â”€ Cabeceras de seguridad HTTP en cada respuesta (Lab 5) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]    = "nosniff"
    response.headers["X-Frame-Options"]           = "DENY"
    response.headers["X-XSS-Protection"]          = "1; mode=block"
    response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"]   = "default-src 'self'"
    # Oculta la tecnologÃ­a del servidor (Lab 5)
    if "server" in response.headers: del response.headers["server"]
    return response


# â”€â”€ Routers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
app.include_router(rtr_auth.router,           prefix="/auth",          tags=["Auth"])
app.include_router(rtr_scoring.router,        prefix="/scoring",       tags=["Scoring"])
app.include_router(rtr_creditos.router,       prefix="/creditos",      tags=["CrÃ©ditos"])
app.include_router(rtr_ahorros.router,        prefix="/ahorros",       tags=["Ahorros"])
app.include_router(rtr_clientes.router,       prefix="/clientes",      tags=["Clientes"])
app.include_router(rtr_dashboard.router,      prefix="/dashboard",     tags=["Dashboard"])
app.include_router(rtr_homebanking.router,    prefix="/hb",            tags=["Homebanking"])
app.include_router(rtr_recuperaciones.router, prefix="/recuperaciones",tags=["Recuperaciones"])
app.include_router(rtr_simulador.router,      prefix="/simulador",     tags=["Simulador"])


@app.get("/", tags=["Health"])
def root():
    return {
        "sistema":  "Homebanking CMAC Cusco",
        "version":  "2.0.0",
        "status":   "ok",
    }
