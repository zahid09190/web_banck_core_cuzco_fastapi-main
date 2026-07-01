"""
rtr_homebanking.py — Portal del cliente CMAC Cusco
===================================================
Rutas públicas:
  POST /hb/registrar  → registro con DNI + email + nro cuenta + contraseña
  POST /hb/login      → autenticación cliente (token tipo 'cliente')

Rutas privadas (token cliente):
  GET  /hb/mis-creditos
  GET  /hb/movimientos
  GET  /hb/mi-perfil
  POST /hb/solicitar
  POST /hb/pagar
  POST /hb/cambiar-password

Validación de contraseña del cliente:
  - Mínimo 6 caracteres
  - Al menos 1 letra
  - Al menos 1 número
  - No se exigen símbolos (es un portal de banca para personas comunes)
"""
import re
from fastapi import APIRouter, Depends, HTTPException, status, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, field_validator
from sqlalchemy.orm import Session

from app.core.cfg_database import get_db
from app.core.cfg_security import (
    create_access_token, decode_token,
    hash_password, verify_password,
)
from app.repositories import rep_homebanking as rephb

router = APIRouter()
_bearer = HTTPBearer(auto_error=True)

# ── Validación contraseña cliente (simple — letras + números, mín 6) ──────────
def _validar_password_cliente(v: str) -> str:
    if len(v) < 6:
        raise ValueError("La contraseña debe tener al menos 6 caracteres")
    if not re.search(r'[a-zA-Z]', v):
        raise ValueError("La contraseña debe incluir al menos una letra")
    if not re.search(r'[0-9]', v):
        raise ValueError("La contraseña debe incluir al menos un número")
    if len(v) > 72:
        raise ValueError("La contraseña no puede superar 72 caracteres")
    return v


# ── Schemas ───────────────────────────────────────────────────────────────────
class HBRegistrarIn(BaseModel):
    dni:        str
    email:      EmailStr
    nrotarjeta: str       # se valida contra BD y luego se hashea
    password:   str

    @field_validator("dni")
    @classmethod
    def dni_valido(cls, v):
        v = v.strip()
        if not v.isdigit() or len(v) not in (8, 9, 11, 12):
            raise ValueError("DNI inválido")
        return v

    @field_validator("nrotarjeta")
    @classmethod
    def tarjeta_valida(cls, v):
        v = re.sub(r'[\s\-]', '', v)
        if not v.isdigit() or len(v) < 6:
            raise ValueError("Número de cuenta/tarjeta inválido")
        return v

    @field_validator("password")
    @classmethod
    def password_valido(cls, v):
        return _validar_password_cliente(v)


class HBLoginIn(BaseModel):
    username: str    # DNI del cliente
    password: str


class PagoIn(BaseModel):
    codcuentacredito: str
    monto: float | None = None


class CambiarPasswordIn(BaseModel):
    password_actual: str
    password_nuevo:  str

    @field_validator("password_nuevo")
    @classmethod
    def nuevo_valido(cls, v):
        return _validar_password_cliente(v)


# ── Dependencia — cliente autenticado ─────────────────────────────────────────
def cliente_actual(
    cred: HTTPAuthorizationCredentials = Depends(_bearer),
) -> dict:
    payload = decode_token(cred.credentials)
    if not payload or payload.get("tipo") != "cliente":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de cliente inválido o expirado",
        )
    return payload


# ── POST /hb/registrar ────────────────────────────────────────────────────────
@router.post("/registrar", status_code=201)
def registrar(data: HBRegistrarIn, db: Session = Depends(get_db)):
    """
    Registro del cliente en el portal.
    1. Verifica que el DNI exista en dcliente (campo NUMERODOCUMENTOIDENTIDAD)
    2. Verifica que el número de cuenta pertenezca al cliente
    3. Verifica que no tenga ya una cuenta en el portal
    4. Guarda con hash bcrypt (contraseña y número de cuenta)
    """
    # 1 — Buscar por DNI (campo real: NUMERODOCUMENTOIDENTIDAD)
    cliente = rephb.get_cliente_por_dni(db, data.dni)
    if not cliente:
        raise HTTPException(
            status_code=404,
            detail="No se encontró ningún cliente con ese número de documento en el sistema",
        )

    # 2 — Validar que la cuenta pertenece al cliente
    ok = rephb.validar_tarjeta_cliente(db, cliente.pkcliente, data.nrotarjeta)
    if not ok:
        raise HTTPException(
            status_code=422,
            detail="El número de cuenta no corresponde a ese cliente",
        )

    # 3 — Verificar que no tenga ya usuario
    existente = rephb.get_usuario(db, data.dni)
    if existente:
        raise HTTPException(
            status_code=409,
            detail="Ya existe una cuenta del portal registrada con ese DNI",
        )

    # 4 — Crear usuario con hashes
    rephb.crear_usuario(
        db,
        pkcliente      = cliente.pkcliente,
        username       = data.dni,
        email          = data.email,
        nrotarjeta_hash = hash_password(data.nrotarjeta),
        password_hash  = hash_password(data.password),
    )
    return {
        "mensaje": "Cuenta creada correctamente. Ya puedes iniciar sesión con tu DNI.",
        "codcliente": cliente.codcliente,
    }


# ── POST /hb/login ────────────────────────────────────────────────────────────
@router.post("/login")
def login(data: HBLoginIn, db: Session = Depends(get_db)):
    u = rephb.get_usuario(db, data.username)
    # Mismo mensaje para no revelar si el usuario existe (seguridad)
    msg_invalido = "DNI o contraseña incorrectos"

    if not u:
        raise HTTPException(status_code=401, detail=msg_invalido)

    if (u.activo  or "S") != "S":
        raise HTTPException(status_code=403, detail="Usuario inactivo")
    if (u.bloqueado or "N") == "S":
        raise HTTPException(
            status_code=403,
            detail="Cuenta bloqueada por múltiples intentos fallidos. "
                   "Contacta a tu agencia CMAC Cusco.",
        )

    if not verify_password(data.password, u.password_hash):
        rephb.registrar_intento_fallido(db, u.pkusuario)
        raise HTTPException(status_code=401, detail=msg_invalido)

    rephb.registrar_acceso(db, u.pkusuario)

    token = create_access_token({
        "sub":       u.codcliente.strip(),
        "tipo":      "cliente",
        "pkcliente": u.pkcliente,
        "nombre":    u.nomcliente,
        "email":     u.email,
    })
    return {
        "access_token": token,
        "token_type":   "bearer",
        "codcliente":   u.codcliente.strip(),
        "nombre":       u.nomcliente,
        "email":        u.email,
    }


# ── GET /hb/mis-creditos ──────────────────────────────────────────────────────
@router.get("/mis-creditos")
def mis_creditos(
    db:  Session = Depends(get_db),
    cli: dict    = Depends(cliente_actual),
):
    rows = rephb.creditos_cliente(db, cli["pkcliente"])
    return [dict(r._mapping) for r in rows]


# ── GET /hb/movimientos ───────────────────────────────────────────────────────
@router.get("/movimientos")
def movimientos(
    limit: int   = Query(50, le=200),
    db:  Session = Depends(get_db),
    cli: dict    = Depends(cliente_actual),
):
    rows = rephb.movimientos(db, cli["pkcliente"], limit)
    return [dict(r._mapping) for r in rows]


# ── GET /hb/mi-perfil ────────────────────────────────────────────────────────
@router.get("/mi-perfil")
def mi_perfil(
    db:  Session = Depends(get_db),
    cli: dict    = Depends(cliente_actual),
):
    row = rephb.get_perfil_cliente(db, cli["pkcliente"])
    if not row:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    return dict(row._mapping)


# ── POST /hb/pagar ───────────────────────────────────────────────────────────
@router.post("/pagar")
def pagar(
    data: PagoIn,
    db:   Session = Depends(get_db),
    cli:  dict    = Depends(cliente_actual),
):
    cuota = rephb.proxima_cuota(db, data.codcuentacredito)
    if not cuota:
        raise HTTPException(status_code=404, detail="Sin cuotas pendientes")
    monto = data.monto if data.monto is not None else float(cuota.montocuota or 0)
    return rephb.registrar_pago(db, cuota, monto, cli["pkcliente"])


# ── POST /hb/cambiar-password ─────────────────────────────────────────────────
@router.post("/cambiar-password")
def cambiar_password(
    data: CambiarPasswordIn,
    db:   Session = Depends(get_db),
    cli:  dict    = Depends(cliente_actual),
):
    u = rephb.get_usuario_por_pk(db, cli["pkcliente"])
    if not u or not verify_password(data.password_actual, u.password_hash):
        raise HTTPException(status_code=401, detail="Contraseña actual incorrecta")
    rephb.actualizar_password(db, u.pkusuario, hash_password(data.password_nuevo))
    return {"mensaje": "Contraseña actualizada correctamente"}
