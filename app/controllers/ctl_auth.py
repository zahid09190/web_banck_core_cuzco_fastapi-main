"""
ctl_auth.py — Autenticación del personal del banco
===================================================
Acepta CUALQUIERA de estos formatos como identificador:
  1. correo@cmaccusco.pe   (ej. administrador@cmaccusco.pe)
  2. cargo@DNI             (ej. administrador@11111112)
  3. DNI puro (8 dígitos)  (ej. 11111112)
  4. nombre de cargo       (ej. administrador)

Contraseña siempre: admin + DNI   (ej. admin11111112)
"""
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.core.cfg_security import create_access_token
from app.core.cfg_roles import rol_desde_cargo

CARGOS_VALIDOS = {
    'asesor', 'administrador', 'jefe_regional', 'riesgos',
    'comite', 'analista', 'gerencia', 'operaciones', 'funcionario',
}

_SQL_BASE = """
    SELECT p.pkpersonal, p.codpersonal, p.nombre, p.numerodni, p.email,
           cp.codcargopersonal, cp.descargopersonal,
           a.pkasesor, a.codasesor
    FROM dpersonal p
    LEFT JOIN dpersonalcargo  pc ON pc.pkpersonal      = p.pkpersonal
    LEFT JOIN dcargopersonal  cp ON cp.pkcargopersonal = pc.pkcargopersonal
    LEFT JOIN dpersonalasesor pa ON pa.pkpersonal      = p.pkpersonal
    LEFT JOIN dasesor          a ON a.pkasesor          = pa.pkasesor
    WHERE {condicion}
    LIMIT 1
"""


def _buscar_personal(db: Session, identifier: str):
    """Busca al empleado por correo, cargo@DNI, DNI puro o nombre de cargo."""
    identifier = identifier.strip()

    if '@' in identifier:
        cargo, resto = identifier.split('@', 1)
        cargo = cargo.strip().lower()
        resto = resto.strip().lower()

        # Formato cargo@DNI
        if resto.isdigit() and cargo in CARGOS_VALIDOS:
            sql = text(_SQL_BASE.format(condicion="TRIM(p.numerodni) = :dni"))
            return db.execute(sql, {"dni": resto}).fetchone()

        # Formato correo institucional o cualquier correo
        sql = text(_SQL_BASE.format(condicion="LOWER(TRIM(p.email)) = LOWER(:email)"))
        return db.execute(sql, {"email": identifier.lower()}).fetchone()

    # DNI puro (solo dígitos)
    if identifier.isdigit():
        sql = text(_SQL_BASE.format(condicion="TRIM(p.numerodni) = :dni"))
        return db.execute(sql, {"dni": identifier}).fetchone()

    # Nombre de cargo solo (ej. "administrador")
    if identifier.lower() in CARGOS_VALIDOS:
        sql = text(_SQL_BASE.format(
            condicion="LOWER(TRIM(cp.codcargopersonal)) = LOWER(:cargo) "
                      "OR LOWER(TRIM(cp.descargopersonal)) LIKE LOWER(:cargo_like)"
        ))
        return db.execute(
            sql, {"cargo": identifier.lower(), "cargo_like": f"%{identifier.lower()}%"}
        ).fetchone()

    return None


def login(db: Session, identifier: str, password: str):
    """
    Autentica al personal del banco.
    identifier = correo | cargo@DNI | DNI | nombre_cargo
    password   = 'admin' + DNI
    """
    row = _buscar_personal(db, identifier)
    if not row:
        return None

    dni = row.numerodni.strip() if row.numerodni else ''
    pwd_esperado = f"admin{dni}"

    if password.strip() != pwd_esperado:
        return None

    cargo_str = (row.codcargopersonal or '').strip().lower()
    rol = rol_desde_cargo(row.codcargopersonal)
    codasesor = row.codasesor.strip() if row.codasesor else None

    token = create_access_token({
        "sub":        row.codpersonal,
        "pkpersonal": row.pkpersonal,
        "pkasesor":   row.pkasesor,
        "codasesor":  codasesor,
        "nombre":     row.nombre,
        "rol":        rol,
        "cargo":      row.descargopersonal or cargo_str,
        "email":      row.email or f"{cargo_str}@cmaccusco.pe",
        "codagencia": "0001",
        "tipo":       "personal",
    })
    return {
        "access_token": token,
        "token_type":   "bearer",
        "codpersonal":  row.codpersonal,
        "pkasesor":     row.pkasesor,
        "codasesor":    codasesor,
        "nombre":       row.nombre,
        "rol":          rol,
        "cargo":        row.descargopersonal or cargo_str,
        "email":        row.email or f"{cargo_str}@cmaccusco.pe",
        "codagencia":   "0001",
    }