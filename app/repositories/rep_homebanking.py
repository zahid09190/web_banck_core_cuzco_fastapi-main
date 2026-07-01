"""
rep_homebanking.py — Repositorio del portal del cliente
========================================================
CORRECCIÓN CRÍTICA:
  El campo DNI en DCLIENTE se llama NUMERODOCUMENTOIDENTIDAD
  (no numerodnicliente como estaba antes).

Todas las consultas usan parámetros SQLAlchemy text()
→ protección contra SQL Injection (Lab 2 Guía Ciberseguridad).
"""
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import text


# ── Usuarios del portal ───────────────────────────────────────────────────────

def get_usuario(db: Session, username: str):
    """Busca usuario por username (DNI). Retorna None si no existe."""
    return db.execute(text("""
        SELECT u.pkusuario, u.pkcliente, u.username, u.email,
               u.password_hash, u.activo, u.bloqueado, u.intentos_fallidos,
               cl.codcliente, cl.nomcliente
        FROM usuarios_homebanking u
        JOIN dcliente cl ON cl.pkcliente = u.pkcliente
        WHERE LOWER(u.username) = LOWER(:u)
        LIMIT 1
    """), {"u": username.strip()}).fetchone()


def get_usuario_por_pk(db: Session, pkcliente: int):
    """Busca usuario por pkcliente."""
    return db.execute(text("""
        SELECT pkusuario, pkcliente, password_hash, activo, bloqueado
        FROM usuarios_homebanking
        WHERE pkcliente = :pk
        LIMIT 1
    """), {"pk": pkcliente}).fetchone()


def get_cliente_por_dni(db: Session, dni: str):
    """
    Busca cliente en dcliente por DNI.
    El campo real en la BD es NUMERODOCUMENTOIDENTIDAD.
    """
    return db.execute(text("""
        SELECT pkcliente, codcliente, nomcliente,
               numerodocumentoidentidad AS numerodni
        FROM dcliente
        WHERE TRIM(numerodocumentoidentidad) = :dni
        LIMIT 1
    """), {"dni": dni.strip()}).fetchone()


def validar_tarjeta_cliente(db: Session, pkcliente: int, nrotarjeta: str) -> bool:
    """
    Verifica que el número de cuenta/tarjeta pertenezca al cliente.
    Busca en dcuentacredito (código de cuenta sin guiones).
    """
    nro_limpio = nrotarjeta.replace('-', '').replace(' ', '')
    row = db.execute(text("""
        SELECT 1 FROM dcuentacredito
        WHERE pkcliente = :pk
          AND REPLACE(COALESCE(codcuentacredito,''), '-', '') = :nro
        LIMIT 1
    """), {"pk": pkcliente, "nro": nro_limpio}).fetchone()
    return row is not None


def crear_usuario(
    db: Session,
    pkcliente: int,
    username: str,
    email: str,
    nrotarjeta_hash: str,
    password_hash: str,
) -> None:
    """Inserta nuevo usuario del portal en usuarios_homebanking."""
    db.execute(text("""
        INSERT INTO usuarios_homebanking
            (pkcliente, username, email, nrotarjeta_hash, password_hash,
             activo, bloqueado, intentos_fallidos, fecha_registro, fecultactualizacion)
        VALUES
            (:pk, :user, :email, :tarjeta, :password,
             'S', 'N', 0, NOW(), NOW())
    """), {
        "pk":       pkcliente,
        "user":     username.strip(),
        "email":    email.strip().lower(),
        "tarjeta":  nrotarjeta_hash,
        "password": password_hash,
    })
    db.commit()


def registrar_acceso(db: Session, pkusuario: int) -> None:
    """Resetea intentos fallidos y actualiza último acceso."""
    db.execute(text("""
        UPDATE usuarios_homebanking
        SET ultimo_acceso = NOW(),
            intentos_fallidos = 0,
            fecultactualizacion = NOW()
        WHERE pkusuario = :pk
    """), {"pk": pkusuario})
    # Log
    db.execute(text("""
        INSERT INTO log_accesos_hb (pkusuario, resultado, fecha_acceso)
        VALUES (:pk, 'S', NOW())
    """), {"pk": pkusuario})
    db.commit()


def registrar_intento_fallido(db: Session, pkusuario: int) -> None:
    """Incrementa intentos. Si llega a 5, bloquea la cuenta."""
    db.execute(text("""
        UPDATE usuarios_homebanking
        SET intentos_fallidos = intentos_fallidos + 1,
            bloqueado = CASE
                WHEN intentos_fallidos + 1 >= 5 THEN 'S'
                ELSE bloqueado
            END,
            fecultactualizacion = NOW()
        WHERE pkusuario = :pk
    """), {"pk": pkusuario})
    db.execute(text("""
        INSERT INTO log_accesos_hb (pkusuario, resultado, fecha_acceso)
        VALUES (:pk, 'F', NOW())
    """), {"pk": pkusuario})
    db.commit()


def actualizar_password(db: Session, pkusuario: int, nuevo_hash: str) -> None:
    db.execute(text("""
        UPDATE usuarios_homebanking
        SET password_hash = :hash, fecultactualizacion = NOW()
        WHERE pkusuario = :pk
    """), {"hash": nuevo_hash, "pk": pkusuario})
    db.commit()


# ── Datos del cliente autenticado ─────────────────────────────────────────────

def get_perfil_cliente(db: Session, pkcliente: int):
    """Datos del cliente para la pestaña Mi Perfil del portal."""
    return db.execute(text("""
        SELECT
            cl.codcliente,
            cl.nomcliente,
            cl.numerodocumentoidentidad AS numerodni,
            cl.email                    AS email_sistema,
            uh.email                    AS email_portal,
            cl.numerotelefonopersonal   AS telefono,
            cl.montodeingreso
        FROM dcliente cl
        LEFT JOIN usuarios_homebanking uh ON uh.pkcliente = cl.pkcliente
        WHERE cl.pkcliente = :pk
        LIMIT 1
    """), {"pk": pkcliente}).fetchone()


def creditos_cliente(db: Session, pkcliente: int):
    """Créditos vigentes con saldo, días de atraso y calificación."""
    return db.execute(text("""
        SELECT
            cc.codcuentacredito,
            f.montoaprobadocredito,
            f.montosaldocapital,
            f.diasatrasocredito,
            f.nrocuotas,
            cal.descalificacioncrediticia  AS calificacion,
            p.desproducto                  AS producto,
            p.codtipocredito
        FROM dcuentacredito cc
        JOIN fagcuentacredito f
             ON f.pkcuentacredito = cc.pkcuentacredito
        LEFT JOIN dcalificacioncrediticia cal
             ON cal.pkcalificacioncrediticia = f.pkcalificacioncrediticiainterna
        LEFT JOIN dproducto p ON p.pkproducto = f.pkproducto
        WHERE cc.pkcliente = :pk
          AND f.periodomes = (
              SELECT MAX(periodomes) FROM fagcuentacredito
              WHERE pkcuentacredito = cc.pkcuentacredito
          )
        ORDER BY f.diasatrasocredito DESC NULLS LAST
    """), {"pk": pkcliente}).fetchall()


def movimientos(db: Session, pkcliente: int, limit: int = 50):
    """Historial de operaciones del cliente."""
    return db.execute(text("""
        SELECT
            o.pkoperacion,
            co.desconceptooperacion   AS concepto,
            ca.descanaltransaccional  AS canal,
            mp.desmediopago           AS medio,
            cc.codcuentacredito,
            o.montooperacion,
            o.codtipoegresoingreso,
            o.fechahoraoperacion,
            o.nrocuotaplazo
        FROM foperaciones o
        JOIN dcuentacredito cc
             ON cc.pkcuentacredito = o.pkcuentacredito
        JOIN dconceptooperacion co
             ON co.pkconceptooperacion = o.pkconceptooperacion
        LEFT JOIN dcanaltransaccional ca
             ON ca.pkcanaltransaccional = o.pkcanaltransaccional
        LEFT JOIN dmediopago mp
             ON mp.pkmediopago = o.pkmediopago
        WHERE cc.pkcliente = :pk
        ORDER BY o.fechahoraoperacion DESC, o.pkoperacion DESC
        LIMIT :lim
    """), {"pk": pkcliente, "lim": limit}).fetchall()


def proxima_cuota(db: Session, codcuentacredito: str):
    """Primera cuota pendiente de pago del crédito indicado."""
    return db.execute(text("""
        SELECT
            p.pkcuentacredito,
            p.nrocuota,
            p.montocuota,
            p.montosaldo,
            p.fechavencimientopagocuota,
            p.pkmoneda,
            p.pkproducto,
            p.pkagencia
        FROM fplanpagomes p
        JOIN dcuentacredito cc ON cc.pkcuentacredito = p.pkcuentacredito
        WHERE cc.codcuentacredito = :cod
          AND COALESCE(p.montocapitalpagado, 0) = 0
        ORDER BY p.nrocuota
        LIMIT 1
    """), {"cod": codcuentacredito}).fetchone()


def registrar_pago(db: Session, cuota, monto: float, pkcliente: int) -> dict:
    """Registra el pago de una cuota desde el portal homebanking."""
    # Recuperar PKs de catálogos necesarios para foperaciones
    cat = db.execute(text("""
        SELECT
            (SELECT pkconceptooperacion FROM dconceptooperacion
             WHERE codconceptooperacion = 'PCAP' LIMIT 1) AS con,
            (SELECT pktipooperacion FROM dtipooperacion
             WHERE codtipooperacion = 'DEB' LIMIT 1)      AS tipo,
            (SELECT pkmediopago FROM dmediopago
             WHERE codmediopago = 'APP' LIMIT 1)           AS medio,
            (SELECT pkcanaltransaccional FROM dcanaltransaccional
             WHERE codcanaltransaccional = 'APP' LIMIT 1)  AS canal,
            (SELECT pkcondicioncontable FROM dcondicioncontable
             WHERE codcondicioncontable = '01' LIMIT 1)    AS cond
    """)).fetchone()

    hoy = datetime.utcnow()
    periododia = int(hoy.strftime("%Y%m%d"))

    # Marcar cuota como pagada en el plan de pagos
    db.execute(text("""
        UPDATE fplanpagomes
        SET montocapitalpagado   = :monto,
            fechapagocuota       = CURRENT_DATE,
            fecultactualizacion  = NOW()
        WHERE pkcuentacredito = :pkcc AND nrocuota = :nro
    """), {"monto": monto, "pkcc": cuota.pkcuentacredito, "nro": cuota.nrocuota})

    # Registrar operación en foperaciones
    kardex = f"PAGHB-{cuota.pkcuentacredito}-{cuota.nrocuota}-{periododia}"
    db.execute(text("""
        INSERT INTO foperaciones (
            codtipkar, codkardex, pkcuentacredito, nrocuotaplazo,
            pkconceptooperacion, pktipooperacion, pkmediopago,
            pkcanaltransaccional, pkmoneda, pkcondicioncontable,
            pkproducto, pkagencia,
            montooperacion, codtipoegresoingreso,
            fechahoraoperacion, periododia, fecultactualizacion
        ) VALUES (
            'DB', :kardex, :pkcc, :nro,
            :con, :tipo, :medio, :canal, :pkmon, :cond,
            :pkprod, :pkag,
            :monto, 'E',
            :fh, :pd, NOW()
        )
    """), {
        "kardex": kardex,
        "pkcc":   cuota.pkcuentacredito,
        "nro":    cuota.nrocuota,
        "con":    cat.con,
        "tipo":   cat.tipo,
        "medio":  cat.medio,
        "canal":  cat.canal,
        "pkmon":  cuota.pkmoneda,
        "cond":   cat.cond,
        "pkprod": cuota.pkproducto,
        "pkag":   cuota.pkagencia,
        "monto":  monto,
        "fh":     hoy,
        "pd":     periododia,
    })
    db.commit()
    return {
        "cuota":        cuota.nrocuota,
        "monto_pagado": monto,
        "fecha":        hoy.date().isoformat(),
        "kardex":       kardex,
    }
