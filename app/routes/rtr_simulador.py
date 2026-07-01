"""
rtr_simulador.py — Simulador de crédito (solo cálculo, sin BD)
===============================================================
GET /simulador/calcular  → devuelve cuota mensual + cronograma French
No requiere autenticación (es una herramienta pública de consulta).
"""
from fastapi import APIRouter, Query
from pydantic import BaseModel
from typing import List
import math
from datetime import date, timedelta
from dateutil.relativedelta import relativedelta

router = APIRouter()


class CuotaRow(BaseModel):
    nro: int
    fecha_vencimiento: str
    cuota: float
    capital: float
    interes: float
    saldo: float


class SimuladorOut(BaseModel):
    monto: float
    tea: float
    nro_cuotas: int
    cuota_mensual: float
    total_pagar: float
    total_interes: float
    cronograma: List[CuotaRow]


def _tea_a_tem(tea: float) -> float:
    """Convierte TEA a TEM (Tasa Efectiva Mensual)."""
    return (1 + tea / 100) ** (1 / 12) - 1


def _calcular_cuota(monto: float, tem: float, n: int) -> float:
    """Fórmula de cuota fija (amortización francesa)."""
    if tem == 0:
        return round(monto / n, 2)
    return round(monto * (tem * (1 + tem) ** n) / ((1 + tem) ** n - 1), 2)


def _cronograma(
    monto: float,
    tem: float,
    cuota: float,
    n: int,
    fecha_desembolso: date,
    dia_pago: int,
) -> List[CuotaRow]:
    saldo = monto
    rows = []
    # Primera fecha de pago: mes siguiente al desembolso, día indicado
    fecha = fecha_desembolso.replace(day=1) + relativedelta(months=1)
    try:
        fecha = fecha.replace(day=dia_pago)
    except ValueError:
        # Día no existe en ese mes (ej. 31 en febrero)
        fecha = (fecha.replace(day=1) + relativedelta(months=1)) - timedelta(days=1)

    for i in range(1, n + 1):
        interes  = round(saldo * tem, 2)
        capital  = round(cuota - interes, 2)
        # Última cuota: ajuste de redondeo
        if i == n:
            capital = round(saldo, 2)
            cuota_i = round(capital + interes, 2)
        else:
            cuota_i = cuota
        saldo = round(max(saldo - capital, 0), 2)
        rows.append(CuotaRow(
            nro=i,
            fecha_vencimiento=fecha.isoformat(),
            cuota=cuota_i,
            capital=capital,
            interes=interes,
            saldo=saldo,
        ))
        fecha = fecha + relativedelta(months=1)
    return rows


@router.get("/calcular", response_model=SimuladorOut)
def calcular(
    monto:            float = Query(..., gt=0,    description="Monto del préstamo en S/"),
    tea:              float = Query(..., gt=0,    description="TEA en porcentaje (ej. 43.92)"),
    nro_cuotas:       int   = Query(..., ge=1, le=84, description="Número de cuotas mensuales"),
    fecha_desembolso: str   = Query(
        default=str(date.today()),
        description="Fecha de desembolso YYYY-MM-DD",
    ),
    dia_pago:         int   = Query(default=5, ge=1, le=28, description="Día de pago mensual"),
):
    """
    Calcula la cuota mensual y genera el cronograma completo
    usando amortización francesa (cuota fija).
    """
    try:
        f_desembolso = date.fromisoformat(fecha_desembolso)
    except ValueError:
        f_desembolso = date.today()

    tem   = _tea_a_tem(tea)
    cuota = _calcular_cuota(monto, tem, nro_cuotas)
    crono = _cronograma(monto, tem, cuota, nro_cuotas, f_desembolso, dia_pago)

    total_pagar  = round(sum(r.cuota for r in crono), 2)
    total_interes = round(sum(r.interes for r in crono), 2)

    return SimuladorOut(
        monto=monto,
        tea=tea,
        nro_cuotas=nro_cuotas,
        cuota_mensual=cuota,
        total_pagar=total_pagar,
        total_interes=total_interes,
        cronograma=crono,
    )