from pydantic import BaseModel
from typing import Optional

class LoginIn(BaseModel):
    # Campo único flexible: acepta correo, DNI, cargo@DNI o usuario
    # Se renombra internamente pero el campo se llama 'identifier'
    # NOTA: también aceptamos 'numerodni' por compatibilidad con frontend legacy
    numerodni: str   # identificador (sin restricción de longitud)
    password: str

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    codpersonal: str
    nombre: str
    rol: str
    codagencia: str
    pkasesor: Optional[int] = None
    codasesor: Optional[str] = None