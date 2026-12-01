"""Cifra y descifra archivos con una contraseña.

La clave nunca se guarda en disco: se deriva de la contraseña con scrypt y una
sal aleatoria, y el contenido se cifra con Fernet (AES-128-CBC + HMAC-SHA256).

Formato del archivo cifrado:
    MAGIA (4 bytes) | SAL (16 bytes) | TOKEN FERNET (resto)
"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys
from pathlib import Path
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIA = b"PCF1"
TAM_SAL = 16
# Parámetros de scrypt: ~32 MiB de memoria por intento, lo que encarece
# mucho probar contraseñas por fuerza bruta.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
EXTENSION = ".cifrado"
MIN_LONGITUD = 8


class ErrorCifrado(Exception):
    """Error pensado para mostrarse tal cual al usuario."""


# --- Núcleo criptográfico -------------------------------------------------

def derivar_clave(contrasena: str, sal: bytes) -> bytes:
    """Convierte contraseña + sal en una clave Fernet de 32 bytes."""
    kdf = Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return base64.urlsafe_b64encode(kdf.derive(contrasena.encode("utf-8")))


def cifrar_datos(datos: bytes, contrasena: str) -> bytes:
    sal = os.urandom(TAM_SAL)
    token = Fernet(derivar_clave(contrasena, sal)).encrypt(datos)
    return MAGIA + sal + token


def descifrar_datos(blob: bytes, contrasena: str) -> bytes:
    cabecera = len(MAGIA) + TAM_SAL
    if not blob.startswith(MAGIA) or len(blob) <= cabecera:
        raise ErrorCifrado("El archivo no tiene el formato de esta herramienta.")
    sal = blob[len(MAGIA):cabecera]
    token = blob[cabecera:]
    try:
        return Fernet(derivar_clave(contrasena, sal)).decrypt(token)
    except InvalidToken:
        # Fernet no distingue entre contraseña mala y archivo manipulado,
        # y es mejor así: no da pistas a un atacante.
        raise ErrorCifrado(
            "Contraseña incorrecta o el archivo ha sido modificado."
        ) from None


def validar_contrasena(contrasena: str) -> None:
    if len(contrasena) < MIN_LONGITUD:
        raise ErrorCifrado(
            f"La contraseña debe tener al menos {MIN_LONGITUD} caracteres."
        )


# --- Archivos -------------------------------------------------------------

def preguntar_si(pregunta: str) -> bool:
    return input(f"{pregunta} [s/N]: ").strip().lower() in ("s", "si", "sí")


def ruta_cifrada(origen: Path) -> Path:
    return origen.with_name(origen.name + EXTENSION)


def ruta_descifrada(origen: Path) -> Path:
    if origen.name.endswith(EXTENSION) and len(origen.name) > len(EXTENSION):
        return origen.with_name(origen.name[: -len(EXTENSION)])
    return origen.with_name(origen.name + ".descifrado")


def _comprobar_destino(destino: Path, forzar: bool,
                       confirmar: Callable[[str], bool]) -> None:
    if destino.exists() and not forzar and not confirmar(
        f"'{destino}' ya existe. ¿Sobrescribir?"
    ):
        raise ErrorCifrado("Cancelado: no se ha sobrescrito nada.")


def _escribir_atomico(destino: Path, datos: bytes) -> None:
    """Escribe en un temporal y lo renombra: nunca deja un archivo a medias."""
    temporal = destino.with_name(destino.name + ".tmp")
    temporal.write_bytes(datos)
    os.replace(temporal, destino)


def _leer(origen: Path) -> bytes:
    if not origen.is_file():
        raise ErrorCifrado(f"No existe el archivo: {origen}")
    return origen.read_bytes()


def cifrar_archivo(origen: Path | str, contrasena: str, *, forzar: bool = False,
                   borrar_original: bool = False,
                   confirmar: Callable[[str], bool] = preguntar_si) -> Path:
    origen = Path(origen)
    validar_contrasena(contrasena)
    datos = _leer(origen)
    destino = ruta_cifrada(origen)
    _comprobar_destino(destino, forzar, confirmar)
    _escribir_atomico(destino, cifrar_datos(datos, contrasena))
    if borrar_original:
        origen.unlink()
    return destino


def descifrar_archivo(origen: Path | str, contrasena: str, *,
                      forzar: bool = False,
                      confirmar: Callable[[str], bool] = preguntar_si) -> Path:
    origen = Path(origen)
    # Descifrar antes de tocar nada: con contraseña mala no se escribe nada.
    datos = descifrar_datos(_leer(origen), contrasena)
    destino = ruta_descifrada(origen)
    _comprobar_destino(destino, forzar, confirmar)
    _escribir_atomico(destino, datos)
    return destino


# --- Interfaz -------------------------------------------------------------

def pedir_contrasena(nueva: bool) -> str:
    contrasena = getpass.getpass("Contraseña: ")
    if nueva:
        validar_contrasena(contrasena)
        if getpass.getpass("Repite la contraseña: ") != contrasena:
            raise ErrorCifrado("Las contraseñas no coinciden.")
    return contrasena


def _ejecutar(accion: str, ruta: str, forzar: bool = False,
              borrar_original: bool = False) -> None:
    if accion == "cifrar":
        destino = cifrar_archivo(ruta, pedir_contrasena(nueva=True),
                                 forzar=forzar, borrar_original=borrar_original)
        print(f"Cifrado: {destino}")
        if borrar_original:
            print("Original borrado (ojo: borrar no garantiza que no se pueda "
                  "recuperar del disco).")
    else:
        destino = descifrar_archivo(ruta, pedir_contrasena(nueva=False),
                                    forzar=forzar)
        print(f"Descifrado: {destino}")


def menu() -> None:
    while True:
        print("\n" + "=" * 40)
        print("   HERRAMIENTA DE CIFRADO")
        print("=" * 40)
        print("1. Cifrar un archivo")
        print("2. Descifrar un archivo")
        print("3. Salir")
        eleccion = input("Elige una opción (1-3): ").strip()
        if eleccion == "3":
            return
        if eleccion not in ("1", "2"):
            print("Opción no válida.")
            continue
        ruta = input("Ruta del archivo: ").strip().strip('"')
        try:
            if eleccion == "1":
                borrar = preguntar_si("¿Borrar el original después de cifrar?")
                _ejecutar("cifrar", ruta, borrar_original=borrar)
            else:
                _ejecutar("descifrar", ruta)
        except ErrorCifrado as e:
            print(f"Error: {e}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cifra y descifra archivos con una contraseña. "
                    "Sin argumentos abre un menú interactivo."
    )
    sub = parser.add_subparsers(dest="accion")
    p_cif = sub.add_parser("cifrar", help="cifra un archivo")
    p_cif.add_argument("archivo")
    p_cif.add_argument("--forzar", action="store_true",
                       help="sobrescribe la salida sin preguntar")
    p_cif.add_argument("--borrar-original", action="store_true",
                       help="borra el archivo original tras cifrarlo")
    p_des = sub.add_parser("descifrar", help="descifra un archivo .cifrado")
    p_des.add_argument("archivo")
    p_des.add_argument("--forzar", action="store_true",
                       help="sobrescribe la salida sin preguntar")
    args = parser.parse_args(argv)

    if args.accion is None:
        menu()
        return 0
    try:
        _ejecutar(args.accion, args.archivo, forzar=args.forzar,
                  borrar_original=getattr(args, "borrar_original", False))
    except ErrorCifrado as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
