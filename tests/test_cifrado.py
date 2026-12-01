import pytest

import cifrado
from cifrado import ErrorCifrado

CONTRASENA = "una-contraseña-larga"


@pytest.mark.parametrize("datos", [b"", b"hola", bytes(range(256)) * 100])
def test_ida_y_vuelta(datos):
    assert cifrado.descifrar_datos(cifrado.cifrar_datos(datos, CONTRASENA),
                                   CONTRASENA) == datos


def test_misma_entrada_da_salida_distinta():
    # La sal aleatoria hace que dos cifrados iguales no se parezcan.
    assert cifrado.cifrar_datos(b"x", CONTRASENA) != cifrado.cifrar_datos(b"x", CONTRASENA)


def test_contrasena_incorrecta():
    blob = cifrado.cifrar_datos(b"secreto", CONTRASENA)
    with pytest.raises(ErrorCifrado, match="incorrecta"):
        cifrado.descifrar_datos(blob, "otra-contraseña")


@pytest.mark.parametrize("posicion", [5, 30, -10])  # sal, token, firma HMAC
def test_detecta_manipulacion(posicion):
    blob = bytearray(cifrado.cifrar_datos(b"secreto", CONTRASENA))
    blob[posicion] ^= 0x01
    with pytest.raises(ErrorCifrado):
        cifrado.descifrar_datos(bytes(blob), CONTRASENA)


@pytest.mark.parametrize("blob", [b"", b"basura", cifrado.MAGIA + b"corto"])
def test_formato_desconocido(blob):
    with pytest.raises(ErrorCifrado, match="formato"):
        cifrado.descifrar_datos(blob, CONTRASENA)


def test_contrasena_corta_rechazada(tmp_path):
    archivo = tmp_path / "a.txt"
    archivo.write_text("hola")
    with pytest.raises(ErrorCifrado, match="al menos"):
        cifrado.cifrar_archivo(archivo, "corta")


def test_archivos_ida_y_vuelta(tmp_path):
    original = tmp_path / "foto.jpg"
    original.write_bytes(b"\xff\xd8 datos de imagen")
    cifrado_ = cifrado.cifrar_archivo(original, CONTRASENA, borrar_original=True)
    assert cifrado_.name == "foto.jpg.cifrado"
    assert not original.exists()

    descifrado = cifrado.descifrar_archivo(cifrado_, CONTRASENA)
    assert descifrado == original
    assert descifrado.read_bytes() == b"\xff\xd8 datos de imagen"


def test_no_sobrescribe_si_el_usuario_dice_no(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("nuevo")
    destino = tmp_path / "a.txt.cifrado"
    destino.write_text("no tocar")
    with pytest.raises(ErrorCifrado, match="Cancelado"):
        cifrado.cifrar_archivo(original, CONTRASENA, confirmar=lambda _: False)
    assert destino.read_text() == "no tocar"


def test_forzar_sobrescribe(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("nuevo")
    (tmp_path / "a.txt.cifrado").write_text("viejo")
    destino = cifrado.cifrar_archivo(original, CONTRASENA, forzar=True)
    assert cifrado.descifrar_datos(destino.read_bytes(), CONTRASENA) == b"nuevo"


def test_contrasena_mala_no_escribe_nada(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("hola")
    cifrado_ = cifrado.cifrar_archivo(original, CONTRASENA, borrar_original=True)
    with pytest.raises(ErrorCifrado):
        cifrado.descifrar_archivo(cifrado_, "otra-contraseña")
    assert not original.exists()


def test_linea_de_comandos(tmp_path, monkeypatch, capsys):
    original = tmp_path / "nota.txt"
    original.write_text("hola")
    monkeypatch.setattr(cifrado.getpass, "getpass", lambda _: CONTRASENA)

    assert cifrado.main(["cifrar", str(original), "--borrar-original"]) == 0
    assert cifrado.main(["descifrar", str(original) + ".cifrado"]) == 0
    assert original.read_text() == "hola"

    monkeypatch.setattr(cifrado.getpass, "getpass", lambda _: "otra-contraseña")
    assert cifrado.main(["descifrar", str(original) + ".cifrado", "--forzar"]) == 1
    assert "incorrecta" in capsys.readouterr().err
