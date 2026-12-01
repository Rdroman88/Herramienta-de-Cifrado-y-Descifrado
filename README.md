# ProyectoCifrado

Herramienta de línea de comandos en Python para **cifrar y descifrar archivos con una contraseña**.

La clave no se guarda en ningún sitio: se calcula a partir de tu contraseña cada vez que la usas.

## Uso

```bash
pip install -r requirements.txt

python cifrado.py cifrar foto.jpg                     # crea foto.jpg.cifrado
python cifrado.py cifrar foto.jpg --borrar-original   # y borra el original
python cifrado.py descifrar foto.jpg.cifrado          # recupera foto.jpg
python cifrado.py                                     # menú interactivo
```

La contraseña se pide sin mostrarse en pantalla y, al cifrar, se pide dos veces para evitar errores de escritura.

## Cómo funciona

```
contraseña ──┐
             ├─► scrypt ──► clave de 256 bits ──► Fernet ──► archivo cifrado
sal aleatoria┘    (N=2^15, r=8, p=1)          (AES-128-CBC + HMAC-SHA256)
```

Formato del archivo `.cifrado`:

| Bytes | Contenido |
|-------|-----------|
| 0–3   | `PCF1`, identificador del formato |
| 4–19  | sal aleatoria (16 bytes) |
| 20–   | token Fernet: versión, fecha, IV, texto cifrado y firma HMAC |

## Decisiones de seguridad

- **Derivación de clave con scrypt.** Cada intento de contraseña cuesta unos 32 MiB de memoria. Eso hace que un ataque de fuerza bruta con GPU salga caro, cosa que no pasa con un simple SHA-256.
- **Sal aleatoria por archivo.** Dos archivos cifrados con la misma contraseña usan claves distintas, así que las tablas precalculadas (rainbow tables) no sirven.
- **Cifrado autenticado.** Fernet firma el resultado con HMAC. Si alguien cambia un solo byte del archivo, el descifrado falla en vez de devolver datos corruptos.
- **Mensaje de error único.** Una contraseña incorrecta y un archivo manipulado dan el mismo error, para no darle pistas a un atacante.
- **Escritura atómica.** Se escribe en un archivo temporal y después se renombra, así que nunca queda un archivo a medias. Con una contraseña incorrecta no se escribe nada.
- **No sobrescribe sin preguntar**, salvo que uses `--forzar`.

## Limitaciones conocidas

- **La seguridad depende de tu contraseña.** Se exigen al menos 8 caracteres, pero lo recomendable es una frase larga.
- **Borrar no es borrado seguro.** `--borrar-original` elimina el archivo, pero en discos SSD y en sistemas de archivos modernos los datos pueden seguir siendo recuperables.
- **El nombre y el tamaño del archivo no se ocultan.**
- **El archivo se carga entero en memoria**, así que no conviene usarlo con archivos de varios GB.

## Desarrollo

```bash
pip install -r requirements-dev.txt
pytest -v                          # tests
bandit cifrado.py                  # análisis estático de seguridad
pip-audit -r requirements.txt      # vulnerabilidades en dependencias
```

GitHub Actions ejecuta los tres pasos en cada `push`, con Python 3.11, 3.12 y 3.13.

## Licencia

MIT
