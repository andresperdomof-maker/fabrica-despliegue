#!/usr/bin/env python3
"""Despliegue de la Fábrica desde GitHub Actions (pedido docs/fabrica/pedidos/2026-12-12-consentimiento-por-correo.md,
«Despliegue por GitHub Actions»; diseño (c) de `seguridad`). Solo biblioteca estándar.

Vive en la receta PÚBLICA (repo `fabrica-despliegue`, carpeta despliegue/), junto con el workflow, sql_seguro.py y
revisadas.json. La copia maestra está en el repo privado, en despliegue-publico/, y Betty la sube desde un commit fijo
con veredicto de seguridad. Regla (seguridad, 2026-12-13): lo que se ejecuta o decide con llaves no sale de archivos
que escribe la sesión; por eso este archivo nunca importa nada del repo de código: lo lee como datos (--raiz).

Comandos (con --raiz <checkout del repo de código> los que leen el código):
  aprobacion    (sin tokens) el commit que el dueño aprobó en el chat («DESPLEGAR <commit>»), leído de
                config/aprobaciones_despliegue.json de origin/main y comprobado con las reglas de esta receta (sello,
                mensaje exacto, 24 h como máximo, commit en main). Sin aprobación vigente no se despliega nada.
  plan          (sin tokens) valida config/despliegue.json, el árbol (enlaces simbólicos, config.toml, import maps y
                package.json fuera de lo fijado), la huella de cada migración contra revisadas.json y el código que
                toca datos de pacientes (funciones con su verificar_jwt, _shared y el sitio relevo/) contra
                «codigo_sensible»; escribe el resumen de lo que se hace.
  bloqueo       (primer paso con llaves) los dos sitios de Netlify tienen la publicación automática bloqueada («Lock
                publishing»); si no, nada sigue: la regla de publicación no puede quedar en manos del proveedor ni del
                repo de código.
  migraciones   aplica, por la API de gestión de Supabase, las migraciones de revisadas.json que faltan en el historial
                del proyecto (por nombre). Nunca SQL libre: solo archivos de supabase/migrations/ con el sha256 anotado
                y que pasan las reglas de sql_seguro.py. Las que no están revisadas (hoy 0018) no se aplican.
  secretos      CONSENTIMIENTO_RELEVO (nace aquí, en Supabase y en el sitio del relevo a la vez),
                CONSENTIMIENTO_FUNCION_URL (en el sitio del relevo), CONSENTIMIENTO_ADMIN_<CLIENTE> (el secreto
                CONSENTIMIENTO_ADMIN del entorno, escrito siempre en todos los clientes activos) y
                CONSENTIMIENTO_WEB_CLIENTES (de config/despliegue.json). RELEVO no se rota salvo --rotar relevo. Los
                valores se enmascaran (::add-mask::) y nunca se imprimen.
  funciones     supabase functions deploy de cada función de config/despliegue.json, con el verificar_jwt FIJADO en
                la receta (codigo_sensible), no el del repo de código.
  relevo        publica el sitio aparte del relevo (carpeta relevo/, fijada entera por huella) subiendo sus archivos por
                la API de Netlify (sin git, sin build); espera «ready» y lo publica con restore + lock.
  app-cambio    ¿la app del tablero cambió desde el commit que Netlify tiene publicado? (decide si se publica).
  aprobacion-whatsapp  (trabajo desplegar-app) el «DESPLEGAR <commit completo>» del dueño por WhatsApp oficial: vuelve a
                verificar la firma de Meta con su propio secreto y su propio número autorizado. Modo fijo en la
                receta (activo): sin él no se publica la app; ninguna variable lo apaga.
  app           dispara el build hook de Netlify, espera «ready», exige commit_ref == SHA_APROBADO y solo entonces
                publica con POST /sites/{sitio}/deploys/{id}/restore (y vuelve a bloquear).
  url-relevo    dirección pública del relevo (para las comprobaciones con curl).

Variables: SUPABASE_PROJECT_REF, SUPABASE_ACCESS_TOKEN, NETLIFY_SITE_ID (app del tablero), NETLIFY_RELEVO_SITE_ID
(relevo), NETLIFY_AUTH_TOKEN, NETLIFY_BUILD_HOOK, CONSENTIMIENTO_ADMIN, SHA_APROBADO, RELEVO_NUEVO. GITHUB_OUTPUT y
GITHUB_STEP_SUMMARY los pone GitHub. Salida: 0 bien, 1 falla.
"""
import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

RECETA = Path(__file__).resolve().parent
REVISADAS = RECETA / "revisadas.json"
sys.path.insert(0, str(RECETA))  # con -I la carpeta del script no está en sys.path; solo se agrega la de la receta
import sql_seguro  # noqa: E402  copia de la receta, nunca la del repo de código
API_SUPABASE = "https://api.supabase.com/v1"
API_NETLIFY = "https://api.netlify.com/api/v1"
RE_REF = re.compile(r"^[a-z]{20}$")
RE_SITIO = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
RE_HOOK = re.compile(r"^https://api\.netlify\.com/build_hooks/[A-Za-z0-9]{12,64}$")
RE_SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
RE_FUNCION = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
RE_PLANTILLA = re.compile(r"^[a-z0-9-]{1,40}$")
RE_MIGRACION = re.compile(r"^supabase/migrations/(\d{4}[a-z]?_[a-z0-9_]{1,80})\.sql$")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")
RE_URL_APP = re.compile(r"^https://[a-z0-9.-]{3,253}$")
RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_TOML_PELIGRO = re.compile(r"\b(static_files|import_map|entrypoint)\b")
RE_DEPLOY = re.compile(r"^[0-9a-f]{24}$")
RE_FUNCION_RELEVO = re.compile(r"^[a-z0-9-]{1,40}\.js$")
# Archivos que la CLI de Supabase (o npm) puede tomar como mapa de importaciones o configuración de paquetes aunque
# estén fuera de la carpeta de la función: bajo supabase/ solo valen dentro de una carpeta fijada en codigo_sensible.
PROHIBIDOS_ARBOL = ("import_map.json", "deno.json", "deno.jsonc", "package.json", ".npmrc")
SITIO_RELEVO = "relevo"
RELEVO = "CONSENTIMIENTO_RELEVO"
FUNCION_URL = "CONSENTIMIENTO_FUNCION_URL"
CLIENTES = "CONSENTIMIENTO_WEB_CLIENTES"
ROTAR = ("ninguno", "relevo")
LLAVE_MIN = 32
ESTADOS_LISTO, ESTADOS_MAL = {"ready"}, {"error", "rejected", "skipped", "cancelled", "canceled"}


class Fallo(Exception):
    """Algo que detiene el despliegue; el mensaje nunca trae un secreto."""


def nombre_variable(prefijo, slug):
    """Igual que nombreVariable de supabase/functions/_shared/entrevista/evidencia.ts."""
    if not RE_SLUG.match(slug):
        raise Fallo("cliente sin slug válido")
    return f"{prefijo}_{slug.upper().replace('-', '_')}"


def en_actions(env):
    return env.get("GITHUB_ACTIONS") == "true"


def enmascarar(valor, env, salida):
    """Pide a GitHub que tape el valor en todo el registro. Solo dentro de Actions (fuera, imprimirlo lo mostraría)."""
    if en_actions(env) and valor:
        salida.write(f"::add-mask::{valor}\n")
        salida.flush()


def escribir_github(env, clave, nombre, valor):
    ruta = env.get(clave)
    if ruta:
        with open(ruta, "a", encoding="utf-8") as f:
            f.write(f"{nombre}={valor}\n" if nombre else valor)


def requerido(env, nombre, regla=None, minimo=1):
    valor = env.get(nombre) or ""
    if len(valor.encode("utf-8")) < minimo or (regla and not regla.match(valor)):
        raise Fallo(f"falta {nombre} o no tiene la forma esperada")
    return valor


# ------------------------------------------------------------------ configuración
def leer_config(raiz):
    """config/despliegue.json validado contra lo que hay en el repo. Lanza Fallo si algo no cuadra."""
    raiz = Path(raiz)
    try:
        c = json.loads((raiz / "config" / "despliegue.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Fallo("config/despliegue.json no existe o no es JSON") from None
    funciones, clientes = c.get("funciones"), c.get("consentimiento_web")
    if not isinstance(funciones, dict) or not isinstance(clientes, dict) or len(clientes) > 200:
        raise Fallo("config/despliegue.json necesita «funciones» y «consentimiento_web» (máx. 200 clientes)")
    for n, f in funciones.items():
        if not RE_FUNCION.match(n) or not isinstance(f, dict) or set(f) != {"verificar_jwt"} \
                or not isinstance(f["verificar_jwt"], bool):
            raise Fallo(f"función mal escrita en config/despliegue.json: {n[:40]!r}")
        if not (raiz / "supabase" / "functions" / n / "index.ts").is_file():
            raise Fallo(f"la función {n} no existe en supabase/functions/")
    plantillas = raiz / "supabase" / "functions" / "_shared" / "consentimiento" / "plantillas"
    for slug, v in clientes.items():
        if not RE_SLUG.match(slug) or not isinstance(v, dict) or set(v) != {"modo", "plantillas"} \
                or v["modo"] not in ("activo", "apagado") or not isinstance(v["plantillas"], list):
            raise Fallo("un cliente de consentimiento_web está mal escrito (slug, modo activo|apagado, plantillas)")
        for p in v["plantillas"]:
            if not isinstance(p, str) or not RE_PLANTILLA.match(p) or not (plantillas / f"{p}.json").is_file():
                raise Fallo("una plantilla de consentimiento_web no existe en _shared/consentimiento/plantillas/")
    return c


def tapar_clientes(config, env, salida):
    """Los slugs de clientes no salen en el registro (en un repo público se ve; quién es cliente es reservado)."""
    for slug in config["consentimiento_web"]:
        enmascarar(slug, env, salida)


# ------------------------------------------------------------------ HTTP
def abridor():
    return urllib.request.build_opener().open


def pedir(abrir, metodo, url, token=None, cuerpo=None, crudo=None, tipo="application/json"):
    """(estado, JSON o None). Nunca devuelve ni imprime el cuerpo de un error: puede repetir lo que se mandó."""
    datos = crudo if crudo is not None else (json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None)
    cab = {"Accept": "application/json", "User-Agent": "fabrica-despliegue"}
    if datos is not None:
        cab["Content-Type"] = tipo
    if token:
        cab["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=datos, method=metodo, headers=cab)
    try:
        with abrir(req, timeout=60) as r:
            texto = r.read(5_000_000)
            try:
                return r.status, (json.loads(texto) if texto.strip() else None)
            except ValueError:
                return r.status, None
    except urllib.error.HTTPError as e:
        return e.code, None
    except urllib.error.URLError as e:
        raise Fallo(f"sin conexión con {urllib.parse.urlsplit(url).hostname}: {type(e.reason).__name__}") from None


def _ok(estado, que):
    if estado == 401 or estado == 403:
        raise Fallo(f"{que}: el token no sirve o no tiene permiso (HTTP {estado})")
    if not 200 <= estado < 300:
        raise Fallo(f"{que}: HTTP {estado}")


# ------------------------------------------------------------------ árbol y huellas (sin tokens)
def revisar_arbol(raiz, revisadas=REVISADAS):
    """Lo que la CLI de Supabase (o npm) leería del repo y podría sacar código de otra parte. Cualquiera detiene todo:
    - enlaces simbólicos bajo supabase/;
    - supabase/config.toml con static_files, import_map o entrypoint;
    - import_map.json, deno.json, deno.jsonc, package.json o .npmrc bajo supabase/ fuera de una carpeta fijada en
      codigo_sensible (la CLI puede tomar un mapa de respaldo fuera de la carpeta de la función), o en la raíz del repo."""
    raiz = Path(raiz)
    base = raiz / "supabase"
    if base.is_symlink():
        raise Fallo("supabase/ es un enlace simbólico")
    fijadas = [r for r in leer_sensible(revisadas) if r.startswith("supabase/")]
    for carpeta, dirs, archivos in os.walk(base, followlinks=False):
        for n in dirs + archivos:
            p = Path(carpeta) / n
            if p.is_symlink():
                raise Fallo("hay un enlace simbólico bajo supabase/: no se despliega nada")
            if n in PROHIBIDOS_ARBOL:
                rel = p.relative_to(raiz).as_posix()
                if not any(rel.startswith(f + "/") for f in fijadas):
                    raise Fallo(f"{rel[:80]} fuera del código fijado: la CLI podría tomarlo como mapa de importaciones; "
                                "no se despliega nada")
    for n in PROHIBIDOS_ARBOL:
        if (raiz / n).exists() or (raiz / n).is_symlink():
            raise Fallo(f"{n} en la raíz del repo de código: no se despliega nada")
    toml = base / "config.toml"
    if toml.exists():
        m = RE_TOML_PELIGRO.search(toml.read_text(encoding="utf-8", errors="replace"))
        if m:
            raise Fallo(f"supabase/config.toml trae {m.group(1)}: no se despliega nada")


def leer_revisadas(ruta=REVISADAS):
    """revisadas.json de la receta: {ruta relativa: sha256}. Nunca la lista del repo de código."""
    try:
        lista = json.loads(Path(ruta).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Fallo("despliegue/revisadas.json no existe o no es JSON") from None
    if not isinstance(lista, dict):
        raise Fallo("despliegue/revisadas.json debe ser un objeto")
    salida = {}
    for rel, datos in lista.items():
        if rel.startswith("_") or rel == "codigo_sensible":
            continue
        sha = datos.get("sha256", "") if isinstance(datos, dict) else ""
        if not RE_MIGRACION.match(rel) or not RE_SHA.match(sha):
            raise Fallo(f"entrada mal escrita en despliegue/revisadas.json: {rel[:60]!r}")
        salida[rel] = sha
    return salida


def huellas(raiz, revisadas=REVISADAS):
    """Las migraciones del repo en orden, comparadas con revisadas.json. Devuelve (revisadas [(nombre, sha, SQL)],
    sin visto bueno [(nombre, sha)]). Una revisada que falta, cambió (otro sha256) o no pasa sql_seguro detiene todo."""
    raiz = Path(raiz)
    lista = leer_revisadas(revisadas)
    carpeta = raiz / "supabase" / "migrations"
    buenas, sin_visto, vistas = [], [], set()
    for ruta in sorted(carpeta.glob("*.sql")):
        rel = f"supabase/migrations/{ruta.name}"
        m = RE_MIGRACION.match(rel)
        if ruta.is_symlink() or not ruta.is_file() or not m:
            raise Fallo(f"migración con nombre o tipo inesperado: {ruta.name[:60]!r}")
        datos = ruta.read_bytes()
        sha = hashlib.sha256(datos).hexdigest()
        if rel not in lista:
            sin_visto.append((m.group(1), sha))
            continue
        vistas.add(rel)
        if sha != lista[rel]:
            raise Fallo(f"{rel} cambió después del visto bueno (sha256 distinto): no se aplica nada")
        try:
            sql = datos.decode("utf-8")
        except UnicodeDecodeError:
            raise Fallo(f"{rel} no es UTF-8") from None
        motivo = sql_seguro.motivo(sql, migracion=True)
        if motivo:
            raise Fallo(f"{rel}: sql_seguro: {motivo}")
        buenas.append((m.group(1), sha, sql))
    faltan = sorted(set(lista) - vistas)
    if faltan:
        raise Fallo(f"{faltan[0]} está en revisadas.json pero no en el repo de código")
    return buenas, sin_visto


# ------------------------------------------------------------------ plan (sin tokens)
def plan(raiz, env=None, salida=sys.stdout, app="no", revisadas=REVISADAS):
    env = os.environ if env is None else env
    config = leer_config(raiz)
    tapar_clientes(config, env, salida)
    revisar_arbol(raiz, revisadas)
    sensible = revisar_sensible(raiz, config, revisadas)
    buenas, sin_visto = huellas(raiz, revisadas)
    # Las anteriores a la primera revisada se aplicaron a mano antes de que existiera la lista: no se tocan.
    primera = min((n for n, _, _ in buenas), default="")
    anteriores = [x for x in sin_visto if primera and x[0] < primera]
    sin_visto = [x for x in sin_visto if x not in anteriores]
    activa = any(v["modo"] == "activo" for v in config["consentimiento_web"].values())
    jwt = jwt_fijado(revisadas)
    lista = lambda xs: ", ".join(f"`{n}` ({s[:12]})" for n, s, *_ in xs) or "ninguna"
    lineas = ["## Qué se va a desplegar", "",
              "Al aprobar, la Action hace esto (y nada más):", "",
              "- **Migraciones revisadas** (nombre y primeros 12 del sha256; se aplican solo las que falten en "
              "Supabase, en este orden): " + lista(buenas),
              "- **Migraciones sin visto bueno** (no se aplican): " + lista(sin_visto),
              f"- Anteriores a la lista de revisadas (aplicadas a mano antes; no se tocan): {len(anteriores)}",
              "- **Funciones** (verificar_jwt fijado en la receta): "
              + ", ".join(f"{n} ({'con' if jwt[n] else 'sin'} JWT)" for n in sorted(config["funciones"])),
              "- **Código que toca datos de pacientes**: igual al revisado por seguridad (huella en la receta): "
              + ", ".join(f"`{r}` ({h[:12]})" for r, h in sorted(sensible.items())),
              "- **Página de consentimiento**: " + ("activa" if activa else "apagada")
              + "; claves que falten se crean dentro de la Action (el relevo no se rota sin pedirlo)",
              "- **Relevo** (sitio aparte de Netlify, carpeta `relevo/` fijada entera): se publica solo si su huella "
              "no es la publicada o si su clave es nueva",
              "- **App del tablero en Netlify**: " + ("se publica porque se marcó desplegar_app (gasta créditos de "
                                                     "Netlify)" if app == "si"
                                                     else "no se toca: solo se publica si se marcó desplegar_app")
              + "; publicación automática bloqueada, la receta publica por API tras comprobar el commit aprobado",
              "- **Al final**: tres comprobaciones con curl (404, 401 y 404 «no es válido»)", ""]
    texto = "\n".join(lineas)
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, texto + "\n")
    salida.write(texto + "\n")
    return buenas, sin_visto


# ------------------------------------------------------------------ migraciones
def aplicadas(abrir, ref, token):
    estado, datos = pedir(abrir, "GET", f"{API_SUPABASE}/projects/{ref}/database/migrations", token)
    _ok(estado, "historial de migraciones de Supabase")
    if not isinstance(datos, list):
        raise Fallo("historial de migraciones de Supabase: respuesta inesperada")
    return {str(m.get("name", "")) for m in datos if isinstance(m, dict)}


PAUSA_MIGRACIONES = 2.0  # segundos entre dos migraciones (ver la nota en migraciones)


def migraciones(raiz, env=None, abrir=None, salida=sys.stdout, revisadas=REVISADAS, esperar=time.sleep):
    """Aplica las revisadas que faltan. Repite aquí, con la receta, todo lo que el plan ya miró.

    Supabase numera cada migración con la hora en segundos (YYYYMMDDHHMISS). Dos migraciones en el mismo segundo
    chocan («duplicate key … schema_migrations_pkey») y la segunda se rechaza con HTTP 400 y se deshace entera
    (corrida del 2026-12-14: 0019 y 0020 en el mismo segundo). Por eso se espera PAUSA_MIGRACIONES entre una y otra."""
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    ref = requerido(env, "SUPABASE_PROJECT_REF", RE_REF)
    token = requerido(env, "SUPABASE_ACCESS_TOKEN")
    buenas, _ = huellas(raiz, revisadas)
    ya = aplicadas(abrir, ref, token)
    hechas = []
    for nombre, _, sql in buenas:
        if nombre in ya:
            continue
        if hechas:
            esperar(PAUSA_MIGRACIONES)
        estado, _ = pedir(abrir, "POST", f"{API_SUPABASE}/projects/{ref}/database/migrations", token,
                          {"name": nombre, "query": sql})
        _ok(estado, f"aplicar {nombre}")
        hechas.append(nombre)
        salida.write(f"Aplicada {nombre}\n")
    if not hechas:
        salida.write("Migraciones: no falta ninguna revisada.\n")
    escribir_github(env, "GITHUB_STEP_SUMMARY", None,
                    "- Migraciones aplicadas: " + (", ".join(hechas) or "ninguna (ya estaban)") + "\n")
    return hechas


# ------------------------------------------------------------------ secretos
def _sitio(abrir, sitio, token):
    estado, datos = pedir(abrir, "GET", f"{API_NETLIFY}/sites/{sitio}", token)
    _ok(estado, "sitio de Netlify")
    cuenta = (datos or {}).get("account_id") or (datos or {}).get("account_slug")
    if not isinstance(cuenta, str) or not re.match(r"^[A-Za-z0-9_-]{1,64}$", cuenta):
        raise Fallo("sitio de Netlify: no trae la cuenta")
    return cuenta, datos


def _netlify_tiene(abrir, cuenta, sitio, token, clave=RELEVO):
    """(existe, tiene valor de producción, valor si Netlify lo muestra: las secretas no se leen)."""
    q = urllib.parse.urlencode({"site_id": sitio})
    estado, datos = pedir(abrir, "GET", f"{API_NETLIFY}/accounts/{cuenta}/env/{clave}?{q}", token)
    if estado == 404:
        return False, False, None
    _ok(estado, "variable de Netlify")
    prod = [v for v in (datos or {}).get("values", []) if isinstance(v, dict) and v.get("context") in ("production", "all")]
    return True, bool(prod), (prod[0].get("value") if prod else None)


def _netlify_poner(abrir, cuenta, sitio, token, valor, existe, clave=RELEVO, secreta=True, sin_build=False):
    """Variable de servidor, solo producción, en el sitio del relevo. Primero con scopes ["functions"] (solo funciones);
    si es secreta, primero con is_secret y, si el plan no lo permite (422/400), la misma sin is_secret.

    Plan gratis de Netlify (corrida del 2026-12-14): los scopes son de Pro en adelante y la API responde 403. Solo
    entonces, y solo si `sin_build` (el sitio del relevo se acaba de leer sin git y nunca construye: lo sube esta receta
    por la API), se escribe sin scopes. Sin build no hay dónde quede visible; la receta ya exige en «bloqueo» que el
    sitio no tenga git. Si no se cumple, Fallo: nunca se amplía el alcance en un sitio que construye.
    Devuelve (quedó secreta, quedó solo para funciones). Nunca NEXT_PUBLIC_."""
    q = urllib.parse.urlencode({"site_id": sitio})
    valores = [{"context": "production", "value": valor}]

    def poner(cuerpo):
        if existe:
            return pedir(abrir, "PUT", f"{API_NETLIFY}/accounts/{cuenta}/env/{clave}?{q}", token, cuerpo)[0]
        return pedir(abrir, "POST", f"{API_NETLIFY}/accounts/{cuenta}/env?{q}", token, [cuerpo])[0]

    def intentar(con_scopes):
        base = {"key": clave, "values": valores}
        if con_scopes:
            base["scopes"] = ["functions"]
        if secreta:
            estado = poner(dict(base, is_secret=True))
            if estado not in (400, 422):
                return estado, True
        return poner(base), False

    estado, quedo_secreta = intentar(True)
    solo_funciones = True
    if estado == 403 and sin_build:
        estado, quedo_secreta = intentar(False)
        solo_funciones = False
    _ok(estado, f"{clave} en Netlify")
    return quedo_secreta, solo_funciones


def _sin_build(datos):
    """El sitio no está conectado a git ni tiene orden de build: solo lo publica esta receta por la API."""
    ajustes = (datos or {}).get("build_settings") or {}
    return not ajustes.get("repo_url") and not ajustes.get("cmd")


def secretos(raiz, env=None, abrir=None, salida=sys.stdout, rotar="ninguno", generar=None):
    env = os.environ if env is None else env
    if not en_actions(env):
        raise Fallo("«secretos» solo corre dentro de GitHub Actions (enmascara con ::add-mask::)")
    if rotar not in ROTAR:
        raise Fallo("--rotar debe ser ninguno o relevo")
    abrir = abrir or abridor()
    generar = generar or (lambda: secrets.token_hex(32))  # 256 bits, CSPRNG del sistema (como openssl rand -hex 32)
    config = leer_config(raiz)
    tapar_clientes(config, env, salida)
    ref = requerido(env, "SUPABASE_PROJECT_REF", RE_REF)
    sb_token = requerido(env, "SUPABASE_ACCESS_TOKEN")
    sitio = requerido(env, "NETLIFY_RELEVO_SITE_ID", RE_SITIO)  # las claves del relevo van a SU sitio, no a la app
    nl_token = requerido(env, "NETLIFY_AUTH_TOKEN")
    admin = env.get("CONSENTIMIENTO_ADMIN") or ""
    enmascarar(admin, env, salida)

    estado, datos = pedir(abrir, "GET", f"{API_SUPABASE}/projects/{ref}/secrets", sb_token)
    _ok(estado, "secretos de Supabase")
    nombres = {str(s.get("name", "")) for s in (datos or []) if isinstance(s, dict)}
    activos = [s for s, v in config["consentimiento_web"].items() if v["modo"] == "activo"]
    for slug in activos:
        if nombre_variable("EVIDENCIA", slug) not in nombres:
            raise Fallo("a un cliente activo le falta su llave EVIDENCIA_<CLIENTE> en Supabase (la crea una persona: "
                        "la sesión también la usa)")

    lote = [{"name": CLIENTES, "value": json.dumps(config["consentimiento_web"], sort_keys=True,
                                                    separators=(",", ":"))}]
    # La llave ADMIN del entorno se escribe siempre en todos los clientes activos: la verdad es el secreto del entorno
    # `produccion` (seguridad, 2026-12-13); así una llave vieja o puesta por otro camino no sobrevive a un despliegue.
    if activos and len(admin.encode("utf-8")) < LLAVE_MIN:
        raise Fallo(f"falta el secreto CONSENTIMIENTO_ADMIN del entorno (≥ {LLAVE_MIN} bytes) para la llave de "
                    "administración de los clientes activos")
    for slug in activos:
        lote.append({"name": nombre_variable("CONSENTIMIENTO_ADMIN", slug), "value": admin})

    cuenta, sitio_datos = _sitio(abrir, sitio, nl_token)
    sin_build = _sin_build(sitio_datos)
    clave_netlify, en_netlify, _ = _netlify_tiene(abrir, cuenta, sitio, nl_token)
    relevo_nuevo = rotar == "relevo" or RELEVO not in nombres or not en_netlify
    relevo = ""
    if relevo_nuevo:
        relevo = generar()
        enmascarar(relevo, env, salida)
        if len(relevo) < 2 * LLAVE_MIN:
            raise Fallo("la clave generada es corta")
        lote.append({"name": RELEVO, "value": relevo})
    # Dirección de la función para el relevo: sale del ref del proyecto (variable de esta receta), no del repo.
    url_funcion = f"https://{ref}.supabase.co/functions/v1/consentimiento-web"
    existe_url, _, url_actual = _netlify_tiene(abrir, cuenta, sitio, nl_token, FUNCION_URL)
    url_nueva = url_actual != url_funcion

    estado, _ = pedir(abrir, "POST", f"{API_SUPABASE}/projects/{ref}/secrets", sb_token, lote)
    _ok(estado, "guardar secretos en Supabase")
    secreta, alcances = None, []
    if relevo_nuevo:
        secreta, solo = _netlify_poner(abrir, cuenta, sitio, nl_token, relevo, clave_netlify, sin_build=sin_build)
        alcances.append(solo)
    if url_nueva:
        alcances.append(_netlify_poner(abrir, cuenta, sitio, nl_token, url_funcion, existe_url, FUNCION_URL,
                                       secreta=False, sin_build=sin_build)[1])
    texto = (f"- Secretos: {CLIENTES} al día; llave de administración escrita en {len(activos)} cliente(s) activo(s); "
             f"{RELEVO}: {'nueva (Supabase y sitio del relevo)' if relevo_nuevo else 'ya estaba, sin cambios'}; "
             f"{FUNCION_URL}: {'escrita' if url_nueva else 'sin cambios'}\n")
    if secreta is False:
        texto += (f"- Ojo: en Netlify {RELEVO} quedó sin is_secret (el plan de Netlify no lo permite); sigue solo "
                  "para funciones y solo producción\n")
    if not all(alcances):
        texto += ("- Ojo: el plan de Netlify no permite limitar variables a «solo funciones» (scopes): en el sitio del "
                  "relevo quedaron sin scopes. Se acepta porque ese sitio no tiene git ni build (comprobado en esta "
                  "corrida); si algún día se conecta a git, la receta se detiene en «bloqueo»\n")
    salida.write(texto)
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, texto)
    # El relevo toma sus variables al publicarse: si cambió alguna, hay que volver a publicarlo.
    relevo_nuevo = relevo_nuevo or url_nueva
    escribir_github(env, "GITHUB_OUTPUT", "relevo_nuevo", "true" if relevo_nuevo else "false")
    return relevo_nuevo


# ------------------------------------------------------------------ funciones
def funciones(raiz, env=None, ejecutar=None, salida=sys.stdout, revisadas=REVISADAS):
    env = os.environ if env is None else env
    ejecutar = ejecutar or (lambda args: subprocess.run(args, cwd=str(raiz), check=False).returncode)
    ref = requerido(env, "SUPABASE_PROJECT_REF", RE_REF)
    requerido(env, "SUPABASE_ACCESS_TOKEN")  # lo lee la CLI de Supabase del entorno
    config = leer_config(raiz)
    revisar_arbol(raiz, revisadas)
    revisar_sensible(raiz, config, revisadas)
    jwt = jwt_fijado(revisadas)  # el de la receta: el del repo de código solo tiene que coincidir (revisar_sensible)
    for nombre in sorted(config["funciones"]):
        args = ["supabase", "functions", "deploy", nombre, "--project-ref", ref, "--use-api"]
        if not jwt[nombre]:
            args.append("--no-verify-jwt")
        if ejecutar(args) != 0:
            raise Fallo(f"no se pudo desplegar la función {nombre}")
        salida.write(f"Desplegada {nombre}\n")
    escribir_github(env, "GITHUB_STEP_SUMMARY", None,
                    "- Funciones desplegadas: " + ", ".join(sorted(config["funciones"])) + "\n")


# ------------------------------------------------------------------ Netlify: publicación bloqueada, publica la receta
# Seguridad, 2026-12-13: con la publicación automática de Netlify encendida, cualquier build (un push que cumpla una
# regla escrita en el repo, alguien con el hook) se publica solo. Por eso los dos sitios tienen «Lock publishing» y lo
# único que publica es esta receta: espera «ready», comprueba lo que se va a publicar y llama a restore; luego vuelve a
# bloquear (lock) y comprueba que lo publicado es ese despliegue.
def _bloqueado(datos):
    pub = (datos or {}).get("published_deploy")
    return isinstance(pub, dict) and pub.get("locked") is True


def _exigir_bloqueo(datos, que, vacio_vale=False):
    pub = (datos or {}).get("published_deploy")
    if vacio_vale and not pub:
        return
    if not _bloqueado(datos):
        raise Fallo(f"{que}: la publicación automática de Netlify no está bloqueada («Lock publishing»). Nada se "
                    "despliega hasta bloquearla (guía de Betty, sección 7)")


def _publicar(abrir, sitio, token, deploy_id, que):
    """restore (publica ese despliegue), lock (sigue bloqueado) y comprobación de que quedó publicado y bloqueado."""
    if not RE_DEPLOY.match(str(deploy_id)):
        raise Fallo(f"{que}: id de despliegue con forma inesperada")
    estado, _ = pedir(abrir, "POST", f"{API_NETLIFY}/sites/{sitio}/deploys/{deploy_id}/restore", token, {})
    _ok(estado, f"{que}: publicar (restore)")
    estado, _ = pedir(abrir, "POST", f"{API_NETLIFY}/deploys/{deploy_id}/lock", token, {})
    _ok(estado, f"{que}: volver a bloquear (lock)")
    _, datos = _sitio(abrir, sitio, token)
    pub = (datos or {}).get("published_deploy") or {}
    if pub.get("id") != deploy_id or pub.get("locked") is not True:
        raise Fallo(f"{que}: después de publicar, Netlify no muestra ese despliegue publicado y bloqueado: revisa")


def _esperar(abrir, url, token, dormir, reloj, espera, cada, que):
    """GET del despliegue hasta «ready». Fallo si termina mal o no termina a tiempo."""
    inicio = reloj()
    while reloj() - inicio < espera:
        estado, d = pedir(abrir, "GET", url, token)
        _ok(estado, f"{que}: estado del despliegue")
        d = d if isinstance(d, dict) else {}
        if d.get("state") in ESTADOS_LISTO:
            return d
        if d.get("state") in ESTADOS_MAL:
            raise Fallo(f"{que}: Netlify no terminó el despliegue (estado {str(d.get('state'))[:20]})")
        dormir(cada)
    raise Fallo(f"{que}: Netlify no terminó a tiempo")


def bloqueo(env=None, abrir=None, salida=sys.stdout):
    """Primer paso con llaves: los dos sitios con la publicación automática bloqueada. El del relevo puede no tener
    nada publicado todavía (la primera vez lo publica la receta y lo bloquea)."""
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    token = requerido(env, "NETLIFY_AUTH_TOKEN")
    app_sitio = requerido(env, "NETLIFY_SITE_ID", RE_SITIO)
    relevo_sitio = requerido(env, "NETLIFY_RELEVO_SITE_ID", RE_SITIO)
    if app_sitio == relevo_sitio:
        raise Fallo("el relevo debe ser un sitio de Netlify aparte de la app (NETLIFY_RELEVO_SITE_ID = NETLIFY_SITE_ID)")
    cuenta, app_datos = _sitio(abrir, app_sitio, token)
    _exigir_bloqueo(app_datos, "app del tablero")
    if _netlify_tiene(abrir, cuenta, app_sitio, token)[0]:
        raise Fallo("CONSENTIMIENTO_RELEVO sigue en el sitio de la app: bórrala allí y corre con rotar = relevo")
    _, rel_datos = _sitio(abrir, relevo_sitio, token)
    _exigir_bloqueo(rel_datos, "relevo", vacio_vale=True)
    if ((rel_datos or {}).get("build_settings") or {}).get("repo_url"):
        raise Fallo("el sitio del relevo está conectado a git: desconéctalo (lo publica solo la receta)")
    texto = "- Netlify: publicación automática bloqueada en la app y en el relevo (publica solo esta receta)\n"
    salida.write(texto)
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, texto)
    return True


def url_relevo(env=None, abrir=None, salida=sys.stdout):
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    sitio = requerido(env, "NETLIFY_RELEVO_SITE_ID", RE_SITIO)
    _, datos = _sitio(abrir, sitio, requerido(env, "NETLIFY_AUTH_TOKEN"))
    url = str(datos.get("ssl_url") or datos.get("url") or "").rstrip("/")
    if not RE_URL_APP.match(url):
        raise Fallo("Netlify no devolvió una dirección https para el relevo")
    escribir_github(env, "GITHUB_OUTPUT", "url", url)
    salida.write(url + "\n")
    return url


def _segundos(texto):
    """Hora ISO de Netlify en segundos; 0 si no se entiende (no cuenta como despliegue nuevo)."""
    try:
        return datetime.fromisoformat(str(texto).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def app(env=None, abrir=None, salida=sys.stdout, dormir=time.sleep, reloj=time.time, espera=1500, cada=20):
    """App del tablero: build hook (construye la cabeza de main), espera «ready», exige commit_ref == SHA_APROBADO y
    solo entonces publica (restore + lock). Si main avanzó, el build queda sin publicar y falla."""
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    aprobado = requerido(env, "SHA_APROBADO", RE_COMMIT)
    sitio = requerido(env, "NETLIFY_SITE_ID", RE_SITIO)
    token = requerido(env, "NETLIFY_AUTH_TOKEN")
    hook = requerido(env, "NETLIFY_BUILD_HOOK", RE_HOOK)
    enmascarar(hook, env, salida)
    _exigir_bloqueo(_sitio(abrir, sitio, token)[1], "app del tablero")
    corrida = env.get("GITHUB_RUN_ID", "0")
    marca = f"produccion-{corrida if corrida.isdigit() else '0'}-{int(reloj())}"
    inicio = reloj()
    estado, _ = pedir(abrir, "POST", f"{hook}?{urllib.parse.urlencode({'trigger_title': marca})}", crudo=b"{}")
    _ok(estado, "build hook de Netlify")
    d = None
    while d is None and reloj() - inicio < espera:
        dormir(cada)
        estado, datos = pedir(abrir, "GET", f"{API_NETLIFY}/sites/{sitio}/deploys?per_page=10", token)
        _ok(estado, "despliegues de Netlify")
        lista = [x for x in (datos or []) if isinstance(x, dict)]
        d = next((x for x in lista if x.get("title") == marca), None) or next(
            (x for x in lista if x.get("context") == "production" and _segundos(x.get("created_at")) >= inicio - 5), None)
    if d is None or not RE_DEPLOY.match(str(d.get("id"))):
        raise Fallo("Netlify no empezó el despliegue de la app a tiempo (o sin id válido)")
    d = _esperar(abrir, f"{API_NETLIFY}/deploys/{d['id']}", token, dormir, reloj, max(espera - (reloj() - inicio), cada),
                 cada, "app")
    if d.get("commit_ref") != aprobado:
        raise Fallo("Netlify construyó un commit distinto del aprobado (main avanzó o el gancho apunta a otra rama): "
                    "no se publica; vuelve a correr")
    _publicar(abrir, sitio, token, d["id"], "app del tablero")
    salida.write("App publicada en Netlify (commit aprobado).\n")
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, "- App del tablero: publicada (commit aprobado; sigue bloqueada)\n")
    return True


# ------------------------------------------------------------------ relevo (sitio aparte, sin git ni build)
def _zip_funcion(nombre, datos):
    """Zip determinista (misma entrada, mismos bytes, misma huella) con el archivo de la función en la raíz."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo(nombre, date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, datos)
    return b.getvalue()


def archivos_relevo(raiz):
    """({"/ruta": bytes} de relevo/publico, {nombre: zip} de relevo/funciones/*.js). Lo raro detiene todo."""
    base = Path(raiz) / SITIO_RELEVO
    publico, funcs = base / "publico", base / "funciones"
    if not publico.is_dir() or not funcs.is_dir() or publico.is_symlink() or funcs.is_symlink():
        raise Fallo("relevo/ necesita publico/ y funciones/")
    archivos = {}
    for p in sorted(publico.rglob("*")):
        if p.is_symlink():
            raise Fallo("hay un enlace simbólico bajo relevo/")
        if p.is_file():
            rel = p.relative_to(publico).as_posix()
            if not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", rel):
                raise Fallo(f"archivo del relevo con nombre inesperado: {rel[:60]!r}")
            archivos["/" + rel] = p.read_bytes()
    funciones_ = {}
    for p in sorted(funcs.iterdir()):
        if p.is_symlink() or not p.is_file() or not RE_FUNCION_RELEVO.match(p.name):
            raise Fallo(f"en relevo/funciones/ solo van archivos .js sueltos: {p.name[:60]!r}")
        funciones_[p.name[:-3]] = _zip_funcion(p.name, p.read_bytes())
    if not archivos or not funciones_:
        raise Fallo("el relevo no trae archivos o funciones")
    return archivos, funciones_


def relevo(raiz, env=None, abrir=None, salida=sys.stdout, dormir=time.sleep, reloj=time.time, espera=600, cada=10,
           revisadas=REVISADAS):
    """Publica el sitio del relevo desde la carpeta fijada: solo si su huella es la de codigo_sensible y (no es la
    publicada o RELEVO_NUEVO=true). Subida por la API (digest de archivos sha1 y de funciones sha256), espera
    «ready» y publica con restore + lock. Devuelve True si publicó."""
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    sitio = requerido(env, "NETLIFY_RELEVO_SITE_ID", RE_SITIO)
    token = requerido(env, "NETLIFY_AUTH_TOKEN")
    if sitio == env.get("NETLIFY_SITE_ID"):
        raise Fallo("el relevo debe ser un sitio de Netlify aparte de la app")
    huella = huella_arbol(raiz, SITIO_RELEVO)
    if huella is None or leer_sensible(revisadas).get(SITIO_RELEVO) != huella:
        raise Fallo("relevo/ cambió después del visto bueno de seguridad (toca datos de pacientes): falta pegar su "
                    "huella revisada en la receta pública; no se publica")
    marca = f"relevo-{huella[:12]}"
    _, datos = _sitio(abrir, sitio, token)
    _exigir_bloqueo(datos, "relevo", vacio_vale=True)
    publicado = (datos or {}).get("published_deploy") or {}
    if publicado.get("title") == marca and env.get("RELEVO_NUEVO") != "true":
        salida.write("Relevo: sin cambios (ya está publicada la versión revisada).\n")
        escribir_github(env, "GITHUB_STEP_SUMMARY", None, "- Relevo: sin cambios\n")
        return False
    archivos, funciones_ = archivos_relevo(raiz)
    digest = {r: hashlib.sha1(b).hexdigest() for r, b in archivos.items()}
    fdigest = {n: hashlib.sha256(z).hexdigest() for n, z in funciones_.items()}
    estado, d = pedir(abrir, "POST", f"{API_NETLIFY}/sites/{sitio}/deploys?{urllib.parse.urlencode({'title': marca})}",
                      token, {"files": digest, "functions": fdigest})
    _ok(estado, "relevo: crear el despliegue")
    d = d if isinstance(d, dict) else {}
    dep = str(d.get("id", ""))
    if not RE_DEPLOY.match(dep):
        raise Fallo("relevo: Netlify no devolvió un id de despliegue válido")
    pedidos = set(d.get("required") or [])
    for r, b in archivos.items():
        if digest[r] in pedidos:
            estado, _ = pedir(abrir, "PUT", f"{API_NETLIFY}/deploys/{dep}/files{urllib.parse.quote(r)}", token,
                              crudo=b, tipo="application/octet-stream")
            _ok(estado, f"relevo: subir {r[:40]}")
    pedidas = set(d.get("required_functions") or [])
    for n, z in funciones_.items():
        if fdigest[n] in pedidas:
            estado, _ = pedir(abrir, "PUT", f"{API_NETLIFY}/deploys/{dep}/functions/{n}?runtime=js", token,
                              crudo=z, tipo="application/octet-stream")
            _ok(estado, f"relevo: subir la función {n}")
    _esperar(abrir, f"{API_NETLIFY}/deploys/{dep}", token, dormir, reloj, espera, cada, "relevo")
    _publicar(abrir, sitio, token, dep, "relevo")
    salida.write(f"Relevo publicado ({marca}).\n")
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, f"- Relevo: publicada la versión revisada ({huella[:12]})\n")
    return True


# ------------------------------------------------------------------ aprobación del dueño en el chat (sin clic en GitHub)
# El dueño escribe «DESPLEGAR <commit completo, 40 caracteres>» en la conversación con la sesión principal (o da clic
# en la opción «Apruebo · DESPLEGAR <commit completo>» de un formulario: via AskUserQuestion); el gancho del repo de
# código (aprobacion_dueno.py) lo registra en config/aprobaciones_despliegue.json con un sello y lo deja en un commit.
# Esta receta NO confía en el gancho: vuelve a comprobar todo con sus propias reglas (este archivo vive en el repo
# público, fuera del alcance de la sesión). Qué frena y qué no: ver el pedido, «Despliegue sin clic en GitHub».
APROBACIONES = "config/aprobaciones_despliegue.json"
# Solo el commit completo: un prefijo corto (7 caracteres) se fabrica en segundos con otro contenido (seguridad,
# 2026-12-13). La receta exige igualdad exacta, no «empieza por».
RE_DESPLEGAR = re.compile(r"\s*desplegar\s+(?P<sha>[0-9a-f]{40})\s*", re.I)
VIGENCIA = 24 * 3600  # segundos: una aprobación vale como mucho 24 h, diga lo que diga el registro


def sello(reg):
    """El mismo sello que huella_registro del gancho: sha256 del JSON canónico sin el campo «sello»."""
    cuerpo = {k: v for k, v in reg.items() if k != "sello"}
    return hashlib.sha256(json.dumps(cuerpo, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def _git(raiz, *args):
    return subprocess.run(["git", "-C", str(raiz), *args], capture_output=True, text=True, check=False)


def motivo_aprobacion(reg, ahora):
    """None si el registro autoriza su commit ahora (segundos UTC); si no, el motivo (sin datos del registro)."""
    if not isinstance(reg, dict) or reg.get("tipo") != "despliegue":
        return "no es una aprobación de despliegue"
    if reg.get("sello") != sello(reg):
        return "el sello no cuadra (el registro se cambió a mano)"
    sha = str(reg.get("sha", ""))
    if not RE_COMMIT.match(sha):
        return "commit mal escrito"
    fuente = reg.get("fuente") if isinstance(reg.get("fuente"), dict) else {}
    msg = str(fuente.get("mensaje", ""))
    m = RE_DESPLEGAR.fullmatch(msg)
    if (fuente.get("via") not in ("UserPromptSubmit", "AskUserQuestion")
            or fuente.get("sha256") != hashlib.sha256(msg.encode("utf-8")).hexdigest()):
        return "la copia del mensaje del dueño no cuadra"
    if m is None or sha != m.group("sha").lower():
        return "el mensaje del dueño no es «DESPLEGAR <este commit>»"
    try:
        aprobada = datetime.fromisoformat(str(reg["aprobada"])).timestamp()
        vence = datetime.fromisoformat(str(reg["vence"])).timestamp()
    except (KeyError, ValueError):
        return "fechas ilegibles"
    if not (aprobada <= ahora < min(vence, aprobada + VIGENCIA)):
        return "vencida (vale 24 h) o todavía no vigente"
    return None


def aprobacion(raiz, env=None, salida=sys.stdout, ahora=None, pedido=""):
    """El commit que el dueño aprobó en el chat, leído de config/aprobaciones_despliegue.json de origin/main (nunca del
    commit que se va a desplegar ni de la entrada del workflow). Toma la aprobación vigente más reciente; si se pidió
    un commit (`pedido`, corrida manual), tiene que ser ese. El commit tiene que estar en origin/main. Sin aprobación
    vigente no se despliega nada. Escribe sha en GITHUB_OUTPUT."""
    env = os.environ if env is None else env
    ahora = time.time() if ahora is None else ahora
    if pedido and not RE_COMMIT.match(pedido):
        raise Fallo("sha debe ser un commit completo (40 caracteres) o quedar vacío")
    r = _git(raiz, "show", f"origin/main:{APROBACIONES}")
    if r.returncode != 0:
        raise Fallo("no hay aprobaciones de despliegue en main: el dueño escribe «DESPLEGAR <commit>» en el chat")
    try:
        registros = json.loads(r.stdout)
    except ValueError:
        raise Fallo(f"{APROBACIONES} no es JSON") from None
    if not isinstance(registros, list):
        raise Fallo(f"{APROBACIONES} debe ser una lista")
    validas = [x for x in registros if motivo_aprobacion(x, ahora) is None]
    if pedido:
        validas = [x for x in validas if x["sha"] == pedido]
    if not validas:
        raise Fallo("no hay una aprobación vigente del dueño para desplegar" + (" ese commit" if pedido else "")
                    + ": escribe «DESPLEGAR <commit>» en el chat (vale 24 h)")
    elegida = max(validas, key=lambda x: datetime.fromisoformat(str(x["aprobada"])).timestamp())
    sha = elegida["sha"]
    if _git(raiz, "merge-base", "--is-ancestor", sha, "origin/main").returncode != 0:
        raise Fallo("el commit aprobado no está en main del repo de código: no se despliega")
    escribir_github(env, "GITHUB_OUTPUT", "sha", sha)
    escribir_github(env, "GITHUB_STEP_SUMMARY", None,
                    f"Aprobado por el dueño en el chat: `{sha}` (registro del {str(elegida['aprobada'])[:19]}, vale 24 h)\n")
    salida.write(f"Commit aprobado: {sha}\n")
    return sha


# ------------------------------------------------------------------ confirmación del dueño por WhatsApp oficial (app del tablero)
# Pedido docs/fabrica/pedidos/2026-12-13-aprobacion-whatsapp.md. El webhook aprobaciones-whatsapp guarda en
# public.aprobaciones_whatsapp el cuerpo CRUDO del aviso de Meta y su X-Hub-Signature-256. Esta receta no cree en la fila: vuelve a
# verificar la firma con SU copia del secreto de la app de Meta de aprobaciones y lee del cuerpo firmado el número, el
# texto y la hora. El número autorizado también es suyo (secreto del entorno produccion-app). Así, ni quien escriba en
# la tabla (llave de servicio) ni quien cambie los secretos de la función puede fabricar el sí del dueño.
# El modo está FIJO en esta receta: MODO_WHATSAPP = "activo" (seguridad, 2026-12-13). No sale de una variable del
# entorno ni del repo de código: esos datos los puede escribir quien tenga el token de la sesión, y con «apagado» o
# «sombra» la app se publicaría sin la confirmación. Cambiarlo exige un commit en el repo público (receta fijada).
# Variables (solo en el entorno produccion-app): APROBACIONES_LECTOR_URL (conexión del rol aprobaciones_lector: solo SELECT de filas de despliegue),
# META_APP_SECRET_APROBACIONES, APROBADOR_DESPLIEGUE (números, solo dígitos, separados por coma) y
# APROBACIONES_PHONE_NUMBER_ID (el número de aprobaciones).
CONSULTA_WHATSAPP = ("select coalesce(json_agg(json_build_object('wamid', wamid, 'cuerpo', cuerpo, 'firma', firma) "
                     "order by recibido), '[]') from public.aprobaciones_whatsapp where tipo = 'despliegue' "
                     "and recibido > now() - interval '48 hours'")
RE_DIGITOS = re.compile(r"^[0-9]{6,20}$")
RELOJ_ADELANTADO = 300  # s: un mensaje «del futuro» (más de 5 min) no cuenta
MODO_WHATSAPP = "activo"  # fijo: sin la confirmación firmada por Meta, la app del tablero no se despliega


def _aviso_firmado(fila, secreto):
    """Cuerpo crudo del aviso si la firma de Meta es válida; si no, None. Comparación en tiempo constante."""
    if not isinstance(fila, dict):
        return None
    try:
        cuerpo = base64.b64decode(str(fila.get("cuerpo", "")), validate=True)
    except ValueError:  # binascii.Error es un ValueError
        return None
    firma = str(fila.get("firma", ""))
    if not secreto or not firma.startswith("sha256=") or len(cuerpo) > 512 * 1024:
        return None
    esperada = hmac.new(secreto.encode("utf-8"), cuerpo, hashlib.sha256).hexdigest()
    return cuerpo if hmac.compare_digest(esperada, firma[7:]) else None


def _lista(x):
    return x[:50] if isinstance(x, list) else []


def desplegar_firmados(filas, secreto, autorizados, pnid, ahora):
    """[(commit completo, hora del mensaje)] de los «DESPLEGAR <commit>» que el aviso firmado por Meta prueba: texto escrito
    (no reenviado) desde un número autorizado al número de aprobaciones, con la hora de Meta en las últimas 24 h."""
    salida = []
    for fila in filas if isinstance(filas, list) else []:
        cuerpo = _aviso_firmado(fila, secreto)
        if cuerpo is None:
            continue
        try:
            datos = json.loads(cuerpo.decode("utf-8"))
        except ValueError:
            continue
        if not isinstance(datos, dict) or datos.get("object") != "whatsapp_business_account":
            continue
        for ent in _lista(datos.get("entry")):
            for cam in _lista(ent.get("changes")) if isinstance(ent, dict) else []:
                v = cam.get("value") if isinstance(cam, dict) and cam.get("field") == "messages" else None
                meta = v.get("metadata") if isinstance(v, dict) else None
                if not isinstance(meta, dict) or str(meta.get("phone_number_id", "")) != pnid:
                    continue
                for m in _lista(v.get("messages")):
                    if not isinstance(m, dict) or m.get("type") != "text" or str(m.get("from", "")) not in autorizados:
                        continue
                    ctx = m.get("context") if isinstance(m.get("context"), dict) else {}
                    if ctx.get("forwarded") or ctx.get("frequently_forwarded"):
                        continue
                    texto = (m.get("text") or {}).get("body") if isinstance(m.get("text"), dict) else None
                    mt = RE_DESPLEGAR.fullmatch(texto) if isinstance(texto, str) and len(texto) <= 200 else None
                    try:
                        ts = int(m.get("timestamp", 0))
                    except (TypeError, ValueError):
                        continue
                    if mt and ahora - VIGENCIA <= ts <= ahora + RELOJ_ADELANTADO:
                        salida.append((mt.group("sha").lower(), ts))
    return salida


def _consultar_psql(url, env):
    """Filas de despliegue de las últimas 48 h con el rol de solo lectura (psql del runner; consulta fija)."""
    r = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", CONSULTA_WHATSAPP, url],
                       capture_output=True, text=True, timeout=60, check=False,
                       env={"PATH": env.get("PATH", "/usr/bin:/bin"), "PGCONNECT_TIMEOUT": "15", "PGSSLMODE": "require"})
    if r.returncode != 0:
        raise Fallo("no pude leer el registro de aprobaciones por WhatsApp (rol de solo lectura)")
    try:
        return json.loads(r.stdout.strip() or "[]")
    except ValueError:
        raise Fallo("el registro de aprobaciones por WhatsApp no devolvió JSON") from None


def aprobacion_whatsapp(sha, env=None, salida=sys.stdout, ahora=None, consultar=_consultar_psql, modo=None):
    """Sin un DESPLEGAR firmado por Meta para `sha` exacto (del número del dueño, de menos de 24 h) la app no se
    despliega. El modo es MODO_WHATSAPP, fijo en esta receta («activo»): ninguna variable lo apaga ni lo pasa a sombra.
    `modo` solo existe para las pruebas de la receta."""
    env = os.environ if env is None else env
    ahora = time.time() if ahora is None else ahora
    modo = MODO_WHATSAPP if modo is None else modo
    if modo not in ("sombra", "activo"):
        raise Fallo("aprobacion-whatsapp: modo desconocido en la receta")
    if not RE_COMMIT.match(sha or ""):
        raise Fallo("aprobacion-whatsapp: falta el commit aprobado (40 caracteres)")
    autorizados = {n.strip() for n in env.get("APROBADOR_DESPLIEGUE", "").split(",") if RE_DIGITOS.match(n.strip())}
    secreto, pnid, url = (env.get("META_APP_SECRET_APROBACIONES", ""), env.get("APROBACIONES_PHONE_NUMBER_ID", ""),
                          env.get("APROBACIONES_LECTOR_URL", ""))
    try:
        if not (autorizados and secreto and re.fullmatch(r"[0-9]{1,30}", pnid) and url):
            raise Fallo("aprobacion-whatsapp: faltan variables del entorno produccion-app (secreto de Meta, número "
                        "autorizado, número de aprobaciones o conexión de lectura)")
        hallados = [ts for corto, ts in desplegar_firmados(consultar(url, env), secreto, autorizados, pnid, ahora)
                    if sha == corto]
        if not hallados:
            raise Fallo(f"no hay un «DESPLEGAR {sha[:7]}» del dueño por WhatsApp en las últimas 24 h (firmado por Meta)")
    except Fallo as e:
        if modo == "activo":
            raise
        salida.write(f"Aprobación por WhatsApp (sombra, no frena): {e}\n")
        escribir_github(env, "GITHUB_STEP_SUMMARY", None, f"- WhatsApp (sombra): {e}\n")
        return False
    salida.write(f"Aprobación por WhatsApp ({modo}): DESPLEGAR {sha[:7]} firmado por Meta.\n")
    escribir_github(env, "GITHUB_STEP_SUMMARY", None, f"- WhatsApp ({modo}): el dueño confirmó `{sha[:7]}`\n")
    return True


# ------------------------------------------------------------------ código que toca datos de pacientes (huella en la receta)
def huella_arbol(raiz, rel):
    """sha256 de un archivo o de una carpeta (lista ordenada de «ruta\\0sha256» de cada archivo). Un enlace simbólico o
    algo que no sea archivo normal detiene todo."""
    base = Path(raiz) / rel
    if base.is_symlink():
        raise Fallo(f"{rel} es un enlace simbólico")
    if base.is_file():
        return hashlib.sha256(base.read_bytes()).hexdigest()
    if not base.is_dir():
        return None
    filas = []
    for carpeta, dirs, archivos in os.walk(base, followlinks=False):
        dirs.sort()
        for n in sorted(dirs + archivos):
            p = Path(carpeta) / n
            if p.is_symlink():
                raise Fallo(f"hay un enlace simbólico bajo {rel}")
            if p.is_file():
                filas.append(f"{p.relative_to(base).as_posix()}\0{hashlib.sha256(p.read_bytes()).hexdigest()}")
    return hashlib.sha256("\n".join(sorted(filas)).encode("utf-8")).hexdigest()


RE_SENSIBLE = re.compile(r"^(?:supabase/functions/[\w.-]+(?:/[\w.-]+)*|relevo)$")


def _sensible_crudo(ruta=REVISADAS):
    try:
        lista = json.loads(Path(ruta).read_text(encoding="utf-8")).get("codigo_sensible")
    except (OSError, ValueError, AttributeError):
        raise Fallo("despliegue/revisadas.json no existe o no es JSON") from None
    if not isinstance(lista, dict) or not lista:
        raise Fallo("despliegue/revisadas.json no trae «codigo_sensible»: no se despliega nada")
    out = {}
    for rel, datos in lista.items():
        if rel.startswith("_"):
            continue
        s = datos.get("sha256", "") if isinstance(datos, dict) else ""
        if not RE_SENSIBLE.match(rel) or ".." in rel.split("/") or not RE_SHA.match(s) \
                or not set(datos) <= {"sha256", "revision", "verificar_jwt"}:
            raise Fallo(f"entrada mal escrita en codigo_sensible: {rel[:60]!r}")
        funcion = re.fullmatch(r"supabase/functions/([a-z0-9][a-z0-9-]{0,39})", rel)
        if funcion and not isinstance(datos.get("verificar_jwt"), bool):
            raise Fallo(f"{rel} en codigo_sensible necesita verificar_jwt (true o false) fijado en la receta")
        out[rel] = datos
    return out


def leer_sensible(ruta=REVISADAS):
    """«codigo_sensible» de revisadas.json: {ruta: sha256} del código que toca datos de pacientes de clientes (cada
    función, _shared y el sitio relevo/ entero)."""
    return {rel: d["sha256"] for rel, d in _sensible_crudo(ruta).items()}


def jwt_fijado(ruta=REVISADAS):
    """{función: verificar_jwt} fijado en la receta (no en el repo de código)."""
    return {rel.rsplit("/", 1)[1]: d["verificar_jwt"] for rel, d in _sensible_crudo(ruta).items() if "verificar_jwt" in d}


def revisar_sensible(raiz, config, revisadas=REVISADAS):
    """Cada función que se despliega (con su verificar_jwt), _shared y el sitio del relevo deben estar en
    codigo_sensible con la misma huella. Cualquier cambio en ese código necesita el visto bueno de seguridad pegado en la
    receta pública por una persona."""
    lista = leer_sensible(revisadas)
    exigidas = {f"supabase/functions/{n}" for n in config["funciones"]} | {"supabase/functions/_shared", SITIO_RELEVO}
    faltan = sorted(exigidas - set(lista))
    if faltan:
        raise Fallo(f"{faltan[0]} se despliega y no está en codigo_sensible de la receta: no se despliega nada")
    jwt = jwt_fijado(revisadas)
    for n, f in sorted(config["funciones"].items()):
        if f["verificar_jwt"] is not jwt.get(n):
            raise Fallo(f"verificar_jwt de {n} en config/despliegue.json no es el fijado en la receta: no se despliega nada")
    for rel, s in sorted(lista.items()):
        actual = huella_arbol(raiz, rel)
        if actual is None:
            raise Fallo(f"{rel} está en codigo_sensible pero no en el repo de código")
        if actual != s:
            raise Fallo(f"{rel} cambió después del visto bueno de seguridad (toca datos de pacientes): falta pegar su "
                        "huella revisada en la receta pública; no se despliega nada")
    revisar_pendientes(raiz)
    return lista


def _pendiente_abogado_lleno(d):
    """True si algún nivel del JSON trae «_pendiente_abogado» con contenido."""
    if isinstance(d, dict):
        return any((k == "_pendiente_abogado" and v not in (None, "", {}, [])) or _pendiente_abogado_lleno(v) for k, v in d.items())
    if isinstance(d, list):
        return any(_pendiente_abogado_lleno(v) for v in d)
    return False


def revisar_pendientes(raiz):
    """Seguridad, 2026-12-15: ningún JSON bajo supabase/functions/ (guiones, plantillas, textos que lee la persona) se
    despliega con «_pendiente_abogado» con contenido o con un «[PENDIENTE»: es un texto sin el visto bueno del abogado.
    Un JSON que no se puede leer también detiene todo."""
    base = Path(raiz) / "supabase/functions"
    for ruta in sorted(base.rglob("*.json")) if base.is_dir() else []:
        rel = ruta.relative_to(raiz).as_posix()
        if ruta.is_symlink():
            raise Fallo(f"{rel} es un enlace simbólico")
        try:
            texto = ruta.read_text(encoding="utf-8")
            datos = json.loads(texto)
        except (OSError, ValueError):
            raise Fallo(f"{rel} no es JSON válido: no se despliega nada") from None
        if "[PENDIENTE" in texto or _pendiente_abogado_lleno(datos):
            raise Fallo(f"{rel} tiene textos pendientes del abogado («_pendiente_abogado» o «[PENDIENTE»): no se fija "
                        "ni se despliega nada hasta que el abogado los apruebe")


def app_cambio(raiz, env=None, abrir=None, salida=sys.stdout):
    """¿Hay que publicar la app? Sí si lo que Netlify tiene publicado es de otro commit y app/ o netlify.toml cambiaron
    desde ese commit (o si no se sabe cuál es). Decide la receta, no un archivo del repo de código."""
    env = os.environ if env is None else env
    abrir = abrir or abridor()
    aprobado = requerido(env, "SHA_APROBADO", RE_COMMIT)
    _, datos = _sitio(abrir, requerido(env, "NETLIFY_SITE_ID", RE_SITIO), requerido(env, "NETLIFY_AUTH_TOKEN"))
    publicado = str(((datos or {}).get("published_deploy") or {}).get("commit_ref") or "")
    cambia = True
    if RE_COMMIT.match(publicado) and _git(raiz, "cat-file", "-e", f"{publicado}^{{commit}}").returncode == 0:
        cambia = _git(raiz, "diff", "--quiet", publicado, aprobado, "--", "app", "netlify.toml").returncode != 0
    escribir_github(env, "GITHUB_OUTPUT", "cambia", "true" if cambia else "false")
    salida.write(("La app cambió: se publica.\n" if cambia else "La app no cambió desde lo publicado.\n"))
    return cambia


# ------------------------------------------------------------------ entrada
def _raiz(texto):
    raiz = Path(texto).resolve()
    if not (raiz / "supabase").is_dir() or not (raiz / "config").is_dir():
        raise argparse.ArgumentTypeError("--raiz debe ser el checkout del repo de código")
    return raiz


def main(argv=None):
    p = argparse.ArgumentParser(description="Despliegue de la Fábrica (solo GitHub Actions).")
    s = p.add_subparsers(dest="cmd", required=True)
    con_raiz = {}
    for cmd in ("plan", "migraciones", "secretos", "funciones"):
        con_raiz[cmd] = s.add_parser(cmd)
        con_raiz[cmd].add_argument("--raiz", type=_raiz, required=True, help="checkout del repo de código")
    con_raiz["plan"].add_argument("--app", choices=("si", "no"), default="no")
    for cmd in ("aprobacion", "app-cambio", "relevo"):
        con_raiz[cmd] = s.add_parser(cmd)
        con_raiz[cmd].add_argument("--raiz", type=_raiz, required=True, help="checkout del repo de código")
    con_raiz["aprobacion"].add_argument("--sha", default="", help="commit pedido en una corrida manual (o vacío)")
    con_raiz["secretos"].add_argument("--rotar", choices=ROTAR, default="ninguno")
    s.add_parser("app")
    s.add_parser("aprobacion-whatsapp").add_argument("--sha", required=True, help="commit aprobado (40 caracteres)")
    s.add_parser("bloqueo")
    s.add_parser("url-relevo")
    a = p.parse_args(argv)
    try:
        if a.cmd == "aprobacion":
            aprobacion(a.raiz, pedido=a.sha)
        elif a.cmd == "app-cambio":
            app_cambio(a.raiz)
        elif a.cmd == "plan":
            plan(a.raiz, app=a.app)
        elif a.cmd == "migraciones":
            migraciones(a.raiz)
        elif a.cmd == "secretos":
            secretos(a.raiz, rotar=a.rotar)
        elif a.cmd == "funciones":
            funciones(a.raiz)
        elif a.cmd == "relevo":
            relevo(a.raiz)
        elif a.cmd == "app":
            app()
        elif a.cmd == "aprobacion-whatsapp":
            aprobacion_whatsapp(a.sha)
        elif a.cmd == "bloqueo":
            bloqueo()
        else:
            url_relevo()
    except Fallo as e:
        print(f"::error::{e}" if en_actions(os.environ) else f"Falla: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
