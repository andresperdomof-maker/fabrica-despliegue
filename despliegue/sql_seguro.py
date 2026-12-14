"""Reglas de migración para la Action de despliegue (copia de `motivo` de scripts/hooks/sql_seguro.py del repo privado).

Vive en la receta pública para que el trabajo con llaves no ejecute nada que venga del repo de código. Lo que hay desde
`class Ilegible` hasta el final de `motivo` es copia exacta del original; scripts/despliegue/prueba_despliegue.py lo
compara y falla si se separan. Solo biblioteca estándar; sin el modo hook ni la rutina (no aplican aquí).
"""
import re


class Ilegible(ValueError):
    pass


_TAG = re.compile(r"\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$")
_UNICODE = re.compile(r"\bu&\s*['\"]", re.I)


def _es_ident(ch):
    return ch.isalnum() or ch in "_$"


def esqueleto(sql, vaciar_textos=True, cuerpos_como_sql=False, nivel=0):
    """Texto sin comentarios, en minúsculas, identificadores sin comillas y espacios/puntos normalizados.

    vaciar_textos: '…' → '' (modo estricto). Si no, se conserva el contenido (sin ; ni comillas).
    cuerpos_como_sql: $tag$…$tag$ se lee como SQL (sin sus comentarios); si no, se vacía como un texto.
    """
    if nivel > 10:
        raise Ilegible("demasiados cuerpos $…$ anidados")
    out, i, n = [], 0, len(sql)
    while i < n:
        c = sql[i]
        if c == "-" and sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
            out.append(" ")
        elif c == "/" and sql.startswith("/*", i):
            prof, j = 1, i + 2
            while prof:
                a, b = sql.find("/*", j), sql.find("*/", j)
                if b < 0:
                    raise Ilegible("un comentario /* no se cierra")
                if 0 <= a < b:
                    prof, j = prof + 1, a + 2
                else:
                    prof, j = prof - 1, b + 2
            i = j
            out.append(" ")
        elif c == "'":
            escape = i > 0 and sql[i - 1] in "eE" and (i < 2 or not _es_ident(sql[i - 2]))
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise Ilegible("un texto entre comillas no se cierra")
                ch = sql[j]
                if escape and ch == "\\":
                    buf.append(sql[j:j + 2])
                    j += 2
                elif ch == "'":
                    if sql.startswith("''", j):
                        buf.append(" ")
                        j += 2
                    else:
                        break
                else:
                    buf.append(ch)
                    j += 1
            out.append("''" if vaciar_textos else "'" + "".join(buf).replace(";", ",").lower() + "'")
            i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise Ilegible("un identificador entre comillas no se cierra")
                if sql[j] == '"':
                    if sql.startswith('""', j):
                        buf.append('"')
                        j += 2
                        continue
                    break
                buf.append(sql[j])
                j += 1
            out.append(re.sub(r"[^\w$]", "_", "".join(buf).lower()) or "_")
            i = j + 1
        elif c == "$" and not (i > 0 and _es_ident(sql[i - 1])) and _TAG.match(sql, i):
            tag = _TAG.match(sql, i).group(0)
            fin = sql.find(tag, i + len(tag))
            if fin < 0:
                raise Ilegible(f"el cuerpo {tag} no se cierra")
            cuerpo = sql[i + len(tag):fin]
            if cuerpos_como_sql:
                try:
                    out.append(" " + esqueleto(cuerpo, vaciar_textos, True, nivel + 1) + " ")
                except Ilegible:  # un $$ con texto que no es SQL: se revisa tal cual (más visible, no menos)
                    out.append(" " + cuerpo.lower().replace(";", ",") + " ")
            else:
                out.append("''")
            i = fin + len(tag)
        else:
            out.append(c.lower())
            i += 1
    texto = re.sub(r"\s+", " ", "".join(out))
    return re.sub(r" ?\. ?", ".", texto).strip()


# Funciones y objetos con efectos fuera de la consulta (red, archivos, otros procesos, tareas, secretos).
PELIGROSAS = [
    (r"\b(?:cron|net|vault|pgsodium|graphql|graphql_public|pgmq|realtime|supabase_functions|dblink)\.",
     "un esquema con efectos (pg_cron, pg_net, vault, pgsodium, graphql, pgmq, realtime)"),
    (r"\bdblink\w*", "dblink (ejecuta SQL en otra conexión)"),
    (r"\bhttp(?:_\w+)? ?\(", "http (sale a internet)"),
    (r"\bpg_(?:read_file|read_binary_file|ls_\w+|stat_file|file_\w+|terminate_backend|cancel_backend|sleep\w*|"
     r"reload_conf|rotate_logfile|promote|switch_wal|create_restore_point|(?:try_)?advisory\w*|notify|logical_\w+|"
     r"\w*replication\w*|create_\w*slot|drop_\w*slot|\w*reset\w*|\w*backup\w*|import_system_collations|wal_replay_\w+|"
     r"execute_server_program)\b", "una función del servidor (archivos, procesos, bloqueos o esperas)"),
    (r"\blo_\w+ ?\(", "objetos grandes (lo_*)"),
    (r"\b(?:set_config|query_to_xml\w*|database_to_xml\w*|xpath_table)\b", "una función que cambia la sesión o ejecuta SQL"),
]
PELIGROSAS_LECTURA = PELIGROSAS + [
    (r"\b(?:setval|nextval)\b", "setval/nextval (cambia secuencias)"),
    (r"\b(?:pg_authid|pg_shadow|pg_user_mappings|encrypted_password|auth\.(?:users|audit_log_entries|refresh_tokens|"
     r"sessions|mfa_\w+|one_time_tokens|flow_state|saml_\w+|sso_\w+|identities))\b", "secretos de cuentas (auth)"),
    (r"\bcurrent_setting\b", "current_setting (puede leer llaves de la configuración)"),
]
ESCRITURA = re.compile(r"\b(insert|update|delete|merge|truncate|drop|alter|create|grant|revoke|copy|call|lock|vacuum|"
                       r"refresh|execute|notify|listen|set|reset)\b")

AYUDA = ("Desde execute_sql solo se lee (una sentencia SELECT, WITH … SELECT o EXPLAIN). Los cambios van como migración "
         "revisada (apply_migration) dentro de lo que se está construyendo; borrar datos, abrir acceso, cambiar permisos "
         "o tocar auth./personas_equipo lo hace una persona del equipo desde el panel de Supabase.")


def motivo_lectura(query):
    """Modo estricto (lista blanca). Devuelve el motivo del bloqueo o None."""
    q = re.sub(r"(?: ?;)+$", "", esqueleto(query)).strip()
    if not q:
        return "la consulta está vacía"
    if ";" in q:
        return "trae varias sentencias (solo se permite una)"
    if not re.match(r"^[( ]*(?:select|with|explain)\b", q):
        return "no es una lectura (solo SELECT, WITH … SELECT o EXPLAIN)"
    if q.startswith("explain") and re.search(r"\banaly[sz]e\b", q):
        return "EXPLAIN ANALYZE ejecuta la consulta"
    m = ESCRITURA.search(q)
    if m:
        return f"la lectura trae {m.group(1).upper()} (escritura o cambio)"
    if re.search(r"\binto\b", q):
        return "SELECT … INTO crea una tabla"
    if re.search(r"\bfor (?:update|share|no key update|key share)\b", q):
        return "FOR UPDATE/SHARE bloquea filas"
    for patron, nombre in PELIGROSAS_LECTURA:
        if re.search(patron, q):
            return f"la consulta usa {nombre}"
    return None


def _roles(texto):
    """Roles de una cláusula `to a, b` (o None si no hay)."""
    m = re.search(r"\bto ([\w$]+(?: ?, ?[\w$]+)*)", texto)
    return set(re.split(r" ?, ?", m.group(1))) if m else None


def _publico(nombre):
    """True si el objeto queda en public (calificado o sin esquema: search_path por defecto)."""
    return "." not in nombre or nombre.startswith("public.")


def _sin_esquema(nombre):
    return nombre.split(".", 1)[1] if nombre.startswith("public.") else nombre


AUTH = r"auth\."
EQUIPO = r"(?:public\.)?personas_equipo\b"
INTERNOS = {"auth", "storage", "vault", "cron", "net", "pgsodium", "extensions", "graphql", "realtime", "supabase_functions"}
# Reglas simples, sin [^;]*: se aplican a cada sentencia por separado (tiempo lineal).
REGLAS_MIGRACION = [
    (r"\bdrop\b(?! (?:policy|index)\b)", "DROP (borra estructura o datos; solo se permite DROP POLICY/INDEX)"),
    (r"\btruncate\b", "TRUNCATE (vacía tablas)"),
    (r"\bdelete from\b", "DELETE FROM (borra datos)"),
    (r"\bdisable row level security\b", "DISABLE ROW LEVEL SECURITY (abre la tabla)"),
    (r"\bdisable trigger\b", "DISABLE TRIGGER (apaga controles)"),
    (r"\b(?:create|alter) (?:role|user)\b", "CREATE/ALTER ROLE o USER (accesos)"),
    (r"\bowner to\b", "OWNER TO (cambia el dueño)"),
    (r"\breassign owned\b", "REASSIGN OWNED (cambia dueños)"),
    (r"^grant (?:service_role|postgres|supabase_\w+|authenticator|pg_\w+|anon|authenticated)\b",
     "GRANT de un rol privilegiado (se salta RLS)"),
    (rf"\b(?:insert into|update|merge into|alter table)(?: only)?(?: if exists)? {AUTH}", "cambios en auth. (cuentas del equipo)"),
    (rf"\bcreate (?:or replace )?(?:unlogged )?(?:table|view|materialized view|function|procedure|type|sequence|rule)"
     rf"(?: if not exists)? {AUTH}", "objetos nuevos en auth. (cuentas del equipo)"),
    (rf"\b(?:insert into|update|delete from|merge into)(?: only)? {EQUIPO}", "filas de personas_equipo (personas y roles del equipo)"),
    (r"\bcreate (?:or replace )?rule\b", "CREATE RULE (reescribe consultas en silencio)"),
    (r"\bcreate (?:or replace )?(?:trusted )?(?:procedural )?language\b", "CREATE LANGUAGE"),
    (r"\bmerge into storage\.buckets\b", "MERGE sobre buckets de archivos"),
    # Un bucket nuevo solo pasa si es privado de forma explícita (public = false) y sin otro valor que pueda ser verdadero.
    (r"\binsert into storage\.buckets\b(?![^;]*\bfalse\b)", "un bucket de archivos sin public = false"),
    (r"\binsert into storage\.buckets\b(?=[^;]*(?:\btrue\b|'(?:t|true|on|yes|1|y)'|\bnot\b|\bon\b(?! conflict)))",
     "un bucket de archivos que puede quedar público"),
    (r"\bset schema public\b", "SET SCHEMA public (mueve un objeto a public sin RLS)"),
]
# Secuencias (inicio, resto): se busca el PRIMER inicio y el resto después de él. Equivale al patrón
# `inicio[^;]*?resto` dentro de una sentencia, pero en tiempo lineal (sin repetir la búsqueda por cada inicio).
SECUENCIAS = [
    (r"\bcreate (?:or replace )?(?:constraint )?trigger\b", rf"\bon(?: only)? {AUTH}", "triggers sobre auth. (cuentas del equipo)"),
    (r"\bcreate policy\b", rf"\bon {AUTH}", "políticas sobre auth. (cuentas del equipo)"),
    (r"\bmerge into\b", r"\bthen delete\b", "MERGE … DELETE (borra datos)"),
    (r"\bcopy\b", r"\b(?:from|to)\b", "COPY (lee o escribe archivos o programas del servidor)"),
    (r"\bcreate extension\b", r"\b(?:dblink|http|pg_net|pg_cron|plpython\w*|plperlu|pltclu|adminpack|file_fdw|postgres_fdw)\b",
     "una extensión con salida a red, archivos o tareas"),
    (r"\bupdate (?:only )?storage\.buckets\b", r"\bpublic ?= ?(?!false\b)", "un bucket de archivos público"),
    (r"\balter view\b", r"(?:\bsecurity_invoker ?= ?(?:false|off|0|no|'')|\breset ?\( ?security_invoker)",
     "quitar security_invoker a una vista (se salta RLS)"),
    (r"\balter column\b", r"\btype\b.*\busing\b", "ALTER COLUMN … TYPE … USING (puede borrar la columna)"),
]
# Funciones de pertenencia conocidas (las de supabase/migrations/0001). Toda política debe usar alguna o auth.uid/jwt/role:
# así `using (not false)`, `(2>1)` o `(coalesce(true))` no pasan (lista blanca, igual que execute_sql).
PERTENENCIA = (r"(?:\bauth\.(?:uid|jwt|role) ?\(|\b(?:public\.)?(?:es_socio|persona_actual|puede_ver_cliente|"
               r"puede_ver_proceso|puede_editar_proceso|cliente_del_usuario|tablero_puede_ver) ?\()")
# Única excepción al «nada de GRANT a anon» (revisión de seguridad 2026-12-01, tablero de casos): las 5 funciones de
# ingesta del n8n de cada cliente, que sin una llave válida (256 bits, guardada como sha256) solo devuelven «rechazado».
# Debe coincidir la sentencia ENTERA (fullmatch): con `public.`, la firma exacta, solo `to anon` y nada después.
_INGESTA = (r"(?:public\.tablero_(?:ingresar ?\( ?text ?, ?jsonb ?\)|olvidar ?\( ?text ?, ?text ?\)|"
            r"tomar_decisiones ?\( ?text ?\)|marcar_publicada ?\( ?text ?, ?uuid ?\)|"
            r"descartar_decision ?\( ?text ?, ?uuid ?\))|public\.banco_automaticas_vigentes ?\( ?text ?\))")
# La segunda excepción (banco de respuestas por enlace) se retiró el 2026-12-02: el banco pasó a «Voz de la marca», con
# sesión. Quedan las 5 funciones de ingesta del tablero y banco_automaticas_vigentes (aprobada por el dueño el
# 2026-12-02): misma llave del tablero, solo lectura, devuelve id + huella del texto (nunca el texto) para que n8n
# confirme justo antes de enviar que la respuesta sigue marcada «Puede salir sola».
GRANT_INGESTA_ANON = re.compile(rf"grant execute on function {_INGESTA}(?: ?, ?{_INGESTA})* to anon")
# Excepción del orquestador (seguridad 2026-12-06, 0017): la sentencia exacta con las 7 orq_*; sin X-Orq-Llave válida
# (huella activa en orq_llaves) cada una responde «no autorizado».
_ORQ = (r"public\.orq_abrir_corrida ?\( ?text ?\) ?, ?public\.orq_pendientes ?\( ?text ?\) ?, ?"
        r"public\.orq_tomar_paso ?\( ?bigint ?, ?text ?\) ?, ?"
        r"public\.orq_terminar_paso ?\( ?bigint ?, ?text ?, ?text ?\) ?, ?"
        r"public\.orq_fallar_paso ?\( ?bigint ?, ?text ?, ?text ?\) ?, ?"
        r"public\.orq_esperar ?\( ?bigint ?, ?text ?, ?text ?, ?text ?\) ?, ?"
        r"public\.orq_cerrar_corrida ?\( ?bigint ?, ?text ?, ?text ?\)")
GRANT_ORQ_ANON = re.compile(rf"grant execute on function {_ORQ} to anon")


def _secuencia(st, inicio, resto):
    m = re.search(inicio, st)
    return bool(m and re.search(resto, st[m.end():]))


def _sentencias(texto):
    return [x.strip() for x in texto.split(";") if x.strip()]


def motivo_migracion(query):
    """Reglas de migración. Devuelve el motivo del bloqueo o None."""
    todo = esqueleto(query, vaciar_textos=False, cuerpos_como_sql=True)  # con cuerpos de funciones y textos
    todo_v = esqueleto(query, vaciar_textos=True, cuerpos_como_sql=True)  # sin textos: un texto no cuenta como palabra clave
    arriba_v = esqueleto(query, vaciar_textos=True, cuerpos_como_sql=False)  # sin cuerpos ni textos: lo que corre al migrar
    if not todo.strip(" ;"):
        return "la migración está vacía"
    for st in _sentencias(todo):
        for patron, nombre in REGLAS_MIGRACION:
            if re.search(patron, st):
                return f"la migración tiene {nombre}"
        for inicio, resto, nombre in SECUENCIAS:
            if _secuencia(st, inicio, resto):
                return f"la migración tiene {nombre}"
        for patron, nombre in PELIGROSAS:
            if re.search(patron, st):
                return f"la migración usa {nombre}"
        if (re.search(r"\bgrant\b", st) and (_roles(st) or set()) & {"anon", "public"}
                and not (GRANT_INGESTA_ANON.fullmatch(st.strip()) or GRANT_ORQ_ANON.fullmatch(st.strip()))):
            return "la migración tiene GRANT a anon o public (abre datos sin sesión)"
        if re.search(r"\b(?:create|alter) policy\b", st):
            if (_roles(st) or set()) & {"anon", "public"}:
                return "la migración tiene una política para anon o public (abre datos sin sesión)"
            if not re.search(PERTENENCIA, st):
                return ("la migración tiene una política que no usa auth.uid()/auth.jwt() ni una función de pertenencia "
                        "conocida (podría dejar ver o escribir todo)")
    for m in re.finditer(r"\bsearch_path ?(?:=|to) ?((?:'[^']*'|[\w$]+)(?: ?, ?(?:'[^']*'|[\w$]+))*)", todo):
        if {s.strip("' ") for s in re.split(r" ?, ?", m.group(1))} & INTERNOS:
            return "la migración apunta search_path a un esquema interno (auth, storage, vault…)"
    for st in _sentencias(todo_v):
        if re.search(r"\bsecurity definer\b", st) and not re.search(r"\bset search_path\b", st):
            return "la migración crea una función SECURITY DEFINER sin search_path fijo"
        m = re.search(r"\bcreate (?:or replace )?(?:(temp|temporary) )?(?:recursive )?(materialized )?view (?:if not exists )?([\w$.]+)", st)
        if m and not m.group(1) and _publico(m.group(3)):
            if m.group(2):
                return "la migración crea una vista materializada en public (sin RLS, visible para anon)"
            if not re.search(r"\bsecurity_invoker(?: ?= ?(?:true|on|1|yes))? ?[,)]", st):
                return "la migración crea una vista en public sin security_invoker (se salta RLS y queda para anon)"
    for st in _sentencias(arriba_v):
        if not re.match(r"(?:insert|merge)\b", st) and _secuencia(st, r"\bselect\b", r"\binto\b"):
            return "la migración tiene SELECT … INTO (crea una tabla sin RLS)"
    for m in re.finditer(r"\bcreate (?:(?:global |local )?(temp|temporary|unlogged) )?table (?:if not exists )?([\w$.]+)", arriba_v):
        if m.group(1) in ("temp", "temporary") or not _publico(m.group(2)):
            continue
        t = re.escape(_sin_esquema(m.group(2)))
        if not re.search(rf"\balter table (?:if exists )?(?:only )?(?:public\.)?{t} enable row level security\b", arriba_v):
            return f"la migración crea la tabla {_sin_esquema(m.group(2))} en public sin ENABLE ROW LEVEL SECURITY"
    return None


def motivo(query, migracion=False):
    """Devuelve el motivo del bloqueo, o None si la consulta puede pasar."""
    if not isinstance(query, str) or not query.strip():
        return "la consulta está vacía"
    if _UNICODE.search(query):
        return "usa identificadores o textos U&\"…\" (esconden nombres)"
    try:
        return motivo_migracion(query) if migracion else motivo_lectura(query)
    except Ilegible as e:
        return f"no se puede leer con seguridad: {e}"
