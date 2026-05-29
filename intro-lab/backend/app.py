"""
BurpAcademy — Intro Lab
Laboratorio introductorio de Burp Suite para alumnos de primer ciclo.
Cubre: Proxy, Repeater, Intruder, Decoder, Comparer, Cookies, Headers, Status Codes.
"""
import os, base64
from flask import Flask, request, jsonify, make_response, send_from_directory
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

HOST = os.environ.get('HOST', '0.0.0.0')
PORT = int(os.environ.get('PORT', 5003))

app = Flask(__name__, static_folder='static', static_url_path='')
CORS(app, supports_credentials=True)


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 1 — EL PROXY: Cabeceras ocultas
# Concepto: interceptar tráfico con Burp y leer cabeceras de respuesta
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej1/investigar', methods=['GET'])
def ej1():
    """La flag está en las cabeceras de la respuesta, NO en el body."""
    resp = make_response(jsonify({
        'mensaje': '¡Petición recibida! Pero el secreto no está aquí... 🔍',
        'pista':   'Mira las CABECERAS (Headers) de esta respuesta en Burp Suite',
    }))
    resp.headers['X-Flag-Secreto']   = 'PROXY-MASTER-2025'
    resp.headers['X-Pista']          = 'Las respuestas HTTP tienen cabeceras invisibles para el navegador'
    resp.headers['X-Herramienta']    = 'Burp Suite - Proxy - HTTP History'
    return resp


@app.route('/api/ej1/verificar', methods=['POST'])
def ej1_verificar():
    flag = (request.get_json() or {}).get('flag', '').strip().upper()
    if flag == 'PROXY-MASTER-2025':
        return jsonify({'correcto': True,  'mensaje': '🎉 ¡Correcto! Encontraste la flag en las cabeceras HTTP.'})
    return jsonify({'correcto': False, 'mensaje': f'❌ Eso no es. La flag tiene formato XXXX-XXXX-2025'}), 200


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 2 — GET vs POST
# Concepto: entender dónde van los parámetros en cada método
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej2/get', methods=['GET'])
def ej2_get():
    clave = request.args.get('clave', '')
    return jsonify({
        'metodo':          'GET',
        'parametros_en':   'URL → /api/ej2/get?clave=VALOR',
        'clave_recibida':  clave,
        'correcto':        clave == 'burpsuite',
        'flag':            'GET-PARAM-FOUND' if clave == 'burpsuite' else None,
        'pista':           'Los parámetros GET van en la URL después del signo ?',
    })


@app.route('/api/ej2/post', methods=['POST'])
def ej2_post():
    data  = request.get_json() or {}
    clave = data.get('clave', '')
    return jsonify({
        'metodo':        'POST',
        'parametros_en': 'BODY → dentro del cuerpo de la petición (no en la URL)',
        'clave_recibida': clave,
        'correcto':       clave == 'burpsuite',
        'flag':           'POST-BODY-FOUND' if clave == 'burpsuite' else None,
        'pista':          'Los parámetros POST van en el cuerpo (Body) de la petición',
    })


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 3 — REPEATER: Modificar cabeceras
# Concepto: usar Repeater para cambiar el User-Agent
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej3/acceso', methods=['GET'])
def ej3():
    ua = request.headers.get('User-Agent', '')
    if 'BurpAcademy-Student' in ua:
        return jsonify({
            'acceso':      True,
            'flag':        'REPEATER-HEADER-MASTER',
            'mensaje':     '🎉 ¡Acceso concedido! Modificaste el User-Agent correctamente.',
            'user_agent':  ua,
        })
    return jsonify({
        'acceso':            False,
        'mensaje':           '🚫 Acceso denegado. Solo se permite desde el agente correcto.',
        'tu_user_agent':     ua,
        'user_agent_requerido': 'BurpAcademy-Student',
        'instruccion':       'Usa Burp Repeater y cambia el header User-Agent',
    }), 403


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 4 — INTRUDER: Fuerza bruta de PIN
# Concepto: usar Intruder con lista de números para encontrar el PIN
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej4/pin', methods=['POST'])
def ej4():
    data = request.get_json() or {}
    pin  = str(data.get('pin', ''))
    if pin == '7331':
        return jsonify({
            'correcto': True,
            'flag':     'INTRUDER-PIN-CRACKED',
            'mensaje':  f'🎉 ¡PIN {pin} correcto! Eres un experto en Intruder.',
        })
    return jsonify({
        'correcto': False,
        'pin_probado': pin,
        'mensaje':  f'❌ PIN {pin} incorrecto. El PIN tiene 4 dígitos (0000-9999).',
    }), 401


@app.route('/api/ej4/pista', methods=['GET'])
def ej4_pista():
    return jsonify({
        'formato_pin': '4 dígitos numéricos',
        'rango':       '0000 a 9999',
        'pista_1':     'Usa Burp Intruder con payload tipo "Numbers"',
        'pista_2':     'Configura From: 0, To: 9999, Step: 1',
        'pista_3':     'Filtra por Length de respuesta — el correcto tendrá longitud diferente',
        'endpoint':    'POST /api/ej4/pin con body {"pin": "XXXX"}',
    })


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 5 — DECODER: Base64 y URL encoding
# Concepto: usar Burp Decoder para decodificar mensajes
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej5/mensaje', methods=['GET'])
def ej5():
    flag_b64 = base64.b64encode(b'DECODER-WIZARD-2025').decode()
    url_encoded = 'DECODER%2DWIZARD%2D2025'
    return jsonify({
        'mensaje':         'Tienes dos mensajes codificados. ¡Descíframelos!',
        'mensaje_base64':  flag_b64,
        'mensaje_url':     url_encoded,
        'instrucciones':   {
            'base64': 'Burp Decoder → pegar el texto → Decode as → Base64',
            'url':    'Burp Decoder → pegar el texto → Decode as → URL',
        },
        'nota':            'Codificación NO es cifrado — cualquiera puede revertirla',
    })


@app.route('/api/ej5/verificar', methods=['POST'])
def ej5_verificar():
    flag = (request.get_json() or {}).get('flag', '').strip().upper()
    if flag in ('DECODER-WIZARD-2025', 'DECODER/WIZARD/2025'):
        return jsonify({'correcto': True, 'mensaje': '🎉 ¡Decodificaste correctamente!'})
    return jsonify({'correcto': False, 'mensaje': '❌ Revisa el resultado de la decodificación'})


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 6 — COMPARER: Encontrar diferencias entre respuestas
# Concepto: comparar dos respuestas y hallar qué cambió
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej6/respuesta-normal', methods=['GET'])
def ej6_normal():
    return jsonify({
        'usuario':    'alice',
        'rol':        'estudiante',
        'nivel':      1,
        'premium':    False,
        'mensaje':    'Cuenta estándar',
        'dato_extra': 'nada_especial',
    })


@app.route('/api/ej6/respuesta-oculta', methods=['GET'])
def ej6_oculta():
    return jsonify({
        'usuario':    'alice',
        'rol':        'admin',
        'nivel':      99,
        'premium':    True,
        'mensaje':    'Cuenta privilegiada',
        'dato_extra': 'COMPARER-DIFF-MASTER',
    })


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 7 — CÓDIGOS DE ESTADO HTTP
# Concepto: entender qué significa cada código de estado
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej7/estado/<int:codigo>', methods=['GET'])
def ej7(codigo):
    catalogo = {
        200: ('OK',                    '✅ La petición fue exitosa. Recibes lo que pediste.'),
        201: ('Created',               '✅ Se creó un nuevo recurso correctamente.'),
        204: ('No Content',            '✅ Éxito, pero el servidor no tiene nada que devolver.'),
        301: ('Moved Permanently',     '↪️  El recurso se movió a otra URL de forma permanente.'),
        302: ('Found (Redirect)',      '↪️  Redirección temporal a otra URL.'),
        400: ('Bad Request',           '❌ Tu petición tiene errores de formato o faltan datos.'),
        401: ('Unauthorized',          '🔐 Necesitas autenticarte (no has enviado credenciales).'),
        403: ('Forbidden',             '🚫 Tienes credenciales pero NO tienes permiso.'),
        404: ('Not Found',             '🔍 El recurso solicitado no existe.'),
        405: ('Method Not Allowed',    '❌ Usaste un método HTTP que no está permitido aquí.'),
        429: ('Too Many Requests',     '⏳ Demasiadas peticiones — el servidor te está limitando.'),
        500: ('Internal Server Error', '💥 Error interno del servidor (problema del lado del servidor).'),
        503: ('Service Unavailable',   '🔧 El servidor no está disponible temporalmente.'),
    }
    if codigo not in catalogo:
        return jsonify({'error': f'Código {codigo} no está en el catálogo. Prueba: 200, 201, 400, 401, 403, 404, 500'}), 404
    nombre, descripcion = catalogo[codigo]
    resp = {
        'codigo':      codigo,
        'nombre':      nombre,
        'descripcion': descripcion,
    }
    if codigo == 200:
        resp['flag'] = 'STATUS-CODE-EXPLORER'
        resp['bonus'] = '¡El código 200 es el más importante! Significa que todo salió bien.'
    return jsonify(resp), codigo


@app.route('/api/ej7/todos', methods=['GET'])
def ej7_todos():
    return jsonify({
        'familias': {
            '1xx': 'Informativos — la petición se está procesando',
            '2xx': 'Éxito — la petición fue procesada correctamente',
            '3xx': 'Redirecciones — el recurso está en otro lugar',
            '4xx': 'Errores del CLIENTE — tú enviaste algo mal',
            '5xx': 'Errores del SERVIDOR — el servidor tuvo un problema',
        },
        'los_mas_importantes': [200, 201, 301, 400, 401, 403, 404, 500],
        'instruccion': 'Accede a /api/ej7/estado/CODIGO para ver la descripción de cada uno',
    })


# ═══════════════════════════════════════════════════════════════════════════════
# EJERCICIO 8 — COOKIES: Manipulación de cookies
# Concepto: ver y modificar cookies en Burp para cambiar el rol
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/api/ej8/perfil', methods=['GET'])
def ej8():
    rol = request.cookies.get('rol_usuario', 'visitante')
    if rol == 'admin':
        resp = make_response(jsonify({
            'rol':           'admin',
            'acceso':        'Panel de Administración',
            'flag':          'COOKIE-ADMIN-UNLOCKED',
            'mensaje':       '🎉 ¡Cookie modificada! Tienes acceso de administrador.',
            'datos_secretos': ['Lista de usuarios', 'Configuración del sistema', 'Logs de auditoría'],
        }))
    else:
        resp = make_response(jsonify({
            'rol':       rol,
            'acceso':    'Solo lectura',
            'flag':      None,
            'mensaje':   f'Hola {rol} 👋 Tu cookie dice "rol_usuario={rol}". Cambia a "admin" para ver el panel.',
            'pista':     'Usa Burp Repeater → modifica el header Cookie: rol_usuario=admin',
        }))
    resp.set_cookie('rol_usuario', rol, samesite='Lax')
    return resp


# ═══════════════════════════════════════════════════════════════════════════════
# PROGRESO — Verificar flags encontradas
# ═══════════════════════════════════════════════════════════════════════════════
FLAGS_VALIDAS = {
    'EJ1': 'PROXY-MASTER-2025',
    'EJ2-GET':  'GET-PARAM-FOUND',
    'EJ2-POST': 'POST-BODY-FOUND',
    'EJ3': 'REPEATER-HEADER-MASTER',
    'EJ4': 'INTRUDER-PIN-CRACKED',
    'EJ5': 'DECODER-WIZARD-2025',
    'EJ6': 'COMPARER-DIFF-MASTER',
    'EJ7': 'STATUS-CODE-EXPLORER',
    'EJ8': 'COOKIE-ADMIN-UNLOCKED',
}

@app.route('/api/flags', methods=['GET'])
def listar_flags():
    return jsonify({'total': len(FLAGS_VALIDAS), 'ejercicios': list(FLAGS_VALIDAS.keys())})


# ═══════════════════════════════════════════════════════════════════════════════
# Servir frontend
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.static_folder, 'index.html')


if __name__ == '__main__':
    print(f"\n  🎓 BurpAcademy Intro Lab → http://{HOST}:{PORT}\n")
    app.run(host=HOST, port=PORT, debug=True)
