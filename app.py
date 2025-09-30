from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import sqlite3
import hashlib
import secrets
import string
import datetime
import os
import json
from functools import wraps

app = Flask(__name__)
CORS(app)

# Configurações
DATABASE = 'auth_system.db'
SECRET_KEY = os.environ.get('SECRET_KEY', 'your-secret-key-here')

def init_db():
    """Inicializa o banco de dados"""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    
    # Tabela de usuários administradores
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id TEXT UNIQUE NOT NULL,
            permissions TEXT DEFAULT 'basic',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Tabela de chaves
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT UNIQUE NOT NULL,
            duration_hours INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            hwid TEXT,
            first_login_at TIMESTAMP,
            is_active BOOLEAN DEFAULT 1,
            is_paused BOOLEAN DEFAULT 0,
            pause_count INTEGER DEFAULT 0,
            hwid_reset_count INTEGER DEFAULT 0,
            created_by TEXT
        )
    ''')
    
    # Tabela de logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT,
            hwid TEXT,
            success BOOLEAN,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            details TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def generate_key():
    """Gera uma chave aleatória no formato bc-XXXXXX"""
    digits = ''.join(secrets.choice(string.digits) for _ in range(6))
    return f"bc-{digits}"

def get_db_connection():
    """Retorna conexão com o banco de dados"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def hash_hwid(hwid):
    """Hash do HWID para segurança"""
    return hashlib.sha256(hwid.encode()).hexdigest()

# Rotas da API

@app.route('/')
def index():
    """Página inicial da API"""
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Auth System API</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
            .container { max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
            h1 { color: #333; text-align: center; }
            .status { background: #e8f5e8; padding: 15px; border-radius: 5px; margin: 20px 0; }
            .endpoint { background: #f8f9fa; padding: 15px; margin: 10px 0; border-left: 4px solid #007bff; }
            .method { color: #007bff; font-weight: bold; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔐 Auth System API</h1>
            <div class="status">
                <h3>✅ Status: Online</h3>
                <p>API de autenticação funcionando corretamente</p>
            </div>
            
            <h3>📋 Endpoints Disponíveis:</h3>
            
            <div class="endpoint">
                <span class="method">GET</span> <strong>/api/status</strong>
                <p>Retorna o status da API</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <strong>/api/login</strong>
                <p>Autentica usuário com chave e HWID</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <strong>/api/validate</strong>
                <p>Valida uma chave específica</p>
            </div>
            
            <div class="endpoint">
                <span class="method">GET</span> <strong>/api/key-info/{key}</strong>
                <p>Retorna informações sobre uma chave</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <strong>/api/reset-hwid</strong>
                <p>Reseta o HWID de uma chave</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <strong>/api/pause-key</strong>
                <p>Pausa/despausa uma chave</p>
            </div>
        </div>
    </body>
    </html>
    '''
    return html

@app.route('/api/status')
def api_status():
    """Retorna status da API"""
    conn = get_db_connection()
    
    # Estatísticas básicas
    total_keys = conn.execute('SELECT COUNT(*) FROM keys').fetchone()[0]
    active_keys = conn.execute('SELECT COUNT(*) FROM keys WHERE is_active = 1 AND is_paused = 0').fetchone()[0]
    expired_keys = conn.execute('SELECT COUNT(*) FROM keys WHERE expires_at < datetime("now")').fetchone()[0]
    
    conn.close()
    
    return jsonify({
        'status': 'online',
        'timestamp': datetime.datetime.now().isoformat(),
        'stats': {
            'total_keys': total_keys,
            'active_keys': active_keys,
            'expired_keys': expired_keys
        }
    })

@app.route('/api/login', methods=['POST'])
def login():
    """Endpoint de login"""
    data = request.get_json()
    
    if not data or 'key' not in data or 'hwid' not in data:
        return jsonify({'success': False, 'message': 'Chave e HWID são obrigatórios'}), 400
    
    key_code = data['key']
    hwid = hash_hwid(data['hwid'])
    ip_address = request.remote_addr
    
    conn = get_db_connection()
    
    # Busca a chave
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    
    if not key_row:
        # Log de tentativa falhada
        conn.execute('''
            INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (key_code, hwid, False, ip_address, 'Chave não encontrada'))
        conn.commit()
        conn.close()
        return jsonify({'success': False, 'message': 'Chave inválida'}), 401
    
    # Verifica se a chave está ativa
    if not key_row['is_active']:
        conn.execute('''
            INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (key_code, hwid, False, ip_address, 'Chave inativa'))
        conn.commit()
        conn.close()
        return jsonify({'success': False, 'message': 'Chave inativa'}), 401
    
    # Verifica se a chave está pausada
    if key_row['is_paused']:
        conn.execute('''
            INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (key_code, hwid, False, ip_address, 'Chave pausada'))
        conn.commit()
        conn.close()
        return jsonify({'success': False, 'message': 'Chave pausada'}), 401
    
    # Primeiro login - registra HWID e define expiração
    if not key_row['first_login_at']:
        expires_at = datetime.datetime.now() + datetime.timedelta(hours=key_row['duration_hours'])
        conn.execute('''
            UPDATE keys SET hwid = ?, first_login_at = datetime("now"), expires_at = ?
            WHERE key_code = ?
        ''', (hwid, expires_at.isoformat(), key_code))
    else:
        # Verifica HWID
        if key_row['hwid'] != hwid:
            conn.execute('''
                INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (key_code, hwid, False, ip_address, 'HWID não corresponde'))
            conn.commit()
            conn.close()
            return jsonify({'success': False, 'message': 'HWID não autorizado'}), 401
        
        # Verifica expiração
        if key_row['expires_at'] and datetime.datetime.fromisoformat(key_row['expires_at']) < datetime.datetime.now():
            conn.execute('''
                INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (key_code, hwid, False, ip_address, 'Chave expirada'))
            conn.commit()
            conn.close()
            return jsonify({'success': False, 'message': 'Chave expirada'}), 401
    
    # Login bem-sucedido
    conn.execute('''
        INSERT INTO login_logs (key_code, hwid, success, ip_address, details)
        VALUES (?, ?, ?, ?, ?)
    ''', (key_code, hwid, True, ip_address, 'Login bem-sucedido'))
    
    conn.commit()
    conn.close()
    
    return jsonify({
        'success': True,
        'message': 'Login realizado com sucesso',
        'expires_at': key_row['expires_at'] if key_row['expires_at'] else (datetime.datetime.now() + datetime.timedelta(hours=key_row['duration_hours'])).isoformat()
    })

@app.route('/api/validate', methods=['POST'])
def validate_key():
    """Valida uma chave"""
    data = request.get_json()
    
    if not data or 'key' not in data:
        return jsonify({'valid': False, 'message': 'Chave é obrigatória'}), 400
    
    key_code = data['key']
    
    conn = get_db_connection()
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    conn.close()
    
    if not key_row:
        return jsonify({'valid': False, 'message': 'Chave não encontrada'})
    
    if not key_row['is_active']:
        return jsonify({'valid': False, 'message': 'Chave inativa'})
    
    if key_row['is_paused']:
        return jsonify({'valid': False, 'message': 'Chave pausada'})
    
    if key_row['expires_at'] and datetime.datetime.fromisoformat(key_row['expires_at']) < datetime.datetime.now():
        return jsonify({'valid': False, 'message': 'Chave expirada'})
    
    return jsonify({
        'valid': True,
        'message': 'Chave válida',
        'expires_at': key_row['expires_at'],
        'first_login': key_row['first_login_at'] is not None
    })

@app.route('/api/key-info/<key_code>')
def key_info(key_code):
    """Retorna informações sobre uma chave"""
    conn = get_db_connection()
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    conn.close()
    
    if not key_row:
        return jsonify({'error': 'Chave não encontrada'}), 404
    
    return jsonify({
        'key_code': key_row['key_code'],
        'duration_hours': key_row['duration_hours'],
        'created_at': key_row['created_at'],
        'expires_at': key_row['expires_at'],
        'is_active': bool(key_row['is_active']),
        'is_paused': bool(key_row['is_paused']),
        'first_login_at': key_row['first_login_at'],
        'pause_count': key_row['pause_count'],
        'hwid_reset_count': key_row['hwid_reset_count'],
        'created_by': key_row['created_by']
    })

@app.route('/api/reset-hwid', methods=['POST'])
def reset_hwid():
    """Reseta o HWID de uma chave"""
    data = request.get_json()
    
    if not data or 'key' not in data:
        return jsonify({'success': False, 'message': 'Chave é obrigatória'}), 400
    
    key_code = data['key']
    
    conn = get_db_connection()
    
    # Verifica se a chave existe
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    
    if not key_row:
        conn.close()
        return jsonify({'success': False, 'message': 'Chave não encontrada'}), 404
    
    # Reseta o HWID e incrementa contador
    conn.execute('''
        UPDATE keys SET hwid = NULL, hwid_reset_count = hwid_reset_count + 1
        WHERE key_code = ?
    ''', (key_code,))
    
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'HWID resetado com sucesso'})

@app.route('/api/pause-key', methods=['POST'])
def pause_key():
    """Pausa ou despausa uma chave"""
    data = request.get_json()
    
    if not data or 'key' not in data or 'paused' not in data:
        return jsonify({'success': False, 'message': 'Chave e status de pausa são obrigatórios'}), 400
    
    key_code = data['key']
    paused = data['paused']
    
    conn = get_db_connection()
    
    # Verifica se a chave existe
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    
    if not key_row:
        conn.close()
        return jsonify({'success': False, 'message': 'Chave não encontrada'}), 404
    
    # Atualiza status de pausa
    if paused and not key_row['is_paused']:
        conn.execute('''
            UPDATE keys SET is_paused = 1, pause_count = pause_count + 1
            WHERE key_code = ?
        ''', (key_code,))
    elif not paused and key_row['is_paused']:
        conn.execute('''
            UPDATE keys SET is_paused = 0
            WHERE key_code = ?
        ''', (key_code,))
    
    conn.commit()
    conn.close()
    
    action = 'pausada' if paused else 'despausada'
    return jsonify({'success': True, 'message': f'Chave {action} com sucesso'})

# Endpoints para o bot Discord
@app.route('/api/bot/create-key', methods=['POST'])
def bot_create_key():
    """Cria uma nova chave (usado pelo bot)"""
    data = request.get_json()
    
    if not data or 'duration_hours' not in data or 'created_by' not in data:
        return jsonify({'success': False, 'message': 'Duração e criador são obrigatórios'}), 400
    
    duration_hours = data['duration_hours']
    created_by = data['created_by']
    quantity = data.get('quantity', 1)
    
    conn = get_db_connection()
    created_keys = []
    
    for _ in range(quantity):
        # Gera chave única
        while True:
            key_code = generate_key()
            existing = conn.execute('SELECT key_code FROM keys WHERE key_code = ?', (key_code,)).fetchone()
            if not existing:
                break
        
        # Insere a chave
        conn.execute('''
            INSERT INTO keys (key_code, duration_hours, created_by)
            VALUES (?, ?, ?)
        ''', (key_code, duration_hours, created_by))
        
        created_keys.append(key_code)
    
    conn.commit()
    conn.close()
    
    return jsonify({
        'success': True,
        'message': f'{len(created_keys)} chave(s) criada(s) com sucesso',
        'keys': created_keys
    })

@app.route('/api/bot/key-stats')
def bot_key_stats():
    """Retorna estatísticas das chaves (usado pelo bot)"""
    conn = get_db_connection()
    
    total = conn.execute('SELECT COUNT(*) FROM keys').fetchone()[0]
    active = conn.execute('SELECT COUNT(*) FROM keys WHERE is_active = 1 AND is_paused = 0').fetchone()[0]
    expired = conn.execute('SELECT COUNT(*) FROM keys WHERE expires_at < datetime("now")').fetchone()[0]
    used = conn.execute('SELECT COUNT(*) FROM keys WHERE first_login_at IS NOT NULL').fetchone()[0]
    
    conn.close()
    
    return jsonify({
        'total': total,
        'active': active,
        'expired': expired,
        'used': used,
        'unused': total - used
    })

@app.route('/api/bot/delete-key', methods=['POST'])
def bot_delete_key():
    """Deleta uma chave específica (usado pelo bot)"""
    data = request.get_json()
    
    if not data or 'key' not in data:
        return jsonify({'success': False, 'message': 'Chave é obrigatória'}), 400
    
    key_code = data['key']
    
    conn = get_db_connection()
    
    # Verifica se a chave existe
    key_row = conn.execute('SELECT * FROM keys WHERE key_code = ?', (key_code,)).fetchone()
    
    if not key_row:
        conn.close()
        return jsonify({'success': False, 'message': 'Chave não encontrada'}), 404
    
    # Deleta a chave
    conn.execute('DELETE FROM keys WHERE key_code = ?', (key_code,))
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Chave deletada com sucesso'})

@app.route('/api/bot/clear-expired', methods=['POST'])
def bot_clear_expired():
    """Limpa todas as chaves expiradas (usado pelo bot)"""
    conn = get_db_connection()
    
    # Conta chaves expiradas antes de deletar
    expired_count = conn.execute('SELECT COUNT(*) FROM keys WHERE expires_at < datetime("now")').fetchone()[0]
    
    # Deleta chaves expiradas
    conn.execute('DELETE FROM keys WHERE expires_at < datetime("now")')
    conn.commit()
    conn.close()
    
    return jsonify({
        'success': True,
        'message': f'{expired_count} chave(s) expirada(s) removida(s)'
    })

@app.route('/api/bot/list-keys')
def bot_list_keys():
    """Lista todas as chaves (usado pelo bot)"""
    conn = get_db_connection()
    
    keys = conn.execute('''
        SELECT key_code, duration_hours, created_at, expires_at, is_active, is_paused, 
               first_login_at IS NOT NULL as in_use, created_by
        FROM keys
        ORDER BY created_at DESC
    ''').fetchall()
    
    conn.close()
    
    keys_list = []
    for key in keys:
        keys_list.append({
            'key_code': key['key_code'],
            'duration_hours': key['duration_hours'],
            'created_at': key['created_at'],
            'expires_at': key['expires_at'],
            'is_active': bool(key['is_active']),
            'is_paused': bool(key['is_paused']),
            'in_use': bool(key['in_use']),
            'created_by': key['created_by']
        })
    
    return jsonify({'keys': keys_list})

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)
