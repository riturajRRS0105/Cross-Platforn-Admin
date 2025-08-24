from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import sqlite3
import csv
import json
from datetime import datetime, timedelta
import os
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
from functools import wraps
import io

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Configuration
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
app.config['DATABASE'] = 'system_health.db'
app.config['TOKEN_EXPIRATION'] = 3600  # 1 hour

# Database initialization
def init_db():
    with sqlite3.connect(app.config['DATABASE']) as conn:
        cursor = conn.cursor()
        
        # Create machines table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS machines (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                os_version TEXT NOT NULL,
                ip_address TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create health_checks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                disk_encrypted INTEGER DEFAULT 0,
                os_up_to_date INTEGER DEFAULT 0,
                antivirus_installed INTEGER DEFAULT 0,
                antivirus_status TEXT DEFAULT 'unknown',
                sleep_timeout INTEGER DEFAULT 0,
                cpu_usage REAL DEFAULT 0,
                memory_usage REAL DEFAULT 0,
                disk_usage REAL DEFAULT 0,
                status TEXT DEFAULT 'unknown',
                FOREIGN KEY (machine_id) REFERENCES machines (id)
            )
        ''')
        
        # Create users table for authentication
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create indexes for better performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_machine_id ON health_checks (machine_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON health_checks (timestamp)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_status ON health_checks (status)')
        
        # Insert default admin user if not exists
        cursor.execute('SELECT COUNT(*) FROM users WHERE username = ?', ('admin',))
        if cursor.fetchone()[0] == 0:
            password_hash = generate_password_hash('admin123')
            cursor.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', 
                          ('admin', password_hash))
        
        conn.commit()

# Initialize database on startup
init_db()

# Authentication decorator
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401
            
        try:
            # Remove 'Bearer ' prefix if present
            if token.startswith('Bearer '):
                token = token[7:]
            
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user = data['username']
        except:
            return jsonify({'message': 'Token is invalid!'}), 401
            
        return f(current_user, *args, **kwargs)
        
    return decorated

# Helper function to get database connection
def get_db_connection():
    conn = sqlite3.connect(app.config['DATABASE'])
    conn.row_factory = sqlite3.Row
    return conn

# Helper function to determine system status
def determine_status(check_data):
    issues = []
    
    if not check_data['disk_encrypted']:
        issues.append('disk_not_encrypted')
    if not check_data['os_up_to_date']:
        issues.append('os_outdated')
    if not check_data['antivirus_installed'] or check_data['antivirus_status'] != 'active':
        issues.append('antivirus_issue')
    if check_data['sleep_timeout'] > 10:
        issues.append('sleep_timeout_high')
    
    if not issues:
        return 'healthy'
    elif any(issue in ['disk_not_encrypted', 'antivirus_issue'] for issue in issues):
        return 'critical'
    else:
        return 'warning'

# API Routes

# Login endpoint
@app.route('/api/login', methods=['POST'])
def login():
    auth = request.get_json()
    
    if not auth or not auth.get('username') or not auth.get('password'):
        return jsonify({'message': 'Could not verify'}), 401
        
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (auth['username'],)).fetchone()
    conn.close()
    
    if not user or not check_password_hash(user['password_hash'], auth['password']):
        return jsonify({'message': 'Invalid credentials'}), 401
        
    token = jwt.encode({
        'username': user['username'],
        'exp': datetime.utcnow() + timedelta(seconds=app.config['TOKEN_EXPIRATION'])
    }, app.config['SECRET_KEY'])
    
    return jsonify({'token': token})

# Endpoint to receive system health data from clients
@app.route('/api/report', methods=['POST'])
def receive_report():
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
            
        # Validate required fields
        required_fields = ['machine_id', 'name', 'os', 'os_version', 'disk_encrypted', 
                          'os_up_to_date', 'antivirus_installed', 'sleep_timeout']
        for field in required_fields:
            if field not in data:
                return jsonify({'error': f'Missing field: {field}'}), 400
        
        conn = get_db_connection()
        
        # Check if machine exists, if not create it
        machine = conn.execute('SELECT * FROM machines WHERE id = ?', (data['machine_id'],)).fetchone()
        if not machine:
            conn.execute('''
                INSERT INTO machines (id, name, os, os_version, ip_address)
                VALUES (?, ?, ?, ?, ?)
            ''', (data['machine_id'], data['name'], data['os'], data['os_version'], 
                 data.get('ip_address', '')))
        
        # Determine system status
        status = determine_status({
            'disk_encrypted': data['disk_encrypted'],
            'os_up_to_date': data['os_up_to_date'],
            'antivirus_installed': data['antivirus_installed'],
            'antivirus_status': data.get('antivirus_status', 'unknown'),
            'sleep_timeout': data.get('sleep_timeout', 0)
        })
        
        # Insert health check data
        conn.execute('''
            INSERT INTO health_checks 
            (machine_id, disk_encrypted, os_up_to_date, antivirus_installed, 
             antivirus_status, sleep_timeout, cpu_usage, memory_usage, 
             disk_usage, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            data['machine_id'],
            data['disk_encrypted'],
            data['os_up_to_date'],
            data['antivirus_installed'],
            data.get('antivirus_status', 'unknown'),
            data.get('sleep_timeout', 0),
            data.get('cpu_usage', 0),
            data.get('memory_usage', 0),
            data.get('disk_usage', 0),
            status
        ))
        
        conn.commit()
        conn.close()
        
        return jsonify({'message': 'Report received successfully', 'status': status}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Get all machines with their latest status
@app.route('/api/machines', methods=['GET'])
@token_required
def get_machines(current_user):
    try:
        # Get query parameters for filtering
        os_filter = request.args.get('os')
        status_filter = request.args.get('status')
        search_term = request.args.get('search', '')
        
        conn = get_db_connection()
        
        # Build query with optional filters
        query = '''
            SELECT m.*, 
                   hc.timestamp as last_check_in,
                   hc.disk_encrypted,
                   hc.os_up_to_date,
                   hc.antivirus_installed,
                   hc.antivirus_status,
                   hc.sleep_timeout,
                   hc.cpu_usage,
                   hc.memory_usage,
                   hc.disk_usage,
                   hc.status
            FROM machines m
            INNER JOIN (
                SELECT machine_id, MAX(timestamp) as max_timestamp
                FROM health_checks
                GROUP BY machine_id
            ) latest ON m.id = latest.machine_id
            INNER JOIN health_checks hc ON m.id = hc.machine_id AND hc.timestamp = latest.max_timestamp
            WHERE 1=1
        '''
        
        params = []
        
        if os_filter:
            query += ' AND m.os = ?'
            params.append(os_filter)
            
        if status_filter:
            query += ' AND hc.status = ?'
            params.append(status_filter)
            
        if search_term:
            query += ' AND (m.name LIKE ? OR m.id LIKE ? OR m.ip_address LIKE ?)'
            params.extend([f'%{search_term}%', f'%{search_term}%', f'%{search_term}%'])
        
        query += ' ORDER BY m.name'
        
        machines = conn.execute(query, params).fetchall()
        conn.close()
        
        # Convert to list of dictionaries
        result = []
        for machine in machines:
            result.append(dict(machine))
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Get detailed history for a specific machine
@app.route('/api/machines/<machine_id>', methods=['GET'])
@token_required
def get_machine_history(current_user, machine_id):
    try:
        limit = request.args.get('limit', 100)
        
        conn = get_db_connection()
        
        # Get machine info
        machine = conn.execute('SELECT * FROM machines WHERE id = ?', (machine_id,)).fetchone()
        if not machine:
            return jsonify({'error': 'Machine not found'}), 404
        
        # Get health check history
        checks = conn.execute('''
            SELECT * FROM health_checks 
            WHERE machine_id = ? 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (machine_id, limit)).fetchall()
        
        conn.close()
        
        result = {
            'machine': dict(machine),
            'history': [dict(check) for check in checks]
        }
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Export data to CSV
@app.route('/api/export/csv', methods=['GET'])
@token_required
def export_csv(current_user):
    try:
        conn = get_db_connection()
        
        # Get latest health check for each machine
        machines = conn.execute('''
            SELECT m.*, 
                   hc.timestamp as last_check_in,
                   hc.disk_encrypted,
                   hc.os_up_to_date,
                   hc.antivirus_installed,
                   hc.antivirus_status,
                   hc.sleep_timeout,
                   hc.cpu_usage,
                   hc.memory_usage,
                   hc.disk_usage,
                   hc.status
            FROM machines m
            INNER JOIN (
                SELECT machine_id, MAX(timestamp) as max_timestamp
                FROM health_checks
                GROUP BY machine_id
            ) latest ON m.id = latest.machine_id
            INNER JOIN health_checks hc ON m.id = hc.machine_id AND hc.timestamp = latest.max_timestamp
            ORDER BY m.name
        ''').fetchall()
        
        conn.close()
        
        # Create CSV in memory
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow([
            'Machine ID', 'Name', 'OS', 'OS Version', 'IP Address',
            'Last Check-in', 'Disk Encrypted', 'OS Up to Date',
            'Antivirus Installed', 'Antivirus Status', 'Sleep Timeout',
            'CPU Usage (%)', 'Memory Usage (%)', 'Disk Usage (%)', 'Status'
        ])
        
        # Write data
        for machine in machines:
            writer.writerow([
                machine['id'],
                machine['name'],
                machine['os'],
                machine['os_version'],
                machine['ip_address'],
                machine['last_check_in'],
                'Yes' if machine['disk_encrypted'] else 'No',
                'Yes' if machine['os_up_to_date'] else 'No',
                'Yes' if machine['antivirus_installed'] else 'No',
                machine['antivirus_status'],
                f"{machine['sleep_timeout']} min",
                f"{machine['cpu_usage']}%",
                f"{machine['memory_usage']}%",
                f"{machine['disk_usage']}%",
                machine['status'].capitalize()
            ])
        
        # Create response with CSV file
        output.seek(0)
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name=f'system_health_export_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        )
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Get dashboard statistics
@app.route('/api/stats', methods=['GET'])
@token_required
def get_stats(current_user):
    try:
        conn = get_db_connection()
        
        # Get total machines
        total_machines = conn.execute('SELECT COUNT(*) FROM machines').fetchone()[0]
        
        # Get status counts from latest checks
        status_counts = conn.execute('''
            SELECT hc.status, COUNT(*) as count
            FROM health_checks hc
            INNER JOIN (
                SELECT machine_id, MAX(timestamp) as max_timestamp
                FROM health_checks
                GROUP BY machine_id
            ) latest ON hc.machine_id = latest.machine_id AND hc.timestamp = latest.max_timestamp
            GROUP BY hc.status
        ''').fetchall()
        
        # Get OS distribution
        os_distribution = conn.execute('''
            SELECT os, COUNT(*) as count
            FROM machines
            GROUP BY os
        ''').fetchall()
        
        conn.close()
        
        # Format status counts
        status_data = {row['status']: row['count'] for row in status_counts}
        
        result = {
            'total_machines': total_machines,
            'status_counts': {
                'healthy': status_data.get('healthy', 0),
                'warning': status_data.get('warning', 0),
                'critical': status_data.get('critical', 0),
                'offline': status_data.get('offline', 0)
            },
            'os_distribution': {row['os']: row['count'] for row in os_distribution},
            'last_updated': datetime.now().isoformat()
        }
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Health check endpoint
@app.route('/api/health', methods=['GET'])
def health_check():
    try:
        conn = get_db_connection()
        conn.execute('SELECT 1')
        conn.close()
        return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()}), 200
    except:
        return jsonify({'status': 'unhealthy'}), 500

if __name__ == '__main__':
    # Create database if it doesn't exist
    if not os.path.exists(app.config['DATABASE']):
        init_db()
    
    # Run the application
    app.run(debug=True, host='0.0.0.0', port=5000)

