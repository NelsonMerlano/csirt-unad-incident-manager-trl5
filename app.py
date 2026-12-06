import os
import uuid
import hashlib
import json
import hmac
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_from_directory, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')
if not app.config['SECRET_KEY']:
    raise RuntimeError("ERROR CRÍTICO DE SEGURIDAD: La variable de entorno SECRET_KEY no está definida.")

database_url = os.environ.get('DATABASE_URL')
if not database_url:
    raise RuntimeError("ERROR CRÍTICO: La variable DATABASE_URL (PostgreSQL) no está configurada en .env.")

app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads_evidencias')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # Límite 16 MB por archivo

# Zona horaria con la que se interpretan las fechas capturadas en el formulario (datetime-local no trae zona)
APP_TZ = ZoneInfo(os.environ.get('APP_TIMEZONE', 'America/Bogota'))

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = "Acceso restringido. Inicie sesión con credenciales autorizadas del CSIRT."
login_manager.login_message_category = "warning"


@app.template_filter('from_json')
def from_json_filter(value):
    try:
        return json.loads(value) if value else []
    except Exception:
        return []


# Catálogos estrictos validados en servidor
ALLOWED_CATEGORIES = {
    'Phishing': {
        'severity': 'Medio (P3)',
        'sla_resp_min': 120,
        'sla_cont_min': 720,
        'playbook': [
            "1. Aislar y extraer encabezados completos (.eml) del correo sospechoso.",
            "2. Verificar reputación de URLs y dominios remitentes en fuentes OSINT/CTI.",
            "3. Bloquear remitente y dominios maliciosos en el gateway de correo institucional.",
            "4. Identificar usuarios que hicieron clic y forzar restablecimiento de credenciales."
        ]
    },
    'Malware': {
        'severity': 'Crítico (P1)',
        'sla_resp_min': 15,
        'sla_cont_min': 120,
        'playbook': [
            "1. Aislar inmediatamente de la red el host o servidor LMS afectado.",
            "2. Capturar volcado de memoria RAM y calcular hash SHA-256 del binario malicioso.",
            "3. Terminar procesos maliciosos y eliminar tareas programadas o persistencia.",
            "4. Restaurar servicio desde respaldo íntegro verificado y monitorear tráfico."
        ]
    },
    'Vulnerabilidad Web': {
        'severity': 'Alto (P2)',
        'sla_resp_min': 30,
        'sla_cont_min': 240,
        'playbook': [
            "1. Analizar logs del servidor web/WAF para identificar vectores SQLi/XSS.",
            "2. Aplicar regla de bloqueo temporal en WAF para las IPs y payloads detectados.",
            "3. Validar integridad de la base de datos académica y revisar cuentas privilegiadas.",
            "4. Desplegar parche de sanitización de entradas en el código fuente."
        ]
    },
    'Suplantación de Identidad': {
        'severity': 'Alto (P2)',
        'sla_resp_min': 30,
        'sla_cont_min': 240,
        'playbook': [
            "1. Suspender preventivamente la cuenta institucional comprometida.",
            "2. Revocar tokens de sesión activos en el Campus Virtual y correo.",
            "3. Auditar registros de inicio de sesión (IP origen, geolocalización, User-Agent).",
            "4. Habilitar MFA obligatorio y notificar al titular de la cuenta."
        ]
    }
}

ALLOWED_CATEGORIES['Reconocimiento / Fuerza Bruta'] = {
    'severity': 'Bajo (P4)',
    'sla_resp_min': 480,
    'sla_cont_min': 1440,
    'playbook': [
        "1. Correlacionar en firewall/SIEM las IPs origen de escaneos o intentos fallidos de autenticación.",
        "2. Verificar que ningún intento haya resultado en autenticación exitosa (revisar logs de acceso).",
        "3. Aplicar bloqueo temporal o limitación de tasa (rate limiting) a las IPs origen.",
        "4. Documentar indicadores (IP, puertos, cuentas objetivo) y ajustar reglas de detección."
    ]
}

# Matriz de severidad del documento maestro: 4 niveles con SLA de respuesta y contención (minutos)
SEVERITY_LEVELS = {
    'Crítico (P1)': {'sla_resp_min': 15, 'sla_cont_min': 120},
    'Alto (P2)': {'sla_resp_min': 30, 'sla_cont_min': 240},
    'Medio (P3)': {'sla_resp_min': 120, 'sla_cont_min': 720},
    'Bajo (P4)': {'sla_resp_min': 480, 'sla_cont_min': 1440},
}
for _cat, _cfg in ALLOWED_CATEGORIES.items():
    _lvl = SEVERITY_LEVELS[_cfg['severity']]  # falla al iniciar si una categoría usa un nivel no definido
    assert (_cfg['sla_resp_min'], _cfg['sla_cont_min']) == (_lvl['sla_resp_min'], _lvl['sla_cont_min']), _cat

ALLOWED_STATUSES = {'Abierto', 'En Atención', 'Contenido', 'Cerrado'}
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'log', 'csv', 'json', 'eml', 'pcap', 'zip'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# --- MODELOS RELACIONALES POSTGRESQL ---

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(40), default='Analista CSIRT', nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Incident(db.Model):
    __tablename__ = 'incidents'
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(30), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(60), nullable=False)
    severity = db.Column(db.String(30), nullable=False)
    status = db.Column(db.String(30), default='Abierto', nullable=False)
    source_ip = db.Column(db.String(45), nullable=True)
    affected_asset = db.Column(db.String(120), nullable=False)
    environment_mode = db.Column(db.String(20), default='O2_CIROP', nullable=False)  # O1_MANUAL o O2_CIROP

    # Marcas de tiempo precisas para MTTD y MTTR
    occurred_at = db.Column(db.DateTime(timezone=True), nullable=False)
    detected_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    closed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    sla_deadline = db.Column(db.DateTime(timezone=True), nullable=False)

    # Estado del Playbook SOP (JSON con lista de booleanos)
    playbook_steps = db.Column(db.Text, nullable=False)
    playbook_completed = db.Column(db.Text, nullable=False)

    created_by = db.Column(db.String(80), nullable=False)
    evidences = db.relationship('Evidence', backref='incident', lazy=True, cascade="all, delete-orphan")
    audit_logs = db.relationship('AuditLog', backref='incident', lazy=True, cascade="all, delete-orphan")

    @property
    def mttd_minutes(self):
        if self.occurred_at and self.detected_at:
            delta = (self.detected_at - self.occurred_at).total_seconds() / 60.0
            return round(max(delta, 0.0), 2)
        return 0.0

    @property
    def mttr_minutes(self):
        if self.detected_at and self.closed_at:
            delta = (self.closed_at - self.detected_at).total_seconds() / 60.0
            return round(max(delta, 0.0), 2)
        return None

    def is_playbook_complete(self):
        completed = json.loads(self.playbook_completed)
        return all(completed) and len(completed) > 0


class Evidence(db.Model):
    __tablename__ = 'evidences'
    id = db.Column(db.Integer, primary_key=True)
    evidence_uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    incident_id = db.Column(db.Integer, db.ForeignKey('incidents.id'), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), unique=True, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    file_size_bytes = db.Column(db.Integer, nullable=False)
    uploaded_by = db.Column(db.String(80), nullable=False)
    uploaded_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey('incidents.id'), nullable=False)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(120), nullable=False)
    details = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def log_audit(incident_id, actor, action, details):
    entry = AuditLog(incident_id=incident_id, actor=actor, action=action, details=details)
    db.session.add(entry)


# --- RUTAS DE AUTENTICACIÓN ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash(f"Bienvenido al portal CIROP (TRL 5), {user.username}.", "success")
            return redirect(url_for('dashboard'))
        flash("Credenciales inválidas. Verifique usuario y contraseña.", "danger")
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Sesión cerrada correctamente.", "info")
    return redirect(url_for('login'))


# --- RUTAS OPERATIVAS PROTEGIDAS ---

@app.route('/')
@login_required
def dashboard():
    incidents = Incident.query.order_by(Incident.detected_at.desc()).all()
    o2_incidents = [i for i in incidents if i.environment_mode == 'O2_CIROP']

    mttd_vals = [i.mttd_minutes for i in o2_incidents]
    mttr_vals = [i.mttr_minutes for i in o2_incidents if i.mttr_minutes is not None]

    avg_mttd = round(sum(mttd_vals) / len(mttd_vals), 2) if mttd_vals else 0.0
    avg_mttr = round(sum(mttr_vals) / len(mttr_vals), 2) if mttr_vals else 0.0

    return render_template(
        'dashboard.html',
        incidents=incidents,
        avg_mttd=avg_mttd,
        avg_mttr=avg_mttr,
        total_count=len(incidents),
        closed_count=len([i for i in incidents if i.status == 'Cerrado']),
        categories=ALLOWED_CATEGORIES
    )


@app.route('/incidents/create', methods=['POST'])
@login_required
def create_incident():
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    category = request.form.get('category', '').strip()
    affected_asset = request.form.get('affected_asset', '').strip()
    source_ip = request.form.get('source_ip', '').strip()
    occurred_at_str = request.form.get('occurred_at', '').strip()

    # Validación estricta en servidor (impide campos vacíos o categorías no previstas)
    if not title or not description or not affected_asset:
        flash("Error de validación: Título, descripción y activo afectado son obligatorios.", "danger")
        return redirect(url_for('dashboard'))

    if category not in ALLOWED_CATEGORIES:
        flash(f"Error de validación: Categoría '{category}' no permitida en la taxonomía CSIRT.", "danger")
        return redirect(url_for('dashboard'))

    now_utc = datetime.now(timezone.utc)
    # La fecha de ocurrencia es obligatoria: sin ella el MTTD no es una medición válida
    if not occurred_at_str:
        flash("Error de validación: La fecha y hora de ocurrencia es obligatoria para calcular el MTTD.", "danger")
        return redirect(url_for('dashboard'))
    try:
        occurred_at = datetime.fromisoformat(occurred_at_str)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=APP_TZ)
        occurred_at = occurred_at.astimezone(timezone.utc)
        if occurred_at > now_utc:
            flash("Error de validación: La fecha de ocurrencia no puede ser futura.", "danger")
            return redirect(url_for('dashboard'))
    except ValueError:
        flash("Formato de fecha de ocurrencia inválido (use ISO-8601).", "danger")
        return redirect(url_for('dashboard'))

    cat_cfg = ALLOWED_CATEGORIES[category]
    steps = cat_cfg['playbook']
    sla_deadline = now_utc + timedelta(minutes=cat_cfg['sla_cont_min'])
    code = f"INC-{now_utc.strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}"

    inc = Incident(
        code=code,
        title=title,
        description=description,
        category=category,
        severity=cat_cfg['severity'],
        status='Abierto',
        source_ip=source_ip,
        affected_asset=affected_asset,
        occurred_at=occurred_at,
        detected_at=now_utc,
        sla_deadline=sla_deadline,
        playbook_steps=json.dumps(steps, ensure_ascii=False),
        playbook_completed=json.dumps([False] * len(steps)),
        created_by=current_user.username
    )
    db.session.add(inc)
    db.session.flush()
    log_audit(inc.id, current_user.username, "CREACIÓN_INCIDENTE", f"Incidente {code} registrado en categoría {category} ({cat_cfg['severity']}).")
    db.session.commit()

    flash(f"Incidente {code} registrado con severidad {cat_cfg['severity']}.", "success")
    return redirect(url_for('dashboard'))


@app.route('/incidents/<int:incident_id>/update', methods=['POST'])
@login_required
def update_incident(incident_id):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        abort(404)

    new_status = request.form.get('status', '').strip()
    if new_status not in ALLOWED_STATUSES:
        flash("Estado inválido.", "danger")
        return redirect(url_for('dashboard'))

    steps = json.loads(inc.playbook_steps)
    updated_completed = []
    for idx in range(len(steps)):
        updated_completed.append(request.form.get(f'step_{idx}') == 'on')

    inc.playbook_completed = json.dumps(updated_completed)

    # Bloqueo estricto: No permite cerrar el incidente sin completar el 100% del Playbook SOP
    if new_status == 'Cerrado' and not all(updated_completed):
        flash("BLOQUEO DE SEGURIDAD SOP: No puede cerrar el incidente hasta ejecutar y verificar todos los pasos del Playbook.", "danger")
        log_audit(inc.id, current_user.username, "INTENTO_CIERRE_BLOQUEADO", "Intento de cierre rechazado por Playbook incompleto.")
        db.session.commit()
        return redirect(url_for('dashboard'))

    now_utc = datetime.now(timezone.utc)
    if new_status in {'En Atención', 'Contenido', 'Cerrado'} and not inc.started_at:
        inc.started_at = now_utc

    if new_status == 'Cerrado' and not inc.closed_at:
        inc.closed_at = now_utc

    old_status = inc.status
    inc.status = new_status
    log_audit(inc.id, current_user.username, "ACTUALIZACIÓN_ESTADO", f"Estado cambiado de '{old_status}' a '{new_status}'. Pasos completados: {sum(updated_completed)}/{len(steps)}.")
    db.session.commit()

    flash(f"Incidente {inc.code} actualizado a estado '{new_status}'.", "success")
    return redirect(url_for('dashboard'))


@app.route('/incidents/<int:incident_id>/evidence', methods=['POST'])
@login_required
def upload_evidence(incident_id):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        abort(404)

    if 'file' not in request.files:
        flash("No se adjuntó ningún archivo.", "danger")
        return redirect(url_for('dashboard'))

    file = request.files['file']
    if file.filename == '':
        flash("Seleccione un archivo válido.", "danger")
        return redirect(url_for('dashboard'))

    if not allowed_file(file.filename):
        flash("Extensión de archivo no permitida por política forense.", "danger")
        return redirect(url_for('dashboard'))

    orig_name = secure_filename(file.filename)
    file_bytes = file.read()
    if len(file_bytes) == 0:
        flash("El archivo está vacío.", "danger")
        return redirect(url_for('dashboard'))

    # Identificador único UUIDv4 en disco para impedir sobrescrituras entre archivos homónimos
    ev_uuid = str(uuid.uuid4())
    ext = orig_name.rsplit('.', 1)[1].lower()
    stored_name = f"{ev_uuid}.{ext}"
    sha256_digest = hashlib.sha256(file_bytes).hexdigest()

    dest_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)
    with open(dest_path, 'wb') as f:
        f.write(file_bytes)

    ev = Evidence(
        evidence_uuid=ev_uuid,
        incident_id=inc.id,
        original_filename=orig_name,
        stored_filename=stored_name,
        sha256_hash=sha256_digest,
        file_size_bytes=len(file_bytes),
        uploaded_by=current_user.username
    )
    db.session.add(ev)
    log_audit(
        inc.id,
        current_user.username,
        "CUSTODIA_EVIDENCIA",
        f"Archivo '{orig_name}' preservado con UUID {ev_uuid} y huella SHA-256: {sha256_digest}."
    )
    db.session.commit()

    flash(f"Evidencia preservada con UUID {ev_uuid[:8]}... y hash SHA-256 verificado.", "success")
    return redirect(url_for('dashboard'))


@app.route('/evidences/<evidence_uuid>/download')
@login_required
def download_evidence(evidence_uuid):
    ev = Evidence.query.filter_by(evidence_uuid=evidence_uuid).first_or_404()
    log_audit(ev.incident_id, current_user.username, "ACCESO_EVIDENCIA", f"Descarga auditable de evidencia UUID {ev.evidence_uuid} ({ev.original_filename}).")
    db.session.commit()
    return send_from_directory(app.config['UPLOAD_FOLDER'], ev.stored_filename, as_attachment=True, download_name=ev.original_filename)


# --- API WEBHOOK AUTENTICADA PARA SIMULADOR DE CYBER RANGE ---

@app.route('/api/webhook/alert', methods=['POST'])
def webhook_alert():
    api_token = request.headers.get('X-CIROP-TOKEN', '')
    # Token de integración independiente de SECRET_KEY (que firma las sesiones de Flask)
    expected_token = os.environ.get('CIROP_API_TOKEN', '')
    if not expected_token or not api_token or not hmac.compare_digest(api_token, expected_token):
        return jsonify({"error": "No autorizado. Token inválido."}), 401

    data = request.get_json(silent=True) or {}
    category = data.get('category', '')
    title = data.get('title', '').strip()
    description = data.get('description', '').strip()
    affected_asset = data.get('affected_asset', '').strip()
    source_ip = data.get('source_ip', '0.0.0.0').strip()
    occurred_at_str = data.get('occurred_at')
    detected_at_str = data.get('detected_at')
    closed_at_str = data.get('closed_at')
    env_mode = data.get('environment_mode', 'O2_CIROP')

    if category not in ALLOWED_CATEGORIES or not title or not affected_asset:
        return jsonify({"error": "Payload inválido o categoría no reconocida."}), 400
    if not occurred_at_str:
        return jsonify({"error": "El campo occurred_at (ISO-8601) es obligatorio para calcular el MTTD."}), 400
    if env_mode not in {'O1_MANUAL', 'O2_CIROP'}:
        return jsonify({"error": "environment_mode debe ser O1_MANUAL u O2_CIROP."}), 400

    def _parse(ts):
        dt = datetime.fromisoformat(ts)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)

    now_utc = datetime.now(timezone.utc)
    try:
        occurred_at = _parse(occurred_at_str)
        detected_at = _parse(detected_at_str) if detected_at_str else now_utc
        closed_at = _parse(closed_at_str) if closed_at_str else None
    except ValueError:
        return jsonify({"error": "Formato de fecha inválido (use ISO-8601)."}), 400
    if occurred_at > detected_at or (closed_at and closed_at < detected_at):
        return jsonify({"error": "Secuencia temporal inválida: occurred_at <= detected_at <= closed_at."}), 400

    cat_cfg = ALLOWED_CATEGORIES[category]
    steps = cat_cfg['playbook']
    code = f"SIM-{detected_at.strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}"

    inc = Incident(
        code=code,
        title=title,
        description=description or "Evento inyectado desde Cyber Range.",
        category=category,
        severity=cat_cfg['severity'],
        status='Cerrado' if closed_at else 'Abierto',
        source_ip=source_ip,
        affected_asset=affected_asset,
        environment_mode=env_mode,
        occurred_at=occurred_at,
        detected_at=detected_at,
        started_at=detected_at + timedelta(seconds=15) if closed_at else None,
        closed_at=closed_at,
        sla_deadline=detected_at + timedelta(minutes=cat_cfg['sla_cont_min']),
        playbook_steps=json.dumps(steps, ensure_ascii=False),
        playbook_completed=json.dumps([True] * len(steps) if closed_at else [False] * len(steps)),
        created_by="CyberRange_Telemetry"
    )
    db.session.add(inc)
    db.session.flush()
    log_audit(inc.id, "CyberRange_Telemetry", "INGESTA_WEBHOOK", f"Evento experimental {code} ({env_mode}) registrado.")
    db.session.commit()

    return jsonify({
        "status": "ok",
        "code": inc.code,
        "mttd_minutes": inc.mttd_minutes,
        "mttr_minutes": inc.mttr_minutes
    }), 201


def init_database():
    with app.app_context():
        db.create_all()
        admin_user = os.environ.get('ADMIN_USERNAME', 'analista_csirt')
        admin_pass = os.environ.get('ADMIN_PASSWORD')
        if not User.query.filter_by(username=admin_user).first():
            if not admin_pass:
                raise RuntimeError("Defina ADMIN_PASSWORD en .env para crear el usuario inicial (no hay contraseña por defecto).")
            u = User(username=admin_user, role='Líder CSIRT')
            u.set_password(admin_pass)
            db.session.add(u)
            db.session.commit()


if __name__ == '__main__':
    init_database()
    app.run(host='127.0.0.1', port=5000, debug=False)