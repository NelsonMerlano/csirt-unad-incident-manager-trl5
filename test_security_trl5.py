import os
import io
import unittest
import shutil
from datetime import datetime, timedelta, timezone

# Configurar entorno de prueba aislado antes de importar app
os.environ['SECRET_KEY'] = 'test_secret_key_for_cirop_trl5_verification'
os.environ['DATABASE_URL'] = 'sqlite:///:memory:'
os.environ['ADMIN_USERNAME'] = 'tester_csirt'
os.environ['ADMIN_PASSWORD'] = 'TestPass123*'

from app import app, db, User, Incident, Evidence, init_database

class CiropSecurityTRL5Tests(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        app.config['UPLOAD_FOLDER'] = 'test_uploads'
        os.makedirs('test_uploads', exist_ok=True)
        self.client = app.test_client()
        init_database()

    def tearDown(self):
        with app.app_context():
            db.session.remove()
            db.drop_all()
        if os.path.exists('test_uploads'):
            shutil.rmtree('test_uploads', ignore_errors=True)

    def login(self):
        return self.client.post('/login', data={
            'username': 'tester_csirt',
            'password': 'TestPass123*'
        }, follow_redirects=True)

    def test_1_unauthenticated_access_blocked(self):
        res = self.client.get('/', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.headers['Location'])

    def test_2_server_side_validation_rejects_empty_and_invalid_category(self):
        self.login()
        res = self.client.post('/incidents/create', data={
            'title': '',
            'description': 'Prueba',
            'category': 'CategoriaInventada',
            'affected_asset': 'moodle'
        }, follow_redirects=True)
        self.assertIn(b'Error de validaci', res.data)

    def test_3_cannot_close_incident_without_completing_playbook(self):
        self.login()
        self.client.post('/incidents/create', data={
            'title': 'Ataque Phishing Prueba',
            'description': 'Correo malicioso detectado',
            'category': 'Phishing',
            'affected_asset': 'correo.unad.edu.co'
        })
        with app.app_context():
            inc = Incident.query.first()
            inc_id = inc.id

        # Intentar cerrar sin marcar los pasos
        res = self.client.post(f'/incidents/{inc_id}/update', data={'status': 'Cerrado'}, follow_redirects=True)
        self.assertIn(b'BLOQUEO DE SEGURIDAD SOP', res.data)
        with app.app_context():
            inc = db.session.get(Incident, inc_id)
            self.assertNotEqual(inc.status, 'Cerrado')

    def test_4_homonymous_evidence_files_do_not_overwrite(self):
        self.login()
        # Crear dos incidentes
        for i in range(2):
            self.client.post('/incidents/create', data={
                'title': f'Incidente {i}',
                'description': 'Desc',
                'category': 'Malware',
                'affected_asset': 'lms'
            })
        with app.app_context():
            incs = Incident.query.all()
            id1, id2 = incs[0].id, incs[1].id

        # Subir archivo con el MISMO nombre ("evidencia.log") pero distinto contenido a cada incidente
        self.client.post(f'/incidents/{id1}/evidence', data={
            'file': (io.BytesIO(b"Contenido forense incidente 1"), 'evidencia.log')
        }, content_type='multipart/form-data')

        self.client.post(f'/incidents/{id2}/evidence', data={
            'file': (io.BytesIO(b"Contenido forense diferente incidente 2"), 'evidencia.log')
        }, content_type='multipart/form-data')

        with app.app_context():
            evs = Evidence.query.all()
            self.assertEqual(len(evs), 2)
            self.assertNotEqual(evs[0].stored_filename, evs[1].stored_filename)
            self.assertNotEqual(evs[0].sha256_hash, evs[1].sha256_hash)

    def test_5_mttd_calculated_from_occurrence_time(self):
        with app.app_context():
            t_occ = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
            t_det = datetime(2026, 11, 20, 10, 5, 30, tzinfo=timezone.utc)
            inc = Incident(
                code='TEST-MTTD',
                title='Test MTTD',
                description='Desc',
                category='Phishing',
                severity='Medio (P3)',
                affected_asset='mail',
                occurred_at=t_occ,
                detected_at=t_det,
                sla_deadline=t_det + timedelta(hours=2),
                playbook_steps='["Paso 1"]',
                playbook_completed='[false]',
                created_by='tester'
            )
            self.assertEqual(inc.mttd_minutes, 5.5)

if __name__ == '__main__':
    unittest.main()
