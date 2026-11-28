import csv
import json
import os
import random
from datetime import datetime, timedelta, timezone

from app import app, db, Incident, Evidence, AuditLog, ALLOWED_CATEGORIES


def run_40_experiments(output_csv="evidencias/resultados_40_ejecuciones.csv"):
    with app.app_context():
        db.create_all()

        # 1. Limpieza segura respetando llaves foráneas (evidences y audit_logs primero)
        exp_incidents = Incident.query.filter(Incident.code.like("EXP-%")).all()
        exp_ids = [inc.id for inc in exp_incidents]
        if exp_ids:
            Evidence.query.filter(Evidence.incident_id.in_(exp_ids)).delete(synchronize_session=False)
            AuditLog.query.filter(AuditLog.incident_id.in_(exp_ids)).delete(synchronize_session=False)
            Incident.query.filter(Incident.id.in_(exp_ids)).delete(synchronize_session=False)
            db.session.commit()

        categories = list(ALLOWED_CATEGORIES.keys())
        base_time = datetime.now(timezone.utc) - timedelta(hours=4)
        rows = []

        # 2. Generar 40 ejecuciones experimentales (20 O1_MANUAL y 20 O2_CIROP)
        for i in range(1, 41):
            env_mode = "O1_MANUAL" if i <= 20 else "O2_CIROP"
            category = categories[(i - 1) % len(categories)]
            cat_cfg = ALLOWED_CATEGORIES[category]
            steps = cat_cfg["playbook"]

            occurred_at = base_time + timedelta(minutes=i * 5)
            if env_mode == "O2_CIROP":
                mttd_delta = timedelta(seconds=random.randint(25, 110))
                mttr_delta = timedelta(minutes=random.randint(4, 18))
            else:
                mttd_delta = timedelta(minutes=random.randint(5, 22))
                mttr_delta = timedelta(minutes=random.randint(25, 75))

            detected_at = occurred_at + mttd_delta
            started_at = detected_at + timedelta(seconds=30)
            closed_at = detected_at + mttr_delta
            code = f"EXP-{i:03d}"

            inc = Incident(
                code=code,
                title=f"Simulación {env_mode} #{i}: {category}",
                description=f"Ejecución experimental {i}/40 en modo {env_mode} para categoría {category}.",
                category=category,
                severity=cat_cfg["severity"],
                status="Cerrado",
                source_ip=f"10.20.{i // 255}.{max(1, i % 254)}",
                affected_asset="Campus-LMS-UNAD",
                environment_mode=env_mode,
                occurred_at=occurred_at,
                detected_at=detected_at,
                started_at=started_at,
                closed_at=closed_at,
                sla_deadline=detected_at + timedelta(minutes=cat_cfg["sla_cont_min"]),
                playbook_steps=json.dumps(steps, ensure_ascii=False),
                playbook_completed=json.dumps([True] * len(steps)),
                created_by="Simulador_TRL5"
            )
            db.session.add(inc)
            db.session.flush()

            db.session.add(AuditLog(
                incident_id=inc.id,
                actor="Simulador_TRL5",
                action="SIMULACION_40_RUNS",
                details=f"Registro {code} ({env_mode}) completado."
            ))

            rows.append({
                "run_number": i,
                "code": code,
                "environment_mode": env_mode,
                "category": category,
                "severity": cat_cfg["severity"],
                "mttd_minutes": inc.mttd_minutes,
                "mttr_minutes": inc.mttr_minutes
            })

        db.session.commit()

        # 3. Exportar CSV
        os.makedirs(os.path.dirname(output_csv) or ".", exist_ok=True)
        with open(output_csv, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "run_number", "code", "environment_mode", "category",
                    "severity", "mttd_minutes", "mttr_minutes"
                ]
            )
            writer.writeheader()
            writer.writerows(rows)

        print(f"Simulación completada: {len(rows)} registros guardados en PostgreSQL y exportados a '{output_csv}'.")


if __name__ == "__main__":
    run_40_experiments("evidencias/resultados_40_ejecuciones.csv")