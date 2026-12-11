"""Passo load: baixa o evento normalizado de `event-ref` (S3/MinIO), valida contra o contrato e grava /work/event.json.

Uso: EVENT_ID=<id> EVENT_REF=s3://<bucket>/events/<sha256>.json LAB_TRACEPARENT=<w3c> python -m steps.triage.load
S3_ENDPOINT, S3_ACCESS_KEY e S3_SECRET_KEY vêm de Secret; S3_SECURE=0 para MinIO sem TLS.
O `dataref` (corpo bruto do emissor) nunca é lido aqui nem em passo nenhum (D-22, D-42).
O `traceparent` é o do parâmetro do Workflow: uma entrega duplicada sobrescreve o evento guardado com outro traceparent.
"""

import json
import os
import re

from steps.common import die, validate
from steps.triage.io import work_dir, write_json

REF = re.compile(r"^s3://([a-z0-9][a-z0-9.-]*)/(.+)$")
# Mesmo teto do corpo bruto no intake-adapter (INTAKE_MAX_BODY): um evento normalizado nunca passa disso.
MAX_EVENT_BYTES = 262144


def minio_reader():
    from minio import Minio

    secure = os.environ.get("S3_SECURE", "1") == "1"
    client = Minio(
        os.environ["S3_ENDPOINT"],
        access_key=os.environ["S3_ACCESS_KEY"],
        secret_key=os.environ["S3_SECRET_KEY"],
        secure=secure,
        # Região fixa (a padrão do MinIO): sem ela o cliente pede GetBucketLocation, que o usuário só-leitura não tem.
        region="us-east-1",
    )

    def read(bucket, key):
        resp = client.get_object(bucket, key)
        try:
            return resp.read(MAX_EVENT_BYTES + 1)
        finally:
            resp.close()
            resp.release_conn()

    return read


def fetch_event(ref, event_id, traceparent, read):
    """O evento de `ref`, com o traceparent do parâmetro, validado; ValueError se não vale."""
    m = REF.match(ref)
    if not m:
        raise ValueError(f"event-ref inválido: {ref!r}")
    raw = read(*m.groups())
    if len(raw) > MAX_EVENT_BYTES:
        raise ValueError(f"evento maior que {MAX_EVENT_BYTES} bytes")
    try:
        event = json.loads(raw)
    except ValueError as e:
        raise ValueError(f"evento não é JSON: {e}") from None
    if not isinstance(event, dict) or event.get("id") != event_id:
        raise ValueError("o evento guardado não é o de event-id")
    return validate({**event, "traceparent": traceparent}, "alert-event")


def main(work=None, read=None):
    work = work or work_dir()
    try:
        event = fetch_event(os.environ.get("EVENT_REF", ""), os.environ.get("EVENT_ID", ""), os.environ.get("LAB_TRACEPARENT", ""), read or minio_reader())
    except (ValueError, OSError) as e:
        die(f"load: {e}")
    write_json(work, "event.json", event)


if __name__ == "__main__":
    main()
