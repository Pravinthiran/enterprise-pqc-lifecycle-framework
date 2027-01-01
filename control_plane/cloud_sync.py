import os
from pathlib import Path
import boto3
from botocore.exceptions import BotoCoreError, ClientError


def get_s3_client():
    endpoint_url = os.getenv("AWS_ENDPOINT_URL", "http://localhost:4566")
    return boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID", "test"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY", "test"),
        region_name=os.getenv("AWS_DEFAULT_REGION", "us-east-1"),
    )


def sync_artifacts_to_s3(
    bucket: str = "finpay-pqc-artifacts",
    files: list[str] | None = None,
) -> dict:
    """Upload CBOM, audit ledger, and destruction receipts to S3 / Floci."""
    target_files = files or [
        "cbom.json",
        "lifecycle_audit.jsonl",
        "destruction_receipts.json",
    ]
    s3 = get_s3_client()
    uploaded, skipped, errors = [], [], []

    for fpath in target_files:
        p = Path(fpath)
        if not p.exists():
            skipped.append(fpath)
            continue
        try:
            s3.upload_file(str(p), bucket, p.name)
            uploaded.append(f"s3://{bucket}/{p.name}")
        except (BotoCoreError, ClientError) as exc:
            errors.append({"file": fpath, "error": str(exc)})

    return {"bucket": bucket, "uploaded": uploaded, "skipped": skipped, "errors": errors}


if __name__ == "__main__":
    result = sync_artifacts_to_s3()
    print("[CLOUD SYNC RESULT]", result)