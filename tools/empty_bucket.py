"""Delete every object version and delete marker of ONE named bucket (teardown only).

Refuses buckets that are not tagged Project=cloud-event-gateway.
  python tools/empty_bucket.py <bucket>
"""

from __future__ import annotations

import sys

import boto3


def main(bucket: str) -> int:
    s3 = boto3.client("s3")
    tags = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])}
    if tags.get("Project") != "cloud-event-gateway":
        print("refusing: bucket is not tagged Project=cloud-event-gateway", file=sys.stderr)
        return 2
    deleted = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            deleted += len(batch)
    print(f"deleted {deleted} object versions")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
