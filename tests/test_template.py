"""Static rules AWS enforces at deploy time that cfn-lint and moto do not check."""

from pathlib import Path

from cfnlint.decode import decode

TEMPLATE = Path(__file__).resolve().parents[1] / "infra" / "template.yaml"


def _resources():
    template, _ = decode(str(TEMPLATE))
    return template["Resources"]


def test_sqs_policy_statements_name_exactly_one_resource():
    # Found by the first real deploy: SQS rejects statements with a resource list.
    for name, res in _resources().items():
        if res["Type"] in ("AWS::SQS::QueuePolicy", "AWS::SQS::QueueInlinePolicy"):
            for st in res["Properties"]["PolicyDocument"]["Statement"]:
                assert not isinstance(st["Resource"], list), f"{name}/{st['Sid']}"


def test_every_role_carries_the_optional_boundary():
    for name, res in _resources().items():
        if res["Type"] == "AWS::IAM::Role":
            assert "PermissionsBoundary" in res["Properties"], name
