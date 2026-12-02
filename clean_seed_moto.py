"""Fix, in place, every problem vulnerable_seed_moto.py planted (step 2 of the before/after demo).

Run it against the same moto_server AFTER vulnerable_seed_moto.py and a first scan. It
remediates the existing resources the way an admin would, so their ARNs stay the same:
the next scan shows each finding going FAIL -> PASS, the risk register marks those risks
'mitigated' and Compare Scans shows the difference.

Writes ONLY to the fake AWS at --endpoint (default http://127.0.0.1:5000). It refuses
any endpoint that is not localhost, so it can never touch a real AWS account.

Usage (PowerShell, from the CloudAudit360 folder, moto_server still running):
    .venv\\Scripts\\python clean_seed_moto.py
"""

from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlparse

import boto3
from botocore.exceptions import ClientError

HOME = "us-east-1"
SECOND = "eu-west-1"
REGIONS = (HOME, SECOND)
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--endpoint", default="http://127.0.0.1:5000", help="moto_server URL")
args = parser.parse_args()

ENDPOINT = args.endpoint.rstrip("/")
if urlparse(ENDPOINT).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit(f"Refusing to modify {ENDPOINT}: only a local moto_server is allowed.")

# Explicit fake credentials + endpoint on every client: ignores AWS_PROFILE and real keys.
session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name=HOME)


def client(service: str, region: str = HOME):
    return session.client(service, region_name=region, endpoint_url=ENDPOINT)


def step(msg: str) -> None:
    print(f"  - {msg}")


iam = client("iam")
try:
    iam.get_user(UserName="alice")
except ClientError:
    sys.exit("User 'alice' not found: run vulnerable_seed_moto.py --reset first.")
except Exception as exc:  # noqa: BLE001 - connection refused etc.
    sys.exit(f"Cannot reach moto_server at {ENDPOINT} ({exc}).")

print(f"Remediating fake AWS account at {ENDPOINT}")

# ---------------------------------------------------------------- IAM
print("IAM")
iam.update_account_password_policy(
    MinimumPasswordLength=14, RequireSymbols=True, RequireNumbers=True,
    RequireUppercaseCharacters=True, RequireLowercaseCharacters=True)
step("password policy: 14+ chars with upper, lower, numbers and symbols")


def ensure_mfa(user: str) -> None:
    if iam.list_mfa_devices(UserName=user)["MFADevices"]:
        return
    dev = iam.create_virtual_mfa_device(VirtualMFADeviceName=f"{user}-mfa")["VirtualMFADevice"]
    iam.enable_mfa_device(UserName=user, SerialNumber=dev["SerialNumber"],
                          AuthenticationCode1="123456", AuthenticationCode2="654321")


def strip_user_policies(user: str) -> None:
    for p in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
        iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        iam.delete_user_policy(UserName=user, PolicyName=name)


def policy_arn(name: str) -> str:
    return next(p["Arn"] for p in iam.list_policies(Scope="Local")["Policies"] if p["PolicyName"] == name)


for user in ("alice", "carol", "ci-deploy"):
    ensure_mfa(user)
    strip_user_policies(user)
for key in iam.list_access_keys(UserName="alice")["AccessKeyMetadata"]:
    iam.delete_access_key(UserName="alice", AccessKeyId=key["AccessKeyId"])
iam.add_user_to_group(GroupName="analysts", UserName="alice")
iam.add_user_to_group(GroupName="analysts", UserName="carol")
iam.create_group(GroupName="ci-deployers")
iam.attach_group_policy(GroupName="ci-deployers", PolicyArn=policy_arn("S3ReadReports"))
iam.add_user_to_group(GroupName="ci-deployers", UserName="ci-deploy")
step("alice, carol, ci-deploy: MFA on, direct/inline policies removed, permissions via groups")
step("alice: console user's access key deleted")

try:
    admin = iam.get_policy(PolicyArn=ADMIN_ARN)["Policy"]["Arn"]
except ClientError:  # moto started without managed policies: the vulnerable seed made a local copy
    admin = policy_arn("AdministratorAccess")
iam.create_role(RoleName="AdminRole", AssumeRolePolicyDocument=json.dumps({
    "Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{client('sts').get_caller_identity()['Account']}:user/carol"},
        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}))
iam.attach_role_policy(RoleName="AdminRole", PolicyArn=admin)
step("AdminRole (assume with MFA) replaces AdministratorAccess on users")

iam.delete_policy(PolicyArn=policy_arn("AdminStar"))
step("AdminStar (*:*) policy deleted")

# ---------------------------------------------------------------- KMS
print("KMS")
for region in REGIONS:
    kms = client("kms", region)
    for key in kms.list_keys()["Keys"]:
        if kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"].get("KeyManager") == "CUSTOMER":
            kms.enable_key_rotation(KeyId=key["KeyId"])
step("rotation on for every customer key in both regions")

# ---------------------------------------------------------------- S3
print("S3")
s3 = client("s3")
kms_home = client("kms", HOME)
home_key = next(k["KeyId"] for k in kms_home.list_keys()["Keys"]
                if "rotated" in kms_home.describe_key(KeyId=k["KeyId"])["KeyMetadata"].get("Description", ""))
PAB_ALL = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
for bucket in ("public-website-assets", "customer-exports"):
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=PAB_ALL)
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": home_key}}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
step("public-website-assets, customer-exports: public access blocked, SSE-KMS, versioning, TLS-only")

# ---------------------------------------------------------------- CloudTrail / GuardDuty
print("Logging & detection")
ct = client("cloudtrail")
ct.update_trail(Name="legacy-trail", EnableLogFileValidation=True)
ct.start_logging(Name="org-trail")
step("org-trail logging again; legacy-trail log file validation on")
for region in REGIONS:
    gd = client("guardduty", region)
    if not gd.list_detectors()["DetectorIds"]:
        gd.create_detector(Enable=True)
step(f"GuardDuty on in {HOME} and {SECOND}")

# ---------------------------------------------------------------- EC2 / VPC / EBS
print("EC2 / VPC / EBS")
for region in REGIONS:
    ec2 = client("ec2", region)
    for grp in ec2.describe_security_groups()["SecurityGroups"]:
        gid = grp["GroupId"]
        if grp["GroupName"] == "default":  # default SG: no rules at all
            if grp.get("IpPermissions"):
                ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=grp["IpPermissions"])
            if grp.get("IpPermissionsEgress"):
                ec2.revoke_security_group_egress(GroupId=gid, IpPermissions=grp["IpPermissionsEgress"])
            continue
        # Groups are emptied, not deleted, so their ARNs (and risks) carry over to the next scan.
        open_rules = [p for p in grp.get("IpPermissions", [])
                      if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))
                      and not (p.get("IpProtocol") == "tcp" and p.get("FromPort") == p.get("ToPort") == 443)]
        if open_rules:
            ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=open_rules)
        if grp["GroupName"] == "legacy-admin":
            ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}])

    logged = {fl["ResourceId"] for fl in ec2.describe_flow_logs()["FlowLogs"]}
    missing = [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"] if v["VpcId"] not in logged]
    if missing:
        ec2.create_flow_logs(ResourceIds=missing, ResourceType="VPC", TrafficType="ALL",
                             LogDestinationType="s3", LogDestination="arn:aws:s3:::audit-logs-central")
    ec2.enable_ebs_encryption_by_default()

    for snap in ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]:
        ec2.modify_snapshot_attribute(SnapshotId=snap["SnapshotId"], Attribute="createVolumePermission",
                                      OperationType="remove", GroupNames=["all"])
    for img in ec2.describe_images(Owners=["self"])["Images"]:
        if img.get("Public"):
            ec2.modify_image_attribute(ImageId=img["ImageId"], LaunchPermission={"Remove": [{"Group": "all"}]})

    # moto never stores MetadataOptions, so any running instance would FAIL the IMDSv2 check forever.
    ids = [i["InstanceId"] for r in ec2.describe_instances()["Reservations"] for i in r["Instances"]
           if i["State"]["Name"] != "terminated"]
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
step("security groups: world-open SSH/RDP/all-traffic rules removed (HTTPS kept), SSH only from 10.0.0.0/16")
step("default security groups emptied; flow logs on every VPC; EBS default encryption on everywhere")
step("public EBS snapshot and AMI made private")
step("IMDSv1 instances retired (terminated)")

# ---------------------------------------------------------------- RDS
print("RDS")
rds = client("rds", HOME)
rds.modify_db_instance(DBInstanceIdentifier="analytics-db", PubliclyAccessible=False, ApplyImmediately=True)
# Encryption can't be switched on in place. Real AWS: snapshot -> copy encrypted -> restore under the same name.
rds.delete_db_instance(DBInstanceIdentifier="customers-db", SkipFinalSnapshot=True)
rds.create_db_instance(
    DBInstanceIdentifier="customers-db", DBInstanceClass="db.t3.micro", Engine="postgres",
    MasterUsername="dbadmin", MasterUserPassword="Password123!", AllocatedStorage=20,
    StorageEncrypted=True, PubliclyAccessible=False, Tags=[{"Key": "criticality", "Value": "3"}])
step("analytics-db made private; customers-db rebuilt encrypted and private")

print(f"""
Done. Expected on the next scan: every check PASSes except
  - iam_root_mfa_enabled: moto hard-codes root MFA as off (no API can turn it on).

Scan again with the env vars from vulnerable_seed_moto.py still set:
  .venv\\Scripts\\python -m app.cli scan --region {HOME} --region {SECOND} --label fixed

Then compare the two scans and open /risks: the fixed risks show as mitigated. The IMDSv1
risks of the terminated instances stay open (a deleted asset produces no PASS to close them);
close them by hand on /risks as "avoid" to show the full workflow.
""")
