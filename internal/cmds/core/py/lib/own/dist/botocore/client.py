"""What boto3 gives for a service. S3 and the models are asked as they are asked everywhere; of the rest the answers are taken as JSON."""
import base64
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from _num import _unknown

from . import UNSIGNED, __version__
from .auth import S3SigV4Auth, SigV4Auth, _q
from .awsrequest import AWSRequest
from .config import Config
from .exceptions import ClientError, EndpointConnectionError, NoCredentialsError, NoRegionError, OperationNotPageableError, ParamValidationError, UnknownServiceError, WaiterError
from .response import StreamingBody

_services = """
abuse-signal accessanalyzer account account-access account-access-runtime acm acm-pca agent-discovery agent-registry agent-registry-control aiops amp amplify amplifybackend amplifygen3
amplifyuibuilder apigateway apigatewaymanagementapi apigatewayv2 apiportal appconfig appconfigcloudextension appconfigdata appfabric appflow appintegrations application-autoscaling
application-insights application-signals applicationcostprofiler appmesh appmonetization apprunner appstream appsync arc-region-switch arc-zonal-shift artifact assurance athena auditmanager
autoscaling autoscaling-plans b2bi backup backup-external backup-gateway backupsearch batch bcm-dashboards bcm-data-exports bcm-pricing-calculator bcm-recommended-actions bedrock
bedrock-agent bedrock-agent-runtime bedrock-agentcore bedrock-agentcore-control bedrock-data-automation bedrock-data-automation-runtime bedrock-runtime billing billingconductor braket
budgets ce chatbot chime chime-sdk-identity chime-sdk-media-pipelines chime-sdk-meetings chime-sdk-messaging chime-sdk-voice cleanrooms cleanroomsml cloud9 cloudcontrol clouddirectory
cloudextensions cloudformation cloudfront cloudfront-keyvaluestore cloudhsm cloudhsmv2 cloudsearch cloudsearchdomain cloudtrail cloudtrail-data cloudwatch cloudwatchomni coda coda-access
codeartifact codebuild codecatalyst codecommit codeconnections codedeploy codeguru-reviewer codeguru-security codeguruprofiler codepipeline codestar-connections codestar-notifications
cognito-identity cognito-idp cognito-sync comprehend comprehendmedical compute-optimizer compute-optimizer-automation config connect connect-contact-lens connectcampaigns connectcampaignsv2
connectcases connecthealth connectparticipant connectscheduling context continuum controlcatalog controltower cost-optimization-hub credentialbroker credentialbroker-control cur
customer-profiles databrew dataexchange datapipeline datasync datazone dax deadline detective devicefarm devops-agent devops-guru directconnect discovery dlm dms docdb docdb-elastic drs ds
ds-data dsql dynamodb dynamodbstreams ebs ec2 ec2-instance-connect ecr ecr-public ecs efs eks eks-auth elasticache elasticbeanstalk elb elb-proxy elbv2 elementalinference emr emr-containers
emr-serverless endusermessaging entityresolution es eventbridgev2 events evs firehose fis fms forecast forecastquery frauddetector freetier fsx gamelift gameliftstreams geo-maps geo-places
geo-routes glacier globalaccelerator glue grafana greengrass greengrassv2 groundstation guardduty health healthlake iam iam-toolbox identitystore imagebuilder importexport inspector
inspector-scan inspector2 interconnect internetmonitor invoicing iot iot-data iot-jobs-data iot-managed-integrations iotdeviceadvisor iotfleetwise iotsecuretunneling iotsitewise
iotthingsgraph iottwinmaker iotwireless ivs ivs-realtime ivschat kafka kafkaconnect kendra kendra-ranking keyspaces keyspacesstreams kinesis kinesis-video-archived-media kinesis-video-media
kinesis-video-signaling kinesis-video-webrtc-storage kinesisanalytics kinesisanalyticsv2 kinesisvideo kms lakeformation lambda lambda-core lambda-microvms lambda-web launch-wizard lex-models
lex-runtime lexv2-models lexv2-runtime license-manager license-manager-linux-subscriptions license-manager-user-subscriptions lightsail location logs lookoutequipment m2 machinelearning
macie2 mailmanager managedblockchain managedblockchain-query marketplace-agreement marketplace-catalog marketplace-deployment marketplace-discovery marketplace-entitlement
marketplace-reporting marketplacecommerceanalytics mediaconnect mediaconvert medialive mediapackage mediapackage-vod mediapackagev2 mediastore mediastore-data mediatailor medical-imaging
memorydb meteringmarketplace mgh mgn migration-hub-refactor-spaces migrationhub-config migrationhuborchestrator migrationhubstrategy mpa mq mturk mwaa mwaa-serverless neptune neptune-graph
neptunedata network-firewall network-security-manager networkflowmonitor networkmanager networkmonitor notifications notificationscontacts nova-act oam observabilityadmin odb omics
opensearch opensearchmemory opensearchserverless organizations osis outposts partnercentral-account partnercentral-analytics partnercentral-benefits partnercentral-channel
partnercentral-marketing partnercentral-revenue-measurement partnercentral-selling payment-cryptography payment-cryptography-data payments pca-connector-ad pca-connector-scep pcs personalize
personalize-events personalize-runtime pi pinpoint pinpoint-email pinpoint-sms-voice pinpoint-sms-voice-v2 pipes polly pricing pricing-plan-manager proton qapps qbusiness qconnect quicksight
ram rbin rds rds-data redshift redshift-data redshift-serverless rekognition repostspace resiliencehub resiliencehubv2 resource-explorer-2 resource-groups resourcegroupstaggingapi
rolesanywhere route53 route53-recovery-cluster route53-recovery-control-config route53-recovery-readiness route53domains route53globalresolver route53profiles route53resolver rtbfabric rum
s3 s3control s3files s3outposts s3tables s3vectors sagemaker sagemaker-a2i-runtime sagemaker-edge sagemaker-featurestore-runtime sagemaker-gateway-runtime sagemaker-geospatial
sagemaker-inference-router-runtime sagemaker-metrics sagemaker-runtime sagemakerjobruntime sagemakertrainingsessionruntime savingsplans scheduler schemas sdb secretsmanager security-ir
securityagent securityhub securitylake serverlessrepo service-quotas servicecatalog servicecatalog-appregistry servicediscovery ses sesv2 shield signer signer-data signin simpledbv2
sms-voice snow-device-management snowball sns socialmessaging sqs ssm ssm-contacts ssm-guiconnect ssm-incidents ssm-quicksetup ssm-sap sso sso-admin sso-oidc startups stepfunctions
storagegateway sts supplychain support support-app supportauthz sustainability swf synthetics taxsettings textract timestream-influxdb timestream-query timestream-write transcribe transfer
translate trustedadvisor uxc verifiedpermissions voice-id vpc-lattice waf waf-regional wafv2 wellarchitected wickr wisdom workdocs workmail workmailmessageflow workspaces
workspaces-instances workspaces-thin-client workspaces-web xray
""".split()
_regions = "ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-southeast-1 ap-southeast-2 ca-central-1 eu-central-1 eu-north-1 eu-west-1 eu-west-2 eu-west-3 sa-east-1 us-east-1 us-east-2 us-west-1 us-west-2".split()
# Where a service is that is not at its own name, and what it signs as.
_hosts = {"iam": "iam.amazonaws.com", "route53": "route53.amazonaws.com", "cloudfront": "cloudfront.amazonaws.com", "organizations": "organizations.us-east-1.amazonaws.com", "ce": "ce.us-east-1.amazonaws.com", "budgets": "budgets.amazonaws.com", "support": "support.us-east-1.amazonaws.com",
          "ses": "email.{}.amazonaws.com", "sesv2": "email.{}.amazonaws.com", "ecr": "api.ecr.{}.amazonaws.com", "service-quotas": "servicequotas.{}.amazonaws.com", "cloudwatch": "monitoring.{}.amazonaws.com", "stepfunctions": "states.{}.amazonaws.com", "cognito-idp": "cognito-idp.{}.amazonaws.com", "efs": "elasticfilesystem.{}.amazonaws.com", "emr": "elasticmapreduce.{}.amazonaws.com", "sagemaker": "api.sagemaker.{}.amazonaws.com"}
_signs = {"bedrock-runtime": "bedrock", "bedrock-agent": "bedrock", "bedrock-agent-runtime": "bedrock", "sesv2": "ses", "ecr": "ecr", "service-quotas": "servicequotas", "cloudwatch": "monitoring", "stepfunctions": "states", "efs": "elasticfilesystem", "emr": "elasticmapreduce"}
_classes = {"sts": "STS", "ec2": "EC2", "iam": "IAM", "s3": "S3", "sns": "SNS", "sqs": "SQS", "ses": "SES", "ssm": "SSM", "kms": "KMS", "rds": "RDS", "ecr": "ECR", "ecs": "ECS", "eks": "EKS", "sesv2": "SESV2", "dynamodb": "DynamoDB", "secretsmanager": "SecretsManager", "logs": "CloudWatchLogs", "cloudtrail": "CloudTrail", "ce": "CostExplorer", "cloudformation": "CloudFormation"}
_verbs = "abort accept add admin apply assign associate assume attach authorize batch cancel change complete converse copy count create deactivate decode decrypt delete deregister describe detach disable disassociate discover download enable encrypt execute export filter generate get head import initiate invoke issue list lookup modify pause poll publish purchase purge put reboot receive register reject release remove replace report request reset resend resync resume retry revoke rotate run scan search select send set simulate start stop subscribe tag terminate test transact untag unsubscribe update upload validate verify query".split()
_words = {"Db": "DB", "Mfa": "MFA", "Ssh": "SSH", "Saml": "SAML", "Ebs": "Ebs", "Sms": "SMS", "Kms": "KMS", "Oidc": "OIDC"}
_whole = {"list_open_id_connect_providers": "ListOpenIDConnectProviders", "get_open_id_connect_provider": "GetOpenIDConnectProvider", "create_open_id_connect_provider": "CreateOpenIDConnectProvider", "get_sms_attributes": "GetSMSAttributes", "set_sms_attributes": "SetSMSAttributes"}
_needs = {}
for _l in """s3 Bucket,Key get_object head_object put_object delete_object get_object_acl create_multipart_upload get_object_tagging put_object_acl
s3 Bucket head_bucket create_bucket delete_bucket list_objects list_objects_v2 list_object_versions get_bucket_location get_bucket_acl get_bucket_policy get_bucket_versioning get_bucket_encryption get_public_access_block get_bucket_tagging get_bucket_logging put_bucket_policy
s3 Bucket,CopySource,Key copy_object
s3 Bucket,Delete delete_objects
iam UserName create_user delete_user list_attached_user_policies list_user_policies list_groups_for_user
iam UserName,PolicyArn attach_user_policy detach_user_policy
iam UserName,PolicyName,PolicyDocument put_user_policy
iam UserName,PolicyName get_user_policy delete_user_policy
iam UserName,Password create_login_profile
iam RoleName get_role list_attached_role_policies list_role_policies delete_role
iam RoleName,AssumeRolePolicyDocument create_role
iam RoleName,PolicyArn attach_role_policy
iam PolicyArn get_policy
iam PolicyArn,VersionId get_policy_version
iam AccessKeyId delete_access_key
iam PolicySourceArn,ActionNames simulate_principal_policy
ec2 MaxCount,MinCount run_instances
ec2 InstanceIds terminate_instances stop_instances start_instances
ec2 KeyName create_key_pair
ec2 KeyName,PublicKeyMaterial import_key_pair
ec2 Description,GroupName create_security_group
ec2 Resources,Tags create_tags
sts RoleArn,RoleSessionName assume_role
sts AccessKeyId get_access_key_info
secretsmanager SecretId get_secret_value describe_secret delete_secret put_secret_value
secretsmanager Name create_secret
ssm Name get_parameter delete_parameter
ssm Names get_parameters
ssm Path get_parameters_by_path
ssm Name,Value put_parameter
ssm DocumentName send_command
lambda FunctionName invoke get_function delete_function get_function_configuration update_function_code
lambda FunctionName,Role,Code create_function
bedrock-runtime modelId invoke_model invoke_model_with_response_stream converse converse_stream""".split("\n"):
    _s, _p, *_o = _l.split()
    for _n in _o:
        _needs[_s, _n] = _p.split(",")
# The errors that a service says it has, which have a class of their own; the rest are a ClientError.
_own = {"s3": "NoSuchKey NoSuchBucket BucketAlreadyExists BucketAlreadyOwnedByYou NoSuchUpload", "iam": "NoSuchEntity EntityAlreadyExists LimitExceeded DeleteConflict InvalidInput MalformedPolicyDocument", "ssm": "ParameterNotFound ParameterAlreadyExists InvalidInstanceId", "ses": "MessageRejected", "sns": "AuthorizationError", "sts": "ExpiredTokenException MalformedPolicyDocument", "ec2": ""}
_many = "AccessDeniedException ResourceNotFoundException ValidationException ThrottlingException ConflictException ResourceConflictException InvalidRequestException InvalidParameterException InvalidParameterValueException ResourceExistsException ServiceQuotaExceededException"
_dated = re.compile(r"(Date|Time|time|date|Timestamp|LastUsed|LastModified|creationTime|Expiration|expiresAt|CreatedOn|UpdatedOn|createdAt|updatedAt|Created|Modified)$")
_lists = {"Buckets": "Bucket", "Contents": 0, "CommonPrefixes": 0, "Version": 0, "DeleteMarker": 0, "Deleted": 0, "Error": 0, "Upload": 0, "Part": 0, "TagSet": "Tag", "Grants": "Grant", "Rule": 0}
_called = {"Version": "Versions", "DeleteMarker": "DeleteMarkers", "Error": "Errors", "Upload": "Uploads", "Part": "Parts", "Rule": "Rules"}


class tzutc(datetime.tzinfo):
    def utcoffset(self, dt):
        return datetime.timedelta(0)

    dst = utcoffset

    def tzname(self, dt):
        return "UTC"

    def __repr__(self):
        return "tzutc()"


tzutc.__module__ = "dateutil.tz.tz"


def _time(v):
    if isinstance(v, (int, float)) and v > 1e9:
        return datetime.datetime.fromtimestamp(v / 1000 if v > 1e11 else v, tzutc())
    if isinstance(v, str) and re.match(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|\+)", v):
        return datetime.datetime.fromisoformat(v).replace(tzinfo=tzutc())
    return v


def _made(v, service):
    """An answer with the dates that are in it."""
    if isinstance(v, dict):
        return {k: _time(x) if _dated.search(k) and service != "logs" and (service != "lambda" or k != "LastModified") and not isinstance(x, (dict, list)) else _made(x, service) for k, x in v.items()}
    return [_made(x, service) for x in v] if isinstance(v, list) else v


def _plain(v):
    """What is asked, as JSON can say it."""
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_plain(x) for x in v]
    if hasattr(v, "read"):
        v = v.read()
    if isinstance(v, (bytes, bytearray)):
        return base64.b64encode(v).decode()
    return v.timestamp() if isinstance(v, datetime.datetime) else v


def _tree(e):
    """An answer of S3, which is XML."""
    out = {}
    for x in e:
        n = x.tag.rpartition("}")[2]
        if n in _lists:
            if _lists[n]:
                out[n] = [_tree(y) for y in x]
            else:
                out.setdefault(_called.get(n, n), []).append(_tree(x))
        elif len(x):
            out[n] = _tree(x)
        else:
            s = x.text or ""
            if n in ("Size", "MaxKeys", "KeyCount", "PartNumber", "MaxUploads", "MaxBuckets"):
                s = int(s or 0)
            elif s in ("true", "false"):
                s = s == "true"
            out[n] = _time(s) if n in ("LastModified", "CreationDate", "Initiated") else s
    return out


def _host(service, region):
    if service == "s3":
        return "s3.amazonaws.com" if region in (None, "aws-global", "us-east-1") else f"s3.{region}.amazonaws.com"
    return _hosts.get(service, service + ".{}.amazonaws.com").format(region)


class ServiceModel:
    def __init__(self, service):
        self.service_name = service


class ClientMeta:
    def __init__(self, service, region, url, config):
        self.region_name, self.endpoint_url, self.config, self.partition, self.service_model = region, url, config, "aws", ServiceModel(service)


class _Exceptions:
    def __init__(self, service):
        self._service, self.ClientError = service, ClientError

    def __getattr__(self, name):
        bare = name.removesuffix("Exception")
        if name in _many.split() or bare in _own.get(self._service, "").split() or name in _own.get(self._service, "").split():
            c = type(name, (ClientError,), {"__module__": "botocore.errorfactory"})
            setattr(self, name, c)
            return c
        raise AttributeError(f"{self!r} object has no attribute {name}. Valid exceptions are: {', '.join(sorted(_own.get(self._service, '').split()))}")

    def _of(self, code):
        names = [code, code + "Exception"] if self._service in ("iam", "sns") else [code]
        for n in reversed(names):
            try:
                return getattr(self, n)
            except AttributeError:
                pass
        return ClientError


class BaseClient:
    def __init__(self, service, region, url, keys, config):
        self._service, self._keys, self.exceptions = service, keys, _Exceptions(service)
        self.meta = ClientMeta(service, region, url.rstrip("/"), config)

    def __getattr__(self, name):
        if name.startswith("_") or name.split("_")[0] not in _verbs or name != name.lower():
            raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")
        op = _whole.get(name) or "".join(_words.get(w, w) for w in (w.capitalize() for w in name.split("_")))

        def ask(*args, **kw):
            if args:
                raise TypeError(f"{name}() only accepts keyword arguments.")
            missing = [k for k in _needs.get((self._service, name), ()) if k not in kw]
            wrong = [f"Invalid type for parameter {k}, value: None, type: <class 'NoneType'>, valid types: <class 'str'>" for k, v in kw.items() if v is None]
            if missing or wrong:
                raise ParamValidationError(report="\n".join([f'Missing required parameter in input: "{k}"' for k in missing] + wrong))
            return self._ask(op, name, kw)
        ask.__name__ = name
        return ask

    def _send(self, op, method, path, head, body, query=""):
        """One question, signed, with what came back: its code, its headers and the stream."""
        c = self.meta.config
        url = self.meta.endpoint_url + path + ("?" + query if query else "")
        r = AWSRequest(method, url, {**head, "User-Agent": f"Boto3/{__version__} md/Botocore#{__version__} ua/2.1 os/linux#{os.uname().release} md/arch#{os.uname().machine} lang/python#{sys.version.split()[0]} md/pyimpl#CPython m/Z,b cfg/retry-mode#legacy Botocore/{__version__}", "amz-sdk-invocation-id": _id(), "amz-sdk-request": "attempt=1"}, body)
        if c.signature_version is not UNSIGNED:
            if self._keys is None:
                raise NoCredentialsError()
            region = "us-east-1" if self._service in ("iam", "route53", "cloudfront", "organizations", "ce", "budgets", "support") else self.meta.region_name
            (S3SigV4Auth if self._service == "s3" else SigV4Auth)(self._keys, _signs.get(self._service, self._service), region).add_auth(r)
        q = urllib.request.Request(url, r.body or (b"" if method in ("POST", "PUT") else None), r.headers, method=method)
        tries = (c.retries or {}).get("max_attempts", 4)
        for left in range(min(max(tries, 0), 4), -1, -1):
            try:
                f = urllib.request.urlopen(q, timeout=c.read_timeout)
                return f.status, f.headers, f
            except urllib.error.HTTPError as e:
                if e.code < 500 or not left:
                    return e.code, e.headers, e
            except OSError as e:
                if not left:
                    raise EndpointConnectionError(endpoint_url=url, error=e) from None
            time.sleep(0.3)

    def _fail(self, op, code, message, status, head, more=None):
        e = {"Error": {"Message": message, "Code": code, **(more or {})}, "ResponseMetadata": self._meta(status, head)}
        raise self.exceptions._of(code)(e, op)

    def _meta(self, status, head):
        return {"RequestId": head.get("x-amzn-requestid") or head.get("x-amz-request-id") or "", **({"HostId": head["x-amz-id-2"]} if head.get("x-amz-id-2") else {}), "HTTPStatusCode": status, "HTTPHeaders": {k.lower(): v for k, v in head.items()}, "RetryAttempts": 0}

    def _ask(self, op, name, kw):
        if self._service == "bedrock-runtime" and name in ("invoke_model", "invoke_model_with_response_stream", "converse", "converse_stream"):
            return self._model(op, kw)
        if self._service == "lambda" and name == "invoke":
            body = kw.get("Payload", b"")
            code, head, f = self._send(op, "POST", f"/2015-03-31/functions/{_q(kw['FunctionName'])}/invocations", {"X-Amz-Invocation-Type": kw.get("InvocationType", "RequestResponse")}, body.read() if hasattr(body, "read") else body)
            if code < 300:
                return {"ResponseMetadata": self._meta(code, head), "StatusCode": code, "ExecutedVersion": "$LATEST", "Payload": StreamingBody(f)}
            return self._answer(op, code, head, f)
        if name == "run_instances" and kw.get("UserData"):
            u = kw["UserData"]
            kw = {**kw, "UserData": base64.b64encode(u if isinstance(u, bytes) else u.encode()).decode()}
        return self._answer(op, *self._send(op, "POST", "/", {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": f"{type(self).__name__}.{op}"}, json.dumps(_plain(kw))))

    def _answer(self, op, code, head, f):
        with f:
            text = f.read().decode("utf-8", "replace")
        try:
            d = json.loads(text or "{}")
        except ValueError:
            d = {}
        if code >= 300:
            said = head.get("x-amzn-errortype") or d.get("__type") or d.get("code") or str(code)
            self._fail(op, said.rpartition("#")[2].partition(":")[0], d.get("message") or d.get("Message") or "", code, head)
        return {**_made(d, self._service), "ResponseMetadata": self._meta(code, head)}

    def _model(self, op, kw):
        talk = op.startswith("Converse")
        path = {"InvokeModel": "invoke", "InvokeModelWithResponseStream": "invoke-with-response-stream", "Converse": "converse", "ConverseStream": "converse-stream"}[op]
        body = json.dumps(_plain({k: v for k, v in kw.items() if k != "modelId"})) if talk else kw.get("body", b"")
        code, head, f = self._send(op, "POST", f"/model/{_q(kw['modelId'])}/{path}", {"Content-Type": kw.get("contentType", "application/json"), "Accept": kw.get("accept", "application/json")}, body.read() if hasattr(body, "read") else body)
        if code >= 300 or op == "Converse":
            return self._answer(op, code, head, f)
        meta = {"ResponseMetadata": self._meta(code, head), "contentType": head.get("content-type", "application/json")}
        if op == "InvokeModel":
            return {**meta, "body": StreamingBody(f)}
        return {**meta, ("stream" if talk else "body"): _frames(f, talk)}

    # What boto3 can do with every client.

    def can_paginate(self, name):
        return name.startswith(("list_", "describe_", "get_parameters_by_path", "simulate_"))

    def get_paginator(self, name):
        if not self.can_paginate(name):
            raise OperationNotPageableError(operation_name=name)
        return Paginator(getattr(self, name))

    def get_waiter(self, name):
        return Waiter(self, name)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


BaseClient.__module__ = "botocore.client"


def _id():
    b = os.urandom(16).hex()
    return f"{b[:8]}-{b[8:12]}-4{b[13:16]}-a{b[17:20]}-{b[20:]}"


def _frames(f, talk):
    """The pieces of an answer that comes bit by bit."""
    with f:
        while len(top := f.read(12)) == 12:
            size, heads = int.from_bytes(top[:4], "big"), int.from_bytes(top[4:8], "big")
            if size > 1 << 24 or heads > size:
                return
            b = f.read(size - 12)
            h, kind = b[:heads], ""
            while h:
                n = h[0]
                m = int.from_bytes(h[n + 2:n + 4], "big")
                if h[1:n + 1] == b":event-type":
                    kind = h[n + 4:n + 4 + m].decode()
                h = h[n + 4 + m:]
            d = json.loads(b[heads:-4] or b"{}")
            yield {kind: d} if talk else {kind: {"bytes": base64.b64decode(d.get("bytes", ""))}}


class PageIterator:
    def __init__(self, ask, kw):
        c = dict(kw.pop("PaginationConfig", None) or {})
        self._ask, self._kw, self._most = ask, kw, c.get("MaxItems")
        size = {"list_objects_v2": "MaxKeys", "list_objects": "MaxKeys", "list_users": "MaxItems", "list_roles": "MaxItems", "list_policies": "MaxItems"}.get(ask.__name__, "MaxResults")
        if c.get("PageSize"):
            kw[size] = c["PageSize"]

    def __iter__(self):
        left, kw = self._most, dict(self._kw)
        while True:
            p = self._ask(**kw)
            if left is not None:
                for k, v in p.items():
                    if isinstance(v, list):
                        p[k] = v[:left]
                        left -= len(p[k])
            yield p
            t = next(((a, p[b]) for a, b in (("ContinuationToken", "NextContinuationToken"), ("Marker", "NextMarker"), ("Marker", "Marker"), ("NextToken", "NextToken"), ("nextToken", "nextToken")) if p.get(b)), None)
            if t is None and p.get("IsTruncated") and p.get("Contents"):
                t = "Marker", p["Contents"][-1]["Key"]
            if t is None or left == 0 or kw.get(t[0]) == t[1]:
                return
            kw[t[0]] = t[1]

    def build_full_result(self):
        all = {}
        for p in self:
            for k, v in p.items():
                if isinstance(v, list):
                    all.setdefault(k, []).extend(v)
        return all

    def search(self, expression):
        for p in self:
            v = p
            for part in expression.replace("[]", "").split("."):
                v = [x.get(part) for x in v] if isinstance(v, list) else (v or {}).get(part)
            yield from v if isinstance(v, list) else [v]


class Paginator:
    def __init__(self, ask):
        self._ask = ask

    def paginate(self, **kw):
        return PageIterator(self._ask, kw)


class Waiter:
    _of = {"instance_running": ("describe_instances", "running"), "instance_stopped": ("describe_instances", "stopped"), "instance_terminated": ("describe_instances", "terminated"), "bucket_exists": ("head_bucket", None), "object_exists": ("head_object", None), "user_exists": ("get_user", None)}

    def __init__(self, client, name):
        if name not in self._of:
            raise ValueError(f"Waiter does not exist: {name}")
        self._client, self.name = client, name

    def wait(self, WaiterConfig=None, **kw):
        op, want = self._of[self.name]
        c = WaiterConfig or {}
        last = {}
        for _ in range(c.get("MaxAttempts", 40 if want else 20)):
            try:
                last = getattr(self._client, op)(**kw)
                if want is None or all(i["State"]["Name"] == want for r in last["Reservations"] for i in r["Instances"]):
                    return
            except ClientError as e:
                if want or e.response["Error"]["Code"] not in ("404", "NoSuchEntity"):
                    raise WaiterError(self.name, f"An error occurred ({e.response['Error']['Code']}): {e.response['Error']['Message']}", e.response) from None
            time.sleep(c.get("Delay", 15 if want else 5))
        raise WaiterError(self.name, "Max attempts exceeded", last)


# What S3 is asked: the method, what is after the ?, and what the answer is put in, for the ones that are not just what the XML says.
_s3 = {
    "list_buckets": ("GET", ""), "list_objects_v2": ("GET", "list-type=2"), "list_objects": ("GET", ""), "list_object_versions": ("GET", "versions"), "head_bucket": ("HEAD", ""), "create_bucket": ("PUT", ""), "delete_bucket": ("DELETE", ""),
    "get_object": ("GET", ""), "head_object": ("HEAD", ""), "put_object": ("PUT", ""), "delete_object": ("DELETE", ""), "copy_object": ("PUT", ""), "delete_objects": ("POST", "delete"), "get_bucket_location": ("GET", "location"), "get_bucket_acl": ("GET", "acl"),
    "get_object_acl": ("GET", "acl"), "put_object_acl": ("PUT", "acl"), "get_bucket_policy": ("GET", "policy"), "put_bucket_policy": ("PUT", "policy"), "delete_bucket_policy": ("DELETE", "policy"), "get_bucket_policy_status": ("GET", "policyStatus"), "get_bucket_versioning": ("GET", "versioning"),
    "put_bucket_versioning": ("PUT", "versioning"), "get_bucket_encryption": ("GET", "encryption"), "get_public_access_block": ("GET", "publicAccessBlock"), "put_public_access_block": ("PUT", "publicAccessBlock"), "delete_public_access_block": ("DELETE", "publicAccessBlock"), "get_bucket_tagging": ("GET", "tagging"), "get_object_tagging": ("GET", "tagging"),
    "get_bucket_logging": ("GET", "logging"), "get_bucket_cors": ("GET", "cors"), "get_bucket_website": ("GET", "website"), "get_bucket_lifecycle_configuration": ("GET", "lifecycle"), "get_bucket_replication": ("GET", "replication"), "put_bucket_lifecycle_configuration": ("PUT", "lifecycle"), "put_bucket_acl": ("PUT", "acl"), "list_multipart_uploads": ("GET", "uploads"),
    "create_multipart_upload": ("POST", "uploads"), "upload_part": ("PUT", ""), "complete_multipart_upload": ("POST", ""), "abort_multipart_upload": ("DELETE", ""), "list_parts": ("GET", ""),
}
_asked = {"Prefix": "prefix", "Delimiter": "delimiter", "MaxKeys": "max-keys", "ContinuationToken": "continuation-token", "StartAfter": "start-after", "Marker": "marker", "FetchOwner": "fetch-owner", "VersionId": "versionId", "MaxBuckets": "max-buckets", "UploadId": "uploadId", "PartNumber": "partNumber"}
_headed = {"ContentType": "Content-Type", "ACL": "x-amz-acl", "StorageClass": "x-amz-storage-class", "ServerSideEncryption": "x-amz-server-side-encryption", "Range": "Range", "ContentEncoding": "Content-Encoding", "CacheControl": "Cache-Control", "SSECustomerAlgorithm": "x-amz-server-side-encryption-customer-algorithm", "SSECustomerKey": "x-amz-server-side-encryption-customer-key", "SSEKMSKeyId": "x-amz-server-side-encryption-aws-kms-key-id"}


class _S3(BaseClient):
    def _where(self, kw):
        b = kw.get("Bucket")
        if b is None:
            return "", "/"
        if not re.fullmatch(r"[a-zA-Z0-9.\-_]{1,255}", b):
            raise ParamValidationError(report=f'Invalid bucket name "{b}": Bucket name must match the regex "^[a-zA-Z0-9.\\-_]{{1,255}}$" or be an ARN matching the regex "^arn:(aws).*:(s3|s3-object-lambda):[a-z\\-0-9]*:[0-9]{{12}}:accesspoint[/:][a-zA-Z0-9\\-.]{{1,63}}$|^arn:(aws).*:s3-outposts:[a-z\\-0-9]+:[0-9]{{12}}:outpost[/:][a-zA-Z0-9\\-]{{1,63}}[/:]accesspoint[/:][a-zA-Z0-9\\-]{{1,63}}$"')
        key = _q(kw.get("Key", ""), "/-_.~")
        style = (self.meta.config.s3 or {}).get("addressing_style")
        if style == "path" or style != "virtual" and ("." in b or "_" in b or b != b.lower() or not self.meta.endpoint_url.endswith("amazonaws.com")):
            return "", f"/{b}/{key}" if key else f"/{b}"
        return b + ".", "/" + key

    def _send_s3(self, op, name, kw, body=b""):
        method, query = _s3[name]
        sub, path = self._where(kw)
        head = {_headed[k]: str(v) for k, v in kw.items() if k in _headed}
        head.update({"x-amz-meta-" + k: str(v) for k, v in (kw.get("Metadata") or {}).items()})
        if name == "copy_object":
            s = kw["CopySource"]
            head["x-amz-copy-source"] = _q(f"{s['Bucket']}/{s['Key']}" if isinstance(s, dict) else s, "/-_.~")
        if name == "delete_objects":
            head["Content-MD5"] = base64.b64encode(__import__("hashlib").md5(body).digest()).decode()
        if method == "PUT" and name == "put_object":
            head.setdefault("Content-Type", "binary/octet-stream")
        query = "&".join([query] * bool(query) + [f"{v}={_q(str(kw[k]).lower() if isinstance(kw[k], bool) else str(kw[k]))}" for k, v in _asked.items() if k in kw])
        was = self.meta.endpoint_url
        if not sub:
            return self._send(op, method, path, head, body, query)
        a, _, b = was.partition("://")
        self.meta.endpoint_url = f"{a}://{sub}{b}"
        try:
            return self._send(op, method, path, head, body, query)
        finally:
            self.meta.endpoint_url = was

    def _ask(self, op, name, kw):
        if name not in _s3:
            _unknown("boto3.s3." + name)
            self._fail(op, "NotImplemented", "A header you provided implies functionality that is not implemented", 501, {})
        body = kw.get("Body", b"")
        if hasattr(body, "read"):
            body = body.read()
        if isinstance(body, str):
            body = body.encode()
        esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if name == "delete_objects":
            body = ("<Delete>" + "".join(f"<Object><Key>{esc(o['Key'])}</Key></Object>" for o in kw["Delete"].get("Objects", [])) + ("<Quiet>true</Quiet>" if kw["Delete"].get("Quiet") else "") + "</Delete>").encode()
        elif name == "create_bucket" and (r := (kw.get("CreateBucketConfiguration") or {}).get("LocationConstraint")):
            body = f'<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>{esc(r)}</LocationConstraint></CreateBucketConfiguration>'.encode()
        elif name == "complete_multipart_upload":
            body = ("<CompleteMultipartUpload>" + "".join(f"<Part><ETag>{esc(p['ETag'])}</ETag><PartNumber>{p['PartNumber']}</PartNumber></Part>" for p in (kw.get("MultipartUpload") or {}).get("Parts", [])) + "</CompleteMultipartUpload>").encode()
        elif name == "put_bucket_policy":
            body = kw.get("Policy", "").encode()
        elif name == "put_bucket_versioning":
            body = f"<VersioningConfiguration><Status>{esc((kw.get('VersioningConfiguration') or {}).get('Status', ''))}</Status></VersioningConfiguration>".encode()
        elif not body and _s3[name][0] == "PUT" and name not in ("put_object", "copy_object", "create_bucket", "upload_part"):
            body = json.dumps(_plain({k: v for k, v in kw.items() if k not in ("Bucket", "Key")}), default=str).encode()
        code, head, f = self._send_s3(op, name, kw, body)
        meta = {"ResponseMetadata": self._meta(code, head)}
        if code >= 300:
            with f:
                text = f.read()
            try:
                e = _tree(ET.fromstring(text))
            except ET.ParseError:
                e = {"Code": str(code), "Message": {403: "Forbidden", 404: "Not Found", 400: "Bad Request", 301: "Moved Permanently"}.get(code, "")}
            self._fail(op, e.pop("Code", str(code)), e.pop("Message", ""), code, head, {k: v for k, v in e.items() if k not in ("RequestId", "HostId")})
        out = {}
        for h, k in (("ETag", "ETag"), ("Content-Type", "ContentType"), ("x-amz-server-side-encryption", "ServerSideEncryption"), ("x-amz-version-id", "VersionId"), ("Content-Range", "ContentRange"), ("Accept-Ranges", "AcceptRanges"), ("x-amz-bucket-region", "BucketRegion"), ("Location", "Location"), ("x-amz-storage-class", "StorageClass")):
            if head.get(h) and (k != "ContentType" or name in ("get_object", "head_object")) and (k != "ETag" or name != "copy_object"):
                out[k] = head[h]
        if name in ("get_object", "head_object"):
            out["ContentLength"] = int(head.get("Content-Length") or 0)
            out["LastModified"] = datetime.datetime.strptime(head.get("Last-Modified", "Thu, 01 Jan 1970 00:00:00 GMT"), "%a, %d %b %Y %H:%M:%S GMT").replace(tzinfo=tzutc())
            out["Metadata"] = {k.lower()[11:]: v for k, v in head.items() if k.lower().startswith("x-amz-meta-")}
            if name == "get_object":
                return {**meta, **out, "Body": StreamingBody(f, out["ContentLength"])}
        with f:
            text = f.read()
        if name == "get_bucket_policy":
            return {**meta, "Policy": text.decode()}
        if text:
            r = ET.fromstring(text)
            d = _tree(r)
            if name == "get_bucket_location":
                d = {"LocationConstraint": r.text or None}
            elif name == "copy_object":
                d = {"CopyObjectResult": d}
            elif name in ("get_public_access_block", "get_bucket_encryption"):
                d = {r.tag.rpartition("}")[2]: d}
            elif name.endswith("_acl"):
                d["Grants"] = d.pop("AccessControlList", {}).get("Grant", []) if "AccessControlList" in d else []
                d["Grants"] = d["Grants"] if isinstance(d["Grants"], list) else [d["Grants"]]
            out.update(d)
        return {**meta, **out}

    def generate_presigned_url(self, ClientMethod, Params=None, ExpiresIn=3600, HttpMethod=None):
        kw = Params or {}
        method, query = _s3.get(ClientMethod, ("GET", ""))
        if self._keys is None:
            raise NoCredentialsError()
        sub, path = self._where(kw)
        a, _, b = self.meta.endpoint_url.partition("://")
        if sub and b.endswith("amazonaws.com"):
            b = "s3.amazonaws.com"
        return S3SigV4Auth(self._keys, "s3", self.meta.region_name)._presigned(HttpMethod or method, f"{a}://{sub}{b}{path}" + ("?" + query if query else ""), ExpiresIn)

    def upload_file(self, Filename, Bucket, Key, ExtraArgs=None, Callback=None, Config=None):
        with open(Filename, "rb") as f:
            self.upload_fileobj(f, Bucket, Key, ExtraArgs, Callback, Config, Filename)

    def upload_fileobj(self, Fileobj, Bucket, Key, ExtraArgs=None, Callback=None, Config=None, _name=None):
        def said(b):
            if Callback and b:
                Callback(len(b))
            return b

        size = 512 << 10  # what a call passes on is counted once for each function that has it
        b = Fileobj.read(size)
        try:
            if len(b) < size:
                self.put_object(Bucket=Bucket, Key=Key, Body=b, **(ExtraArgs or {}))
                said(b)
            else:
                to = dict(Bucket=Bucket, Key=Key, UploadId=self.create_multipart_upload(Bucket=Bucket, Key=Key, **(ExtraArgs or {}))["UploadId"])
                parts = []
                while b:
                    parts.append({"ETag": self.upload_part(**to, PartNumber=len(parts) + 1, Body=b)["ETag"], "PartNumber": len(parts) + 1})
                    said(b)
                    b = Fileobj.read(size)
                self.complete_multipart_upload(**to, MultipartUpload={"Parts": parts})
        except ClientError as e:
            if _name is None:
                raise
            from boto3.exceptions import S3UploadFailedError
            raise S3UploadFailedError(f"Failed to upload {_name} to {Bucket}/{Key}: {e}") from e

    def download_fileobj(self, Bucket, Key, Fileobj, ExtraArgs=None, Callback=None, Config=None):
        self.head_object(Bucket=Bucket, Key=Key)
        for b in self.get_object(Bucket=Bucket, Key=Key, **(ExtraArgs or {}))["Body"].iter_chunks(262144):
            Fileobj.write(b)
            if Callback:
                Callback(len(b))

    def download_file(self, Bucket, Key, Filename, ExtraArgs=None, Callback=None, Config=None):
        self.head_object(Bucket=Bucket, Key=Key)
        with open(Filename, "wb") as f:
            self.download_fileobj(Bucket, Key, f, ExtraArgs, Callback, Config)

    def copy(self, CopySource, Bucket, Key, ExtraArgs=None, Callback=None, SourceClient=None, Config=None):
        self.copy_object(CopySource=CopySource, Bucket=Bucket, Key=Key, **(ExtraArgs or {}))


_kinds = {}


def _make(service, region, url, keys, config):
    if service not in _services:
        raise UnknownServiceError(service_name=service, known_service_names=", ".join(sorted(_services)))
    config = config or Config()
    region = region or config.region_name
    if region is None:
        if service in ("s3", "iam", "route53", "cloudfront", "organizations", "ce", "budgets", "support"):
            region = "us-east-1" if service == "s3" else "aws-global"
        else:
            raise NoRegionError()
    name = _classes.get(service) or "".join(w.capitalize() for w in service.split("-"))
    c = _kinds.setdefault(name, type(name, (_S3 if service == "s3" else BaseClient,), {"__module__": "botocore.client"}))
    return c(service, region, url or config.endpoint_url or "https://" + _host(service, region), keys, config)
