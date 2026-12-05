# AutoSSLRotate

Automated SSL certificate rotation for AWS Application Load Balancers.

When an ACM certificate is about to expire, the renewed certificate is fetched from GoDaddy (or taken from a cert you provide), imported into ACM, and attached to every ALB listener that uses the expiring cert. Expired certs of that domain are then removed from those listeners.

It runs two ways with the same logic:

| File | Use |
|---|---|
| `lambda_function.py` | AWS Lambda, triggered automatically by EventBridge when ACM reports an expiring cert |
| `acm-ssl-import.py` | Ad-hoc script you run by hand for one domain |

## How it works

```
ACM (daily expiry event)
  -> EventBridge rule (input transformer: {"DOMAIN_NAME": "<CommonName>"})
  -> Lambda (lambda_function.py)
       1. Ignore the domain unless it is in DOMAIN_CONFIG
       2. Load the GoDaddy API key and the domain's private key (Secrets Manager)
       3. Scan every ALB listener (except port 80) in TARGET_REGION
       4. Find listeners with a cert for the domain expiring within THRESHOLD_DAYS
       5. Get the renewed cert (GoDaddy download, or the provided cert.pem) and import it into ACM
       6. Add it to those listeners, and replace the default cert where the expiring cert is the default
       7. Remove that domain's EXPIRED certs from the listeners
  -> SNS (optional Lambda destination) emails the result
```

Only the domain in the event is processed. Other entries in `DOMAIN_CONFIG`, and their private keys, are never loaded.

## Repository layout

```
lambda_function.py   Lambda handler (EventBridge -> renewal)
acm-ssl-import.py    Ad-hoc version of the same logic
requirements.txt     Local dependencies (boto3, requests)
sandboxproject/      Terraform for a test environment (ALBs, listeners, test certs)
```

## Configuration

Both files are configured with constants at the top. Edit them, then deploy or run.

| Setting | Description |
|---|---|
| `TARGET_REGION` | Region of the ALBs, ACM certs and secrets, e.g. `ap-southeast-1` |
| `DRY_RUN` | `True` only prints the write calls. `False` makes real changes in AWS |
| `THRESHOLD_DAYS` | A cert is renewed when it expires within this many days (default `30`) |
| `DOMAIN_NAME` | **Ad-hoc only.** The domain to renew. The Lambda gets it from the event |

Use the booleans `True` and `False`, not strings. `"false"` is a non-empty string and still counts as true.

### DOMAIN_CONFIG

```python
DOMAIN_CONFIG = {domain: [certification_id, private_key, cert]}
```

| Item | Description |
|---|---|
| `domain` | Domain name exactly as shown on the ACM cert, e.g. `*.pldtglobal.com` |
| `certification_id` | GoDaddy certificate ID used to download the PEM files. `None` skips GoDaddy |
| `private_key` | Secrets Manager secret name holding the private key, or PEM text |
| `cert` | Only when `certification_id` is `None`: secret name holding `cert.pem`, or PEM text |

```python
DOMAIN_CONFIG = {
    # Renewed cert downloaded from GoDaddy
    "*.example.com":    ["<godaddy-cert-id>", "privkey/example.com"],

    # Cert you already have, stored in Secrets Manager (no GoDaddy call)
    "test.example.com": [None, "privkey/test.example.com", "cert/test.example.com"],
}
```

The event's domain matches an entry with or without the `*.` prefix (`pldtglobal.com` matches `*.pldtglobal.com`).

A provided `cert.pem` is imported as is, without a chain. That works for self-signed test certs. CA-issued certs usually need their intermediates.

## Prerequisites

### Secrets Manager (in `TARGET_REGION`)

| Secret | Value |
|---|---|
| `godaddy/api-key` | JSON: `{"api_key": "sso-key <key>:<secret>"}` |
| `privkey/<domain>` | Plain PEM text of the domain's private key |
| `cert/<domain>` | Optional. Plain PEM text of `cert.pem` for entries with no GoDaddy ID |

```sh
aws secretsmanager create-secret --region ap-southeast-1 \
  --name privkey/example.com --secret-string file://key.pem
```

### IAM permissions (Lambda execution role)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:<region>:<account-id>:*"
    },
    {
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": [
        "arn:aws:secretsmanager:<region>:<account-id>:secret:godaddy/api-key-??????",
        "arn:aws:secretsmanager:<region>:<account-id>:secret:privkey/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": [
        "acm:DescribeCertificate",
        "acm:ImportCertificate",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeListenerCertificates",
        "iam:ListAccountAliases"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:AddListenerCertificates",
        "elasticloadbalancing:ModifyListener",
        "elasticloadbalancing:RemoveListenerCertificates"
      ],
      "Resource": "arn:aws:elasticloadbalancing:<region>:<account-id>:listener/*"
    }
  ]
}
```

- Add `cert/*` secrets to the list if you use them.
- Add `kms:Decrypt` if a secret uses a customer-managed KMS key.
- Add `sns:Publish` on the topic if you use an SNS destination.
- `iam:ListAccountAliases` is optional. It only sets the account name shown in the logs.

The ad-hoc script needs the same permissions for your own AWS credentials.

## Deploying the Lambda

1. Create a Python 3 Lambda function in `TARGET_REGION` and paste or upload `lambda_function.py`. No extra packages are needed: it uses `boto3` and `urllib` from the Lambda runtime.
2. Handler: `lambda_function.lambda_handler`.
3. Timeout: at least **2 minutes**. The default 3 seconds is too short.
4. Attach the IAM permissions above to the execution role.
5. Set `DRY_RUN = True` for the first runs.

### EventBridge rule

Create a rule on the `default` bus in `TARGET_REGION` with this event pattern:

```json
{
  "source": ["aws.acm"],
  "detail-type": ["ACM Certificate Approaching Expiration", "ACM Certificate Expired"]
}
```

Set the Lambda as the target, with an input transformer:

| Field | Value |
|---|---|
| Input path | `{"DOMAIN_NAME": "$.detail.CommonName"}` |
| Template | `{"DOMAIN_NAME": "<DOMAIN_NAME>"}` |

The console adds the permission for EventBridge to invoke the Lambda.

**When it triggers:** ACM sends one "Approaching Expiration" event per cert per day, starting 45 days before expiry, and an "Expired" event when a cert expires. Events are regional: only certs in the rule's region trigger it. To align the event window with `THRESHOLD_DAYS` and avoid idle daily runs:

```sh
aws acm put-account-configuration --region <region> \
  --expiry-events DaysBeforeExpiry=30 --idempotency-token acm-expiry-1
```

### Email notifications (optional)

1. Create an SNS topic, subscribe your email, and confirm the subscription.
2. In the Lambda, add a destination: **Asynchronous invocation**, **On success** and/or **On failure**, type **SNS topic**.

The email contains the Lambda's return value under `responsePayload`. Destinations only fire for asynchronous invocations (EventBridge), not for the console **Test** button.

## Testing

**Console test:** run the Lambda's **Test** tab with:

```json
{"DOMAIN_NAME": "pldtglobal.com"}
```

**End to end through EventBridge:** ACM's `aws.acm` source can't be sent manually, so temporarily add `"custom.test"` to the rule's `source` list and send:

```sh
aws events put-events --region <region> --entries '[{
  "Source": "custom.test",
  "DetailType": "ACM Certificate Approaching Expiration",
  "Detail": "{\"CommonName\": \"*.pldtglobal.com\", \"DaysToExpiry\": 5}"
}]'
```

Check the rule's **Monitoring** tab (`MatchedEvents`, `Invocations`) and the Lambda's CloudWatch logs. Remove `custom.test` from the rule afterwards.

**Reading the logs:**

| Log | Meaning |
|---|---|
| `[IGNORED] ... is not in DOMAIN_CONFIG` | The event's domain has no entry |
| `[ACCOUNT] ...` and nothing after | No listener has a cert for the domain expiring within `THRESHOLD_DAYS` |
| `[DRY RUN] Would ...` | What a live run would change |
| `[ACTION] ...` | A real change was made |
| `Completed with N error(s)` | Some steps failed. The run fails so it shows as an error |

## Running ad-hoc

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export AWS_PROFILE=<profile>      # account with the ALBs
# Edit DOMAIN_NAME, TARGET_REGION and DRY_RUN at the top of the script
python acm-ssl-import.py
```

The script exits with `0` on success or when the domain is ignored, and `1` on errors.

## Sandbox (Terraform)

`sandboxproject/` creates a test environment: two internal ALBs with HTTPS listeners (fixed-response, no target groups) using test certificates.

```sh
cd sandboxproject
terraform init
terraform plan
terraform apply
```

Set `region`, `account_id`, `vpc_id` and `subnet_ids` in `terraform.tfvars`. Tear it down with `terraform destroy` when finished.

## Security notes

- Keep private keys in Secrets Manager. PEM text in `DOMAIN_CONFIG` is for throwaway test certs only. Never commit a real key.
- `.gitignore` excludes `*.pem`, so local `cert.pem` and `key.pem` files are not committed.
- The GoDaddy API key is never printed. Errors only report the error type.
- Start with `DRY_RUN = True` and review the `[DRY RUN]` output before a live run.

## Limitations

- Each run renews one domain. ACM sends a separate event per cert.
- A renewal imports a new ACM cert (new ARN) on each live run. If the old cert stays on a listener inside the threshold, the next daily event can import again.
- Only ACM certs are handled. IAM server certificates on listeners are skipped.
- A failed asynchronous run is retried by Lambda up to 2 times.
