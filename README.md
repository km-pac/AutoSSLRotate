# AutoSSLRotate

Automated SSL certificate rotation for AWS Application Load Balancers.

When an ACM certificate is about to expire, the renewed certificate is fetched from GoDaddy (or taken from a cert you provide), imported into ACM, and attached to every ALB listener that uses the expiring cert. Expired certs of that domain are then removed from those listeners.

There are three ways to run it:

| File | Use |
|---|---|
| `lambda_function.py` | AWS Lambda, triggered automatically by EventBridge when ACM reports an expiring cert |
| `acm-ssl-import.py` | Ad-hoc script you run by hand for one domain |
| `gui_app.py` | Local web GUI: certificate dashboard and renewal runs with live output |

The GUI runs the renewal code in `lambda_function.py`, so a GUI run behaves like the deployed Lambda.

## How it works

```
ACM (daily expiry event)
  -> EventBridge rule (input transformer: {"DOMAIN_NAME": "<CommonName>"})
  -> Lambda (lambda_function.py)
       1. Ignore the domain unless it is in DOMAIN_CONFIG
       2. Load the GoDaddy API key and the domain's private key (Secrets Manager)
       3. Scan every ALB listener (except port 80) in TARGET_REGION
       4. Find listeners with a cert for the domain expiring within THRESHOLD_DAYS
       5. Get the renewed cert (GoDaddy download, or the provided cert.pem and chain) and import it into ACM
       6. Add it to those listeners, and replace the default cert where the expiring cert is the default
       7. Remove that domain's EXPIRED certs from the listeners
  -> SNS (optional Lambda destination) emails the result
```

Only the domain in the event is processed. Other entries in `DOMAIN_CONFIG`, and their private keys, are never loaded.

### GoDaddy freshness check (`lambda_function.py`)

GoDaddy returns whatever cert is currently issued for a certificate ID. If the renewal isn't issued yet, or the renewed cert has a different ID, that is still the old cert. Before downloading, `lambda_function.py` reads the cert details from GoDaddy and logs them:

```
[GODADDY] cert <id>: ISSUED, valid until 2028-01-04 (395 days left), serial 0a1b2c
```

If the cert is not `ISSUED`, or it expires within `THRESHOLD_DAYS`, the domain is skipped with an error and nothing is imported. Dry runs make this read too, so they show whether GoDaddy has the renewed cert.

`acm-ssl-import.py` does not have this check.

## Repository layout

```
lambda_function.py      Lambda handler (EventBridge -> renewal)
acm-ssl-import.py       Ad-hoc version of the same logic
gui_app.py              Local web GUI (Streamlit)
.streamlit/config.toml  GUI server settings (local only, no usage stats)
requirements.txt        Local dependencies (boto3, requests)
sandboxproject/         Terraform for a test environment (ALBs, listeners, test certs)
```

## Configuration

`lambda_function.py` and `acm-ssl-import.py` are configured with constants at the top. Edit them, then deploy or run.

| Setting | Description |
|---|---|
| `TARGET_REGION` | Region of the ALBs, ACM certs and secrets, e.g. `ap-southeast-1` |
| `DRY_RUN` | `True` only prints the write calls. `False` makes real changes in AWS |
| `THRESHOLD_DAYS` | A cert is renewed when it expires within this many days (default `30`) |
| `DOMAIN_NAME` | **Ad-hoc only.** The domain to renew. The Lambda gets it from the event |

Use the booleans `True` and `False`, not strings. `"false"` is a non-empty string and still counts as true.

The GUI ignores `TARGET_REGION` and `DRY_RUN` in the code. It uses the region and DRY_RUN chosen in its sidebar.

### DOMAIN_CONFIG

```python
DOMAIN_CONFIG = {domain: [certification_id, private_key, cert, chain]}
```

| Item | Description |
|---|---|
| `domain` | Domain name exactly as shown on the ACM cert, e.g. `*.pldtglobal.com` |
| `certification_id` | GoDaddy certificate ID used to download the PEM files. `None` skips GoDaddy |
| `private_key` | Secrets Manager secret name holding the private key, or PEM text |
| `cert` | Only when `certification_id` is `None`: secret name holding `cert.pem`, or PEM text |
| `chain` | Optional, only with `cert`: secret name holding the certificate chain (e.g. GoDaddy's `gd_bundle-g2-g1.crt`), or PEM text |

Items that start with `-----BEGIN` are used as PEM text. Anything else is read from Secrets Manager.

```python
DOMAIN_CONFIG = {
    # Renewed cert downloaded from GoDaddy (the chain comes from GoDaddy too)
    "*.example.com":    ["<godaddy-cert-id>", "privkey/example.com"],

    # Cert you already have, stored in Secrets Manager (no GoDaddy call)
    "test.example.com": [None, "privkey/test.example.com", "cert/test.example.com"],

    # Same, with its chain
    "www.example.com":  [None, "privkey/www.example.com", "cert/www.example.com", "chain/www.example.com"],
}
```

The event's domain matches an entry with or without the `*.` prefix (`pldtglobal.com` matches `*.pldtglobal.com`).

**cert.pem and the chain are separate.** `cert` holds only your domain's certificate (the leaf). From a GoDaddy download, that's the `<random>.crt` or `.pem` file. The `gd_bundle-g2-g1.crt` bundle is the chain. A provided cert without a chain works for self-signed test certs, but clients may not trust a CA-issued cert without its intermediates.

The GUI reads `DOMAIN_CONFIG` from `lambda_function.py`, not from `acm-ssl-import.py`.

## Prerequisites

### Secrets Manager (in `TARGET_REGION`)

| Secret | Value |
|---|---|
| `godaddy/api-key` | JSON: `{"api_key": "sso-key <key>:<secret>"}` |
| `privkey/<domain>` | Plain PEM text of the domain's private key |
| `cert/<domain>` | Optional. Plain PEM text of `cert.pem` for entries with no GoDaddy ID |
| `chain/<domain>` | Optional. Plain PEM text of the chain for entries with a provided cert |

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

- Add `cert/*` and `chain/*` secrets to the list if you use them.
- Add `kms:Decrypt` if a secret uses a customer-managed KMS key.
- Add `sns:Publish` on the topic if you use an SNS destination.
- `iam:ListAccountAliases` is optional. It only sets the account name shown in the logs and the GUI.

The ad-hoc script and the GUI need the same permissions for your own AWS credentials. The GUI dashboard also needs `acm:ListCertificates`.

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
| `[GODADDY] cert ...` | What GoDaddy currently holds for the cert ID: status, expiry and serial |
| `GoDaddy cert ... is not renewed yet` | GoDaddy still has the old cert. Renew it in GoDaddy, or set the renewed cert's ID in `DOMAIN_CONFIG` |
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

## GUI (local only)

### Start it

```sh
source .venv/bin/activate
pip install "streamlit>=1.40"
streamlit run gui_app.py
```

Open **http://127.0.0.1:8501** (or `http://localhost:8501`). Stop it with `Ctrl+C` when you're done.

The app only listens on `127.0.0.1`. Any request addressed to another host name is blocked, which protects against DNS rebinding.

### Log in

| Tab | Use |
|---|---|
| **AWS profile (recommended)** | Pick a profile from `~/.aws/config`. Nothing secret is typed into the browser |
| **Access keys** | Paste an access key, secret key and session token. Use temporary credentials only |

**Set up a profile:**

```sh
aws configure sso --profile autossl      # SSO (MFA happens in the browser)
aws sso login --profile autossl          # each time the SSO session expires

aws configure --profile autossl          # or IAM user keys
aws sts get-caller-identity --profile autossl
```

Environment variables such as `AWS_ACCESS_KEY_ID` and `AWS_PROFILE` override profiles. Unset them if the wrong account shows up.

**IAM user with MFA:** exchange your keys and an MFA code for temporary credentials, then use them as a profile or paste them into the Access keys tab:

```sh
aws sts get-session-token --profile autossl --duration-seconds 3600 \
  --serial-number arn:aws:iam::<account-id>:mfa/<device-name> --token-code <6-digit-code> \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken,Expiration]' --output text
```

Durations run from 900 seconds (15 minutes) to 129,600 (36 hours). The default is 43,200 (12 hours). When the credentials expire, log out and log in again.

Pasted keys are kept in the app's memory for the session only. They are never written to disk or logs, and **Log out** drops them.

### Sidebar

- **Account:** alias and account number, e.g. `pldt-sandbox (276594885505)`. Shows `no alias` if the account has none or `iam:ListAccountAliases` is denied.
- **AWS region:** dropdown with region names, e.g. `ap-southeast-1 (Singapore)`.
- **DRY_RUN:** toggle, on by default.

### Dashboard tab

Every ACM certificate in the selected region, with:

| Column | Description |
|---|---|
| Health | 🔴 expired or within `THRESHOLD_DAYS`, 🟠 within 45 days, 🟢 OK |
| Domain, Days left, Expires, Status, Type | From ACM |
| In DOMAIN_CONFIG | Whether this tool can renew it |
| Listeners | The `load-balancer:port` listeners using it, `(default)` where it's the default cert |
| ARN | Full ARN. Select a cell and press `Cmd+C` to copy |

The table scrolls sideways. Click **Refresh** to reload.

### Run renewal tab

1. **DOMAIN_NAME:** pick a domain from `DOMAIN_CONFIG`. Each option shows the domain's latest cert in the region (the one with the most days left). Open the Dashboard first so the days are shown.
2. **Certificate source:**
   - **GoDaddy (DOMAIN_CONFIG):** uses the domain's entry as is.
   - **Provide cert.pem:** **Paste** or **Upload** the domain's certificate, and optionally its chain (e.g. `gd_bundle-g2-g1.crt`). The private key stays the one in the domain's entry, so the cert must be issued for that key. Provided PEMs are used for that run only and are not saved.
3. With DRY_RUN off, tick the confirmation box. **Run** stays disabled until you do.
4. Click **Run**. The output streams live, and the result is shown at the end.

Only one run can happen at a time.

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
- GUI: prefer the profile tab (SSO) over pasting keys. If you paste keys, use temporary credentials, choose **Never** if the browser offers to save them, and run Streamlit without `--logger.level=debug`.

## Limitations

- Each run renews one domain. ACM sends a separate event per cert.
- A renewal imports a new ACM cert (new ARN) on each live run. If the old cert stays on a listener inside the threshold, the next daily event can import again.
- Only ACM certs are handled. IAM server certificates on listeners are skipped.
- A failed asynchronous run is retried by Lambda up to 2 times.
- Nothing checks that a provided cert matches the private key before import. A mismatch fails at the ACM import in a live run, and nothing is changed.
