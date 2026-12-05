"""
Author: KYLE MELVIN PACIS
Description:
    Lambda version of acm-ssl-import.py.

    Triggered by EventBridge (ACM "Certificate Approaching Expiration" event).
    Renews only the domain named in the event, and only if it is listed in
    DOMAIN_CONFIG: fetches the renewed cert from GoDaddy, imports it into ACM,
    attaches it to the affected ALB listeners and removes that domain's expired
    certs from those listeners. Other domains in DOMAIN_CONFIG are not touched.

    Expected event (from the EventBridge input transformer):
        {"DOMAIN_NAME": "pldtglobal.com"}
    The raw ACM event is also accepted (detail.CommonName).

    Settings (edit in the code, then deploy):
        TARGET_REGION  Region of the ALBs, ACM certs and secrets
        DRY_RUN        True only prints write calls. False makes real changes
"""

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

# Region of the ALBs, ACM certs and secrets
TARGET_REGION = "ap-southeast-1"

# SAFE MODE: True only prints the write calls. False makes real changes in AWS
DRY_RUN = False

# Pasted PEM for the test.example.com test cert. TESTING ONLY, never put a real private key here
TEST_EXAMPLE_KEY_PEM = """-----BEGIN PRIVATE KEY-----
-----END PRIVATE KEY-----"""

TEST_EXAMPLE_CERT_PEM = """-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----"""

# All domains this Lambda knows how to renew:
#   DOMAIN_CONFIG = {domain: [certification_id, private_key, cert, chain]}
#   domain           = domain common name, as shown on the ACM cert
#   certification_id = the cert ID in GoDaddy, used to download the PEM files. None = don't call GoDaddy
#   private_key      = Secrets Manager secret name that holds the private key, or pasted PEM text
#   cert             = only when certification_id is None: secret name holding cert.pem, or pasted PEM text
#   chain            = optional, only with cert: secret name holding the certificate chain
#                      (e.g. GoDaddy's gd_bundle-g2-g1.crt), or PEM text. Without it, no chain is imported
# Examples for a cert you already have (no GoDaddy call):
#   "test.example.com": [None, "privkey/test.example.com", "cert/test.example.com"]   (from Secrets Manager)
#   "test.example.com": [None, TEST_EXAMPLE_KEY_PEM, TEST_EXAMPLE_CERT_PEM]          (pasted PEM constants)
# Only the entry matching the event's domain is used. The other entries (and their private keys) are never loaded.
DOMAIN_CONFIG = {
    "*.pldtglobal.com": [None, "privkey/pldtglobal.com"],
    "*.tinbo.ph":       [None, "privkey/tinbo.ph"],
    "*.vortex.ph":      [None, "privkey/vortex.ph"],
    ".kyle.com": [None, TEST_EXAMPLE_KEY_PEM, TEST_EXAMPLE_CERT_PEM],
    "test.example.com": [None, TEST_EXAMPLE_KEY_PEM, TEST_EXAMPLE_CERT_PEM],
}

THRESHOLD_DAYS = 30

# Errors collected during one invocation. Cleared at the start of each run
# because warm Lambda containers keep module globals between invocations.
ERRORS = []


# Extract the info about the current AWS Account
def get_account_info():
    account_id = boto3.client('sts').get_caller_identity()['Account']
    account_name = None

    # IAM account alias (needs iam:ListAccountAliases)
    try:
        aliases = boto3.client('iam').list_account_aliases()['AccountAliases']
        account_name = aliases[0] if aliases else None
    except ClientError:
        pass

    return account_id, account_name or "unknown"


# Logs an error without stopping the run
def log_error(context, error):
    message = f"{context}: {type(error).__name__}: {error}"
    ERRORS.append(message)
    print(f"\tERROR: {message}")


# Retrieves secret value from AWS Secrets Manager
def get_secret(secret_name):
    client = boto3.client('secretsmanager', region_name=TARGET_REGION)
    return client.get_secret_value(SecretId=secret_name)['SecretString']


# Downloads the certificate PEM and chain from GoDaddy API using the certificate ID.
# Uses urllib so the Lambda needs no extra packages (requests is not bundled).
# GoDaddy returns the cert currently issued for that ID. If the renewal is not issued yet, or the renewed
# cert has a different ID, that is still the old, expiring cert. So the cert details are checked first,
# and a cert that is not ISSUED or expires within THRESHOLD_DAYS is refused instead of imported.
def get_godaddy_cert(cert_id, api_key):
    url = f"https://api.godaddy.com/v1/certificates/{cert_id}"
    headers = {"Authorization": api_key}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
            details = json.loads(response.read().decode("utf-8"))
        status = details.get('status')
        valid_end = datetime.fromisoformat(details['validEnd'].replace("Z", "+00:00"))
        days_valid = (valid_end - datetime.now(timezone.utc)).days
        serial = details.get('serialNumberHex') or details.get('serialNumber')
        print(f"\t[GODADDY] cert {cert_id}: {status}, valid until {valid_end:%Y-%m-%d} ({days_valid} days left), serial {serial}")

        if status != 'ISSUED' or days_valid <= THRESHOLD_DAYS:
            raise RuntimeError(
                f"GoDaddy cert {cert_id} is not renewed yet ({status}, {days_valid} days left). "
                f"Renew it in GoDaddy and wait until it is issued, or set the renewed cert's ID in DOMAIN_CONFIG")

        with urllib.request.urlopen(urllib.request.Request(f"{url}/download", headers=headers), timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        certificate = data['pems']['certificate']
        chain = data['pems']['intermediate'] + "\n" + data['pems']['root']
    except (urllib.error.URLError, OSError) as e:
        # Only the error type is reported. Headers (API key) are never printed
        raise RuntimeError(f"GoDaddy request failed for cert {cert_id}: {type(e).__name__}") from e
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise RuntimeError(f"Unexpected GoDaddy response for cert {cert_id}: {type(e).__name__}") from e
    return certificate, chain


# Imports a certificate into ACM. If cert_arn is provided, reimports to the same ARN.
# Otherwise, creates a new ACM certificate entry and returns the new ARN
def import_to_acm(certificate, private_key, chain, cert_arn=None):
    acm = boto3.client('acm', region_name=TARGET_REGION)
    params = {
        "Certificate": certificate.encode('utf-8'),
        "PrivateKey": private_key.encode('utf-8'),
    }
    if chain:
        params["CertificateChain"] = chain.encode('utf-8')
    if cert_arn:
        params["CertificateArn"] = cert_arn
    return acm.import_certificate(**params)['CertificateArn']


# Returns a list of all Load Balancer ARNs in the configured region
def get_all_lb_arns():
    elbv2 = boto3.client('elbv2', region_name=TARGET_REGION)
    arns = []
    for page in elbv2.get_paginator('describe_load_balancers').paginate():
        arns.extend(lb['LoadBalancerArn'] for lb in page['LoadBalancers'])
    return arns


# Scans all non-port-80 listeners across all LBs and returns:
#   domain_listener_arn_map   = {domain: [listener_arns]} for certs expiring within the threshold
#   expired_certs_listener_map = {listener_arn: [expired_cert_arns]} for this domain only
def get_listener_arns_by_domain(load_balancer_arns, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=TARGET_REGION)
    acm = boto3.client('acm', region_name=TARGET_REGION)

    domain_listener_arn_map = {}
    expired_certs_listener_map = {}

    for domain in ssl_map:
        for lb_arn in load_balancer_arns:
            try:
                listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
            except (ClientError, BotoCoreError) as e:
                log_error(f"describe_listeners failed for {lb_arn}", e)
                continue

            for listener in listeners:
                if listener['Port'] == 80:
                    continue
                listener_arn = listener['ListenerArn']

                try:
                    certs = elbv2.describe_listener_certificates(ListenerArn=listener_arn).get('Certificates', [])
                except (ClientError, BotoCoreError) as e:
                    log_error(f"describe_listener_certificates failed for {listener_arn}", e)
                    continue

                for cert in certs:
                    # ACM can only describe ACM certs (e.g. skip IAM server certificates)
                    if ":acm:" not in cert['CertificateArn']:
                        print(f"\t[SKIPPED] non-ACM cert on listener {listener_arn}: {cert['CertificateArn']}")
                        continue

                    try:
                        cert_detail = acm.describe_certificate(CertificateArn=cert['CertificateArn'])['Certificate']
                        expiry = cert_detail.get('NotAfter')
                        days_remaining = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
                    except (ClientError, BotoCoreError, AttributeError) as e:
                        log_error(f"describe_certificate failed for {cert['CertificateArn']}", e)
                        continue

                    # Only touch certs for the domain being renewed
                    if cert_detail.get('DomainName') != domain:
                        continue

                    # EXPIRED certs of this domain are removed after the renewal
                    if cert_detail.get('Status') == 'EXPIRED':
                        expired_list = expired_certs_listener_map.setdefault(listener_arn, [])
                        if cert['CertificateArn'] not in expired_list:
                            expired_list.append(cert['CertificateArn'])

                    # Expiring within the threshold (expired certs have negative days, so they match too)
                    if days_remaining <= THRESHOLD_DAYS:
                        domain_listener_arn_map.setdefault(domain, [])
                        if listener_arn not in domain_listener_arn_map[domain]:
                            domain_listener_arn_map[domain].append(listener_arn)

    return domain_listener_arn_map, expired_certs_listener_map


# For each expiring domain, fetches a renewed cert from GoDaddy, imports it to ACM,
# then attaches it to all affected listeners. If the expiring cert is the default cert
# on the listener, it also replaces the default cert with the renewed one
def modify_listener_cert_by_domain(listener_arns_map, ssl_map, api_key):
    elbv2 = boto3.client('elbv2', region_name=TARGET_REGION)
    acm = boto3.client('acm', region_name=TARGET_REGION)

    for domain, listener_arns in listener_arns_map.items():
        print(f"\nProcessing {domain}...")

        # If the download or import fails, skip this domain and keep processing the others
        try:
            cert_id, private_key, cert_pem, chain_pem = ssl_map[domain]
            source = f"GoDaddy cert {cert_id}" if cert_id else "the provided cert.pem"

            # Get the cert first. The GoDaddy calls only read, so a dry run also shows whether GoDaddy has the renewed cert
            if cert_id:
                pem_cert, chain_cert = get_godaddy_cert(cert_id, api_key)
            else:
                pem_cert, chain_cert = cert_pem, chain_pem  # provided cert.pem, and the chain if given

            if DRY_RUN:
                print(f"\t[DRY RUN] Would import the cert from {source} into ACM")
                certificate_arn = "<new-acm-cert-arn>"
            else:
                print(f"\t[ACTION] Got the cert from {source}, importing it to ACM")
                certificate_arn = import_to_acm(pem_cert, private_key, chain_cert)
        except (ClientError, BotoCoreError, RuntimeError, KeyError, IndexError) as e:
            log_error(f"Skipping {domain}: could not obtain/import renewed cert", e)
            continue

        for listener_arn in listener_arns:
            # If any step fails for a listener, skip the rest of that listener and move on
            try:
                lb = listener_arn.split("/")[2]
                lb_id = listener_arn.split("/")[3]
                listener_id = listener_arn.split("/")[4]

                # Attach the new cert to the listener
                if DRY_RUN:
                    print(f"\t[DRY RUN] Would add cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")
                else:
                    elbv2.add_listener_certificates(
                        ListenerArn=listener_arn,
                        Certificates=[{'CertificateArn': certificate_arn}]
                    )
                    print(f"\t[ACTION] Added cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")

                # Check if the expiring cert is the default cert on the listener
                listener = elbv2.describe_listeners(ListenerArns=[listener_arn])['Listeners'][0]
                default_cert_arn = listener['Certificates'][0]['CertificateArn']
                cert_detail = acm.describe_certificate(CertificateArn=default_cert_arn)['Certificate']
                default_domain = cert_detail.get('DomainName')

                # Replace the default cert with the renewed cert
                if domain == default_domain:
                    if DRY_RUN:
                        print(f"\t[DRY RUN] Would replace default cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")
                    else:
                        elbv2.modify_listener(
                            ListenerArn=listener_arn,
                            Certificates=[{'CertificateArn': certificate_arn}]
                        )
                        print(f"\t[ACTION] Replaced default cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")
            except (ClientError, BotoCoreError, IndexError, KeyError) as e:
                log_error(f"Failed updating listener {listener_arn} for {domain}", e)
                continue


# Remove certs in expired state
def delete_certs_from_listener(expired_certs_listener_map):
    elbv2 = boto3.client('elbv2', region_name=TARGET_REGION)

    for listener_arn, cert_arns in expired_certs_listener_map.items():
        print("\nRemoving Expired Certs...")
        try:
            if DRY_RUN:
                print(f"[DRY RUN] Would remove {len(cert_arns)} cert(s) from listener: {listener_arn}")
                for arn in cert_arns:
                    print(f"\t[DRY RUN] - {arn}")
            else:
                elbv2.remove_listener_certificates(
                    ListenerArn=listener_arn,
                    Certificates=[{'CertificateArn': arn} for arn in cert_arns]
                )
                print(f"Removed {len(cert_arns)} cert(s) from listener: {listener_arn}")
                for arn in cert_arns:
                    print(f"\t[REMOVED] - {arn}")
        except (ClientError, BotoCoreError) as e:
            log_error(f"Failed removing expired certs from listener {listener_arn}", e)
            continue


# Reads the domain from the event. Accepts the transformed event or the raw ACM event
def get_event_domain(event):
    if not isinstance(event, dict):
        return None
    name = event.get("DOMAIN_NAME") or (event.get("detail") or {}).get("CommonName")
    return name.strip().lower() if isinstance(name, str) else None


# Returns the DOMAIN_CONFIG key that matches the event's domain, or None.
# "pldtglobal.com" and "*.pldtglobal.com" both match the "*.pldtglobal.com" entry.
def find_config_key(domain_name):
    if not domain_name:
        return None
    for key in DOMAIN_CONFIG:
        if domain_name in (key.lower(), key.lower().removeprefix("*.")):
            return key
    return None


def lambda_handler(event, context):
    ERRORS.clear()

    domain_name = get_event_domain(event)
    print(f"DRY_RUN = {DRY_RUN} | DOMAIN_NAME = {domain_name}")

    # Renew only the domain in the event. Unknown domains are ignored
    config_key = find_config_key(domain_name)
    if config_key is None:
        print(f"[IGNORED] {domain_name} is not in DOMAIN_CONFIG. Nothing to do.")
        return {"status": "ignored", "domain": domain_name}

    account_id, account_name = get_account_info()
    print(f"[ACCOUNT] {account_name} ({account_id}) {TARGET_REGION}")

    # Secrets are required. If they can't be loaded, stop before touching anything
    try:
        godaddy_api_key = json.loads(get_secret("godaddy/api-key"))['api_key']

        # SSL_MAP = {domain: [certification_id, private_key]}, built for ONLY the domain from the event
        entry = DOMAIN_CONFIG[config_key]
        cert_id, key_secret_name = entry[0], entry[1]
        cert_secret_name = entry[2] if len(entry) > 2 else None
        if bool(cert_id) == bool(cert_secret_name):
            raise ValueError(f"{config_key}: use either a certification_id or a cert secret name (third item)")

        # An item that starts with "-----BEGIN" is pasted PEM text. Anything else is a Secrets Manager secret name
        private_key = key_secret_name if key_secret_name.lstrip().startswith("-----BEGIN") else get_secret(key_secret_name)
        cert_pem = None
        if cert_secret_name:
            cert_pem = cert_secret_name if cert_secret_name.lstrip().startswith("-----BEGIN") else get_secret(cert_secret_name)
        chain_item = entry[3] if len(entry) > 3 else None
        if chain_item and not cert_secret_name:
            raise ValueError(f"{config_key}: a chain (fourth item) is only used with a provided cert (third item)")
        chain_pem = None
        if chain_item:
            chain_pem = chain_item if chain_item.lstrip().startswith("-----BEGIN") else get_secret(chain_item)
        ssl_map = {config_key: [cert_id, private_key, cert_pem, chain_pem]}
    except (ClientError, BotoCoreError, ValueError, KeyError) as e:
        raise RuntimeError(f"Could not load secrets: {type(e).__name__}: {e}") from e

    # Extract all the LBs in the configured region
    try:
        load_balancer_arns = get_all_lb_arns()
    except (ClientError, BotoCoreError) as e:
        raise RuntimeError(f"Could not list load balancers: {type(e).__name__}: {e}") from e

    domain_listener_arn_map, expired_cert_listener_map = get_listener_arns_by_domain(load_balancer_arns, ssl_map)

    modify_listener_cert_by_domain(domain_listener_arn_map, ssl_map, godaddy_api_key)
    delete_certs_from_listener(expired_cert_listener_map)

    # Summary of anything that failed along the way
    if ERRORS:
        print(f"\nCompleted with {len(ERRORS)} error(s):")
        for error in ERRORS:
            print(f"\t- {error}")
        raise RuntimeError(f"Completed with {len(ERRORS)} error(s): {ERRORS}")

    return {
        "status": "dry_run" if DRY_RUN else "done",
        "domain": domain_name,
        "listeners": domain_listener_arn_map,
    }
