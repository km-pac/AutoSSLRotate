"""
Author: KYLE MELVIN PACIS 
Description:
    Automated SSL Certificate Rotation for AWS ALB via GoDaddy API

    Automates SSL renewal on AWS ALBs by detecting expiring certificates, fetching renewed certs from GoDaddy, importing them into ACM, and attaching them to the affected listeners.
"""

import sys
import boto3
import requests
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError, BotoCoreError

AWS_REGION = "ap-southeast-1"

# SAFE MODE: when True, nothing is written to AWS. Write calls are only printed.
DRY_RUN = True

# Errors collected during the run. A failure on one item is logged here and the run continues.
ERRORS = []

# Extract the info about the current AWS Account
def get_account_info():
    # Account number: works with any valid credentials, no extra permissions
    account_id = boto3.client('sts').get_caller_identity()['Account']
    account_name = None
    
    # IAM account alias (needs iam:ListAccountAliases). This is the sign-in alias, not the account name
    try:
        aliases = boto3.client('iam').list_account_aliases()['AccountAliases']
        account_name = aliases[0] if aliases else None
    except ClientError:
        pass

    # Account name from the Account Management API (needs account:GetAccountInformation)
    if not account_name:
        try:
            account_name = boto3.client('account').get_account_information()['AccountName']
        except (ClientError, KeyError, AttributeError):
            pass

    # Name from AWS Organizations (needs organizations:DescribeAccount usually only works from the management or a delegated admin account)
    if not account_name:
        try:
            account_name = boto3.client('organizations').describe_account(
                AccountId=account_id)['Account']['Name']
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
    client = boto3.client('secretsmanager', region_name=AWS_REGION)
    return client.get_secret_value(SecretId=secret_name)['SecretString']

# Downloads the certificate PEM and chain from GoDaddy API using the certificate ID
def get_godaddy_cert(cert_id, api_key):
    url = f"https://api.godaddy.com/v1/certificates/{cert_id}/download"
    headers = {"Authorization": api_key}
    try:
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        data = response.json()
        certificate = data['pems']['certificate']
        chain = data['pems']['intermediate'] + "\n" + data['pems']['root']
    except requests.exceptions.RequestException as e:
        # Only the status/error type is reported. Headers (API key) are never printed
        raise RuntimeError(f"GoDaddy request failed for cert {cert_id}: {type(e).__name__}") from e
    except (ValueError, KeyError, TypeError) as e:
        raise RuntimeError(f"Unexpected GoDaddy response for cert {cert_id}: {type(e).__name__}") from e
    return certificate, chain

# Imports a certificate into ACM. If cert_arn is provided, reimports to the same ARN. Renewal process
# Otherwise, creates a new ACM certificate entry and returns the new ARN
def import_to_acm(certificate, private_key, chain, cert_arn=None):
    acm = boto3.client('acm', region_name=AWS_REGION)
    params = {
        "Certificate": certificate.encode('utf-8'),
        "PrivateKey": private_key.encode('utf-8'),
        "CertificateChain": chain.encode('utf-8')
    }
    if cert_arn:
        params["CertificateArn"] = cert_arn  
    return acm.import_certificate(**params)['CertificateArn']

# Returns a list of all Application Load Balancer ARNs in the configured region
def get_all_lb_arns():
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    load_balancers = elbv2.describe_load_balancers()['LoadBalancers']
    load_balancers_arns = []
    
    for load_balancer in load_balancers:
        load_balancers_arns.append(load_balancer['LoadBalancerArn'])

    return load_balancers_arns 

# Scans all port (except port 80) listeners across all LBs and returns a map of domain -> [listener_arns]
# domain_listener_arn_map = {domain: [listener_arns]}
# Only includes listeners where the attached cert matches the domain and is expiring within 30 days
def get_listener_arns_by_domain(load_balancer_arns, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    acm = boto3.client('acm', region_name=AWS_REGION)

    domain_listener_arn_map = {}
    expired_certs_listener_map = {}
    threshold_days = 30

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

                    # Checks whether the cert is in EXPIRED status
                    if cert_detail.get('Status') == 'EXPIRED':
                        expired_list = expired_certs_listener_map.setdefault(listener_arn, [])
                        if cert['CertificateArn'] not in expired_list:
                            expired_list.append(cert['CertificateArn'])

                    # Checks whether the cert is for the domain and is expiring within the threshold
                    if cert_detail.get('DomainName') == domain and days_remaining <= threshold_days:
                        domain_listener_arn_map.setdefault(domain, []).append(listener_arn)
                        break                    

    return domain_listener_arn_map, expired_certs_listener_map

# For each expiring domain, fetches a renewed cert from GoDaddy, imports it to ACM,
# then attaches it to all affected listeners. If the expiring cert is the default cert
# on the listener, it also replaces the default cert with the renewed one
def modify_listener_cert_by_domain(listener_arns_map, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    acm = boto3.client('acm', region_name=AWS_REGION)
    
    for domain, listener_arns in listener_arns_map.items():
        print(f"\nProcessing {domain}...")
        
        # If the download or import fails, skip this domain and keep processing the others
        try:
            cert_id = ssl_map[domain][0]
            private_key = ssl_map[domain][1]

            if DRY_RUN:
                print(f"\t[DRY RUN] Would download GoDaddy cert {cert_id} and import it to ACM")
                certificate_arn = "<new-acm-cert-arn>"
            else:
                pem_cert, chain_cert = get_godaddy_cert(cert_id, GODADDY_API_KEY)
                print(f"\t[ACTION] Would download GoDaddy cert {cert_id} and import it to ACM")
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
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)

    # Remove all expired certs per listener
    for listener_arn, cert_arns in expired_certs_listener_map.items():
        print(f"\nRemoving Expired Certs...")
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


############ MAIN STARTS HERE ############

print(f"\nDRY_RUN = {DRY_RUN}")
ACCOUNT_ID, ACCOUNT_NAME = get_account_info()
print(f"[ACCOUNT] {ACCOUNT_NAME} ({ACCOUNT_ID})")

# Secrets are required. If they can't be loaded, stop before touching anything
try:
    # GODADDY API KEY from AWS SECRETS MANAGER
    GODADDY_API_KEY = json.loads(get_secret("godaddy/api-key"))['api_key']

    # Map of SSL cert
    # SSL_MAP = {domain: [certification_id, private_key]}
    SSL_MAP = {
        "*.pldtglobal.com": ["eicodd7p9fzvmbenauhisvsqltoolgcr", get_secret("privkey/pldtglobal.com")]
    }
except (ClientError, BotoCoreError, ValueError, KeyError) as e:
    print(f"FATAL: could not load secrets: {type(e).__name__}: {e}")
    sys.exit(1)

# Extract all the LB in the configured region
try:
    load_balancer_arns = get_all_lb_arns()
except (ClientError, BotoCoreError) as e:
    print(f"FATAL: could not list load balancers: {type(e).__name__}: {e}")
    sys.exit(1)

# DEBUG - Prints all the LB within the account
# print("\nLoad Balancers detected:")
# for count, load_balancer_arn in enumerate(load_balancer_arns):
#     print(f"\t{count}: {load_balancer_arn}")

DOMAIN_LISTENER_ARN_MAP, EXPIRED_CERT_LISTENER_MAP = get_listener_arns_by_domain(load_balancer_arns, SSL_MAP)

modify_listener_cert_by_domain(DOMAIN_LISTENER_ARN_MAP, SSL_MAP)
delete_certs_from_listener(EXPIRED_CERT_LISTENER_MAP)

# Summary of anything that failed along the way
if ERRORS:
    print(f"\nCompleted with {len(ERRORS)} error(s):")
    for error in ERRORS:
        print(f"\t- {error}")
    sys.exit(1)
