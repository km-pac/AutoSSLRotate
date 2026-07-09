"""
Author: KYLE MELVIN PACIS 
Description:
    Automated SSL Certificate Rotation for AWS ALB via GoDaddy API

    Automates SSL renewal on AWS ALBs by detecting expiring certificates, fetching renewed certs from GoDaddy, importing them into ACM, and attaching them to the affected listeners.
"""

import boto3
import requests
import json
from datetime import datetime, timezone

AWS_REGION = "ap-southeast-1"

# Retrieves secret value from AWS Secrets Manager
def get_secret(secret_name):
    client = boto3.client('secretsmanager', region_name=AWS_REGION)
    return client.get_secret_value(SecretId=secret_name)['SecretString']

# Downloads the certificate PEM and chain from GoDaddy API using the certificate ID
def get_godaddy_cert(cert_id, api_key):
    url = f"https://api.godaddy.com/v1/certificates/{cert_id}/download"
    headers = {"Authorization": api_key}
    data = requests.get(url, headers=headers).json()
    certificate = data['pems']['certificate']
    chain = data['pems']['intermediate'] + "\n" + data['pems']['root']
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
            listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
            for listener in listeners:
                if listener['Port'] == 80:
                    continue
                listener_arn = listener['ListenerArn']
                certs = elbv2.describe_listener_certificates(ListenerArn=listener_arn).get('Certificates', [])

                for cert in certs:
                    cert_detail = acm.describe_certificate(CertificateArn=cert['CertificateArn'])['Certificate']
                    expiry = cert_detail.get('NotAfter')
                    days_remaining = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days

                    # Checks whether the cert is in EXPIRED status
                    if cert_detail.get('Status') == 'EXPIRED':
                        expired_certs_listener_map.setdefault(listener_arn, []).append(cert['CertificateArn'])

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
        
        cert_id = ssl_map[domain][0]
        private_key = ssl_map[domain][1]
        
        pem_cert, chain_cert = get_godaddy_cert(cert_id, GODADDY_API_KEY)
        certificate_arn = import_to_acm(pem_cert, private_key, chain_cert)
        
        for listener_arn in listener_arns:
            lb = listener_arn.split("/")[2]
            lb_id = listener_arn.split("/")[3]
            listener_id = listener_arn.split("/")[4]

            # Attach the new cert to the listener
            elbv2.add_listener_certificates(
                ListenerArn=listener_arn,
                Certificates=[{'CertificateArn': certificate_arn}]
            )
            print(f"\tACTION: Added cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")
            
            # Check if the expiring cert is the default cert on the listener
            listener = elbv2.describe_listeners(ListenerArns=[listener_arn])['Listeners'][0] 
            default_cert_arn = listener['Certificates'][0]['CertificateArn']
            cert_detail = acm.describe_certificate(CertificateArn=default_cert_arn)['Certificate']
            default_domain = cert_detail.get('DomainName')

            # Replace the default cert with the renewed cert
            if domain == default_domain:         
                elbv2.modify_listener(
                    ListenerArn=listener_arn,
                    Certificates=[{'CertificateArn': certificate_arn}]
                )
                print(f"\tACTION: Replaced default cert for {domain} => LoadBalancer Name: {lb} | LoadBalancerID: {lb_id} | ListenerId: {listener_id}")

# Remove certs in expired state
def delete_certs_from_listener(expired_certs_listener_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)

    # Remove all expired certs per listener
    for listener_arn, cert_arns in expired_certs_listener_map.items():
        elbv2.remove_listener_certificates(
            ListenerArn=listener_arn,
            Certificates=[{'CertificateArn': arn} for arn in cert_arns]
        )
        print(f"Removed {len(cert_arns)} cert(s) from listener: {listener_arn}")


############ MAIN STARTS HERE ############

# GODADDY API KEY from AWS SECRETS MANAGER
GODADDY_API_KEY = json.loads(get_secret("godaddy/api-key"))['api_key']

# Map of SSL cert
# SSL_MAP = {domain: [certification_id, private_key]}
SSL_MAP = {
    "*.tinbo.ph": ["hmiqljw2ts2iihmabzks8rpglfj9zvo5", get_secret("privkey/tinbo.ph")],
    "*.pldtglobal.com": ["eicodd7p9fzvmbenauhisvsqltoolgcr", get_secret("privkey/pldtglobal.com")],
    "*.vortex.ph": ["qhm6joxezs8tbonmozwuxxgxyita5s2f", get_secret("privkey/vortex.ph")]
}

# Extract all the LB in the configured region
load_balancer_arns = get_all_lb_arns()

print("\nLoad Balancers detected:")
for count, load_balancer_arn in enumerate(load_balancer_arns):
    print(f"\t{count}: {load_balancer_arn}")

DOMAIN_LISTENER_ARN_MAP, EXPIRED_CERT_LISTENER_MAP = get_listener_arns_by_domain(load_balancer_arns, SSL_MAP)

print(EXPIRED_CERT_LISTENER_MAP)

modify_listener_cert_by_domain(DOMAIN_LISTENER_ARN_MAP, SSL_MAP)