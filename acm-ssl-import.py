import boto3
import requests
import json
from datetime import datetime, timezone

AWS_REGION = "ap-southeast-1"

def get_secret(secret_name):
    client = boto3.client('secretsmanager', region_name=AWS_REGION)
    return client.get_secret_value(SecretId=secret_name)['SecretString']

def get_godaddy_cert(cert_id, api_key):
    url = f"https://api.godaddy.com/v1/certificates/{cert_id}/download"
    headers = {"Authorization": api_key}
    data = requests.get(url, headers=headers).json()
    certificate = data['pems']['certificate']
    chain = data['pems']['intermediate'] + "\n" + data['pems']['root']
    return certificate, chain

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


# GODADDY API KEY from AWS SECRETS MANAGER
GODADDY_API_KEY = json.loads(get_secret("godaddy/api-key"))['api_key']


# SSL CERTIFICATE ID and PRIVKEY mapping
SSL_MAP = {
    "*.tinbo.ph": ["hmiqljw2ts2iihmabzks8rpglfj9zvo5", get_secret("privkey/tinbo.ph")],
    "*.pldtglobal.com": ["eicodd7p9fzvmbenauhisvsqltoolgcr", get_secret("privkey/pldtglobal.com")],
    "*.vortex.ph": ["qhm6joxezs8tbonmozwuxxgxyita5s2f", get_secret("privkey/vortex.ph")]
}

# Get all Load Balancer ARNs
def get_all_lb_arns():
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    load_balancers = elbv2.describe_load_balancers()['LoadBalancers']
    load_balancers_arns = []
    
    for load_balancer in load_balancers:
        load_balancers_arns.append(load_balancer['LoadBalancerArn'])

    return load_balancers_arns 

# Extract listener arns for all load balancers by SSL domain
def get_listener_arns_by_domain(load_balancer_arns, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    acm = boto3.client('acm', region_name=AWS_REGION)

    DOMAIN_LISTENER_ARN_MAP = {}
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
                    if cert_detail.get('DomainName') == domain and days_remaining <= threshold_days:
                        DOMAIN_LISTENER_ARN_MAP.setdefault(domain, []).append(listener_arn)
                        break

    return DOMAIN_LISTENER_ARN_MAP

# Update Listener certs per SSL domain cert
def modify_listener_cert_by_domain(listener_arns_map, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    acm = boto3.client('acm', region_name=AWS_REGION)
    
    for domain, listener_arns in listener_arns_map.items():
        print(f"Processing {domain}...")
        
        cert_id = ssl_map[domain][0]
        private_key = ssl_map[domain][1]
        
        pem_cert, chain_cert = get_godaddy_cert(cert_id, GODADDY_API_KEY)
        certificate_arn = import_to_acm(pem_cert, private_key, chain_cert)
        
        for listener_arn in listener_arns:
            elbv2.add_listener_certificates(
                ListenerArn=listener_arn,
                Certificates=[{'CertificateArn': certificate_arn}]
            )
            print(f"Added cert {domain} to listener {listener_arn}")
            
            listener = elbv2.describe_listeners(ListenerArns=[listener_arn])['Listeners'][0] 
            default_cert_arn = listener['Certificates'][0]['CertificateArn']
            cert_detail = acm.describe_certificate(CertificateArn=default_cert_arn)['Certificate']
            default_domain = cert_detail.get('DomainName')
 
            if domain == default_domain:         
                elbv2.modify_listener(
                    ListenerArn=listener_arn,
                    Certificates=[{'CertificateArn': certificate_arn}]
                )
                print(f"Replaced default cert {domain} on listener {listener_arn}")


# Pull updated SSL configuration from GoDaddy and import it to ACM
#for domain, [cert_id, private_key] in SSL_MAP.items():
#    print(f"Processing {domain}...")
#    pem_cert, chain_cert = get_godaddy_cert(cert_id, GODADDY_API_KEY)
#    certificate_arn = import_to_acm(pem_cert, private_key, chain_cert)
#    SSL_MAP[domain].append(certificate_arn)

load_balancer_arns = get_all_lb_arns()
print("Load Balancers detected:")
for count, load_balancer_arn in enumerate(load_balancer_arns):
    print(f"\t{count}: {load_balancer_arn}")

DOMAIN_LISTENER_ARN_MAP = get_listener_arns_by_domain(load_balancer_arns, SSL_MAP)

modify_listener_cert_by_domain(DOMAIN_LISTENER_ARN_MAP, SSL_MAP)