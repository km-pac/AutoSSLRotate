import boto3
import requests
import json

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
#GODADDY_API_KEY = json.loads(get_secret("godaddy/api-key"))['api_key']


# SSL CERTIFICATE ID and PRIVKEY mapping
SSL_MAP = {
    "*.tinbo.ph": ["hmiqljw2ts2iihmabzks8rpglfj9zvo5", get_secret("privkey/tinbo.ph")],
    "*.pldtglobal.com": ["eicodd7p9fzvmbenauhisvsqltoolgcr", get_secret("privkey/pldtglobal.com")],
    "*.vortex.ph": ["qhm6joxezs8tbonmozwuxxgxyita5s2f", get_secret("privkey/vortex.ph")]
}

# Pull updated SSL configuration from GoDaddy and import it to ACM
#for domain, [cert_id, private_key] in SSL_MAP.items():
#    print(f"Processing {domain}...")
#    pem_cert, chain_cert = get_godaddy_cert(cert_id, GODADDY_API_KEY)
#    arn = import_to_acm(pem_cert, private_key, chain_cert)
#    SSL_MAP[domain].append(arn)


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

    for domain in ssl_map:
        for lb_arn in load_balancer_arns:
            print(domain)
            print(lb_arn)
            listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
            for listener in listeners:
                if listener['Port'] == 80:
                    continue
                listener_arn = listener['ListenerArn']
                certs = elbv2.describe_listener_certificates(ListenerArn=listener_arn).get('Certificates', [])

                for cert in certs:
                    cert_detail = acm.describe_certificate(CertificateArn=cert['CertificateArn'])['Certificate']
                    if cert_detail.get('DomainName') == domain:
                        DOMAIN_LISTENER_ARN_MAP.setdefault(domain, []).append(listener_arn)
                        break

    return DOMAIN_LISTENER_ARN_MAP

# Update Listener certs per SSL domain cert
def add_listener_cert_by_domain(listener_arns_map, ssl_map):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    
    for domain, listener_arns in listener_arns_map.items():
        for listener_arn in listener_arns:
            elbv2.add_listener_certificates(
                ListenerArn=listener_arn,
                Certificates=[{'CertificateArn': ssl_map[domain][2]}]
            ) 



load_balancer_arns = get_all_lb_arns()

DOMAIN_LISTENER_ARN_MAP = get_listener_arns_by_domain(load_balancer_arns, SSL_MAP)















# List ALL certificates within ACM
acm = boto3.client('acm', region_name=AWS_REGION)
response = acm.list_certificates()
for cert in response['CertificateSummaryList']:
    print(f"{cert['DomainName']} >> {cert['CertificateArn']}")



def list_lb_listeners(lb_arn):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
    for listener in listeners:
        print(f"Port: {listener['Port']} -> {listener['ListenerArn']}")
        print(f"Cert: {listener.get('Certificates', [{}])[0].get('CertificateArn', 'None')}")

list_lb_listeners("arn:aws:elasticloadbalancing:us-east-1:123456789:loadbalancer/app/my-lb/xxx")

def update_lb_cert(listener_arn, new_cert_arn):
    elbv2 = boto3.client('elbv2', region_name='us-east-1')
    elbv2.modify_listener(
        ListenerArn=listener_arn,
        Certificates=[{'CertificateArn': new_cert_arn}]
    )
    print(f"Updated listener {listener_arn} with cert {new_cert_arn}")

update_lb_cert(
    "arn:aws:elasticloadbalancing:us-east-1:123456789:listener/app/my-lb/xxx/yyy",
    "arn:aws:acm:us-east-1:123456789:certificate/zzz"
)

def add_lb_cert(listener_arn, cert_arn):
    elbv2 = boto3.client('elbv2', region_name='us-east-1')
    elbv2.add_listener_certificates(
        ListenerArn=listener_arn,
        Certificates=[{'CertificateArn': cert_arn}]
    )
    print(f"Added cert {cert_arn} to listener {listener_arn}")

add_lb_cert(
    "arn:aws:elasticloadbalancing:us-east-1:123456789:listener/app/my-lb/xxx/yyy",
    "arn:aws:acm:us-east-1:123456789:certificate/zzz"
)



def update_lb_cert(lb_arn, new_cert_arn):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
    for listener in listeners:
        elbv2.modify_listener(
            ListenerArn=listener['ListenerArn'],
            Certificates=[{'CertificateArn': new_cert_arn}]
        )
        print(f"  Updated LB: {lb_arn.split('/')[-2]} -> {new_cert_arn}")


def list_cert_resources(cert_arn):
    acm = boto3.client('acm', region_name=AWS_REGION)
    cert = acm.describe_certificate(CertificateArn=cert_arn)['Certificate']
    resources = cert.get('InUseBy', [])
    if resources:
        for resource in resources:
            print(f"  {resource}")
    else:
        print("  No associated resources")

def add_lb_cert(listener_arn, cert_arn):
    elbv2 = boto3.client('elbv2', region_name='us-east-1')
    elbv2.add_listener_certificates(
        ListenerArn=listener_arn,
        Certificates=[{'CertificateArn': cert_arn}]
    )
    print(f"Added cert {cert_arn} to listener {listener_arn}")

def remove_expired_listener_certs(lb_arn):
    elbv2 = boto3.client('elbv2', region_name=AWS_REGION)
    acm = boto3.client('acm', region_name=AWS_REGION)

    listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)['Listeners']
    for listener in listeners:
        listener_arn = listener['ListenerArn']
        certs = elbv2.describe_listener_certificates(ListenerArn=listener_arn)['Certificates']

        for cert in certs:
            cert_arn = cert['CertificateArn']
            is_default = cert.get('IsDefault', False)
            cert_detail = acm.describe_certificate(CertificateArn=cert_arn)['Certificate']
            status = cert_detail['Status']

            if status == 'EXPIRED':
                if is_default:
                    print(f"\tSkipped default expired cert (replace manually): {cert_arn}")
                else:
                    elbv2.remove_listener_certificates(
                        ListenerArn=listener_arn,
                        Certificates=[{'CertificateArn': cert_arn}]
                    )
                    print(f"  Removed expired cert: {cert_arn}")





