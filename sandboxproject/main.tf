locals {
  cert_a = "arn:aws:acm:${var.region}:${var.account_id}:certificate/12d83bc7-e371-4210-b37e-1748b9de867c"
  #cert_b = aws_acm_certificate.pldtglobal_cert.arn
  cert_b = "arn:aws:acm:${var.region}:${var.account_id}:certificate/1eca3f7f-97cf-41a6-bd79-1990e6516bc0"
  cert_c = "arn:aws:acm:${var.region}:${var.account_id}:certificate/08d1047e-a2fe-43c8-8df9-7c599e06f736"
}


# PLDTGLOBAL expiring cert import
data "aws_secretsmanager_secret" "pldtglobal_private_key_md" {
  name = "privkey/pldtglobal.com"
}

data "aws_secretsmanager_secret_version" "pldtglobal_private_key_id" {
  secret_id = data.aws_secretsmanager_secret.pldtglobal_private_key_md.id
}

#resource "aws_acm_certificate" "pldtglobal_cert" {
#  private_key       = data.aws_secretsmanager_secret_version.pldtglobal_private_key_id.secret_string
#  certificate_body  = file("${path.module}/certs/pldtglobal-cert.pem")
#  certificate_chain = file("${path.module}/certs/pldtglobal-chain.pem")
#}

# TINBO expiring cert import
#data "aws_secretsmanager_secret" "tinbo_private_key_md" {
#  name = "privkey/tinbo.ph"
#}
#
#data "aws_secretsmanager_secret_version" "tinbo_private_key_id" {
#  secret_id = data.aws_secretsmanager_secret.tinbo_private_key_md.id
#}
#
#resource "aws_acm_certificate" "tinbo_cert" {
#  private_key       = data.aws_secretsmanager_secret_version.tinbo_private_key_id.secret_string
#  certificate_body  = file("${path.module}/certs/tinbo-cert.pem")
#  certificate_chain = file("${path.module}/certs/tinbo-chain.pem")
#}
#
# VORTEX expiring cert import
#data "aws_secretsmanager_secret" "vortex_private_key_md" {
#  name = "privkey/vortex.ph"
#}
#
#data "aws_secretsmanager_secret_version" "vortex_private_key_id" {
#  secret_id = data.aws_secretsmanager_secret.vortex_private_key_md.id
#}
#
#resource "aws_acm_certificate" "vortex_cert" {
#  private_key       = data.aws_secretsmanager_secret_version.vortex_private_key_id.secret_string
#  certificate_body  = file("${path.module}/certs/vortex-cert.pem")
#  certificate_chain = file("${path.module}/certs/vortex-chain.pem")
#}

resource "aws_instance" "testserver" {
  ami           = var.ami_id 
  instance_type = "t3.micro"
  subnet_id     = var.subnet_ids[0]   

  vpc_security_group_ids = [var.ec2_sg]

  user_data = <<-EOF
    #!/bin/bash
    sed -i 's|PasswordAuthentication no|PasswordAuthentication yes|g' /etc/ssh/sshd_config
    systemctl restart sshd
  EOF
}


resource "aws_security_group" "lb_sg" {
  name        = "lb-security-group"
  description = "Security group for load balancers"
  vpc_id      = var.vpc_id

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = []
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = []
  }
}

resource "aws_lb" "lb1" {
  name               = "lb1-test"
  internal           = true
  load_balancer_type = "application"
  subnets            = var.subnet_ids
  security_groups    = [aws_security_group.lb_sg.id]
}

resource "aws_lb" "lb2" {
  name               = "lb2-test"
  internal           = true
  load_balancer_type = "application"
  subnets            = var.subnet_ids
  security_groups    = [aws_security_group.lb_sg.id]
}

# LB1 - Port 444
resource "aws_lb_listener" "lb1_444" {
  load_balancer_arn = aws_lb.lb1.arn
  port              = 444
  protocol          = "HTTPS"
  certificate_arn   = local.cert_a

  default_action {
    type             = "forward"
    target_group_arn = var.target01_group_arn
  }
}

# LB1 - Port 445
resource "aws_lb_listener" "lb1_445" {
  load_balancer_arn = aws_lb.lb1.arn
  port              = 445
  protocol          = "HTTPS"
  certificate_arn   = local.cert_b

  default_action {
    type             = "forward"
    target_group_arn = var.target01_group_arn
  }
}

# LB1 - Port 446
resource "aws_lb_listener" "lb1_446" {
  load_balancer_arn = aws_lb.lb1.arn
  port              = 446
  protocol          = "HTTPS"
  certificate_arn   = local.cert_a

  default_action {
    type             = "forward"
    target_group_arn = var.target01_group_arn
  }
}

# LB1 - ALL Listeners cert attachment
resource "aws_lb_listener_certificate" "lb1_444_cert_a" {
  listener_arn    = aws_lb_listener.lb1_444.arn
  certificate_arn = local.cert_a
}

resource "aws_lb_listener_certificate" "lb1_445_cert_b" {
  listener_arn    = aws_lb_listener.lb1_445.arn
  certificate_arn = local.cert_b
}

resource "aws_lb_listener_certificate" "lb1_446_cert_a" {
  listener_arn    = aws_lb_listener.lb1_446.arn
  certificate_arn = local.cert_a
}
resource "aws_lb_listener_certificate" "lb1_446_cert_b" {
  listener_arn    = aws_lb_listener.lb1_446.arn
  certificate_arn = local.cert_b
}

# LB2 - Port 443
resource "aws_lb_listener" "lb2_443" {
  load_balancer_arn = aws_lb.lb2.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = local.cert_c

  default_action {
    type             = "forward"
    target_group_arn = var.target02_group_arn
  }
}


# LB2 - ALL Listeners cert attachment
resource "aws_lb_listener_certificate" "lb2_443_cert_a" {
  listener_arn    = aws_lb_listener.lb2_443.arn
  certificate_arn = local.cert_a
}
resource "aws_lb_listener_certificate" "lb2_443_cert_b" {
  listener_arn    = aws_lb_listener.lb2_443.arn
  certificate_arn = local.cert_b
}
resource "aws_lb_listener_certificate" "lb2_443_cert_c" {
  listener_arn    = aws_lb_listener.lb2_443.arn
  certificate_arn = local.cert_c
}


#TEST COMMIT FROM TEST SERVER
