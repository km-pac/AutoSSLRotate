locals {
  cert_a = "arn:aws:acm:${var.region}:${var.account_id}:certificate/12d83bc7-e371-4210-b37e-1748b9de867c"
  cert_b = "arn:aws:acm:${var.region}:${var.account_id}:certificate/1eca3f7f-97cf-41a6-bd79-1990e6516bc0"
  cert_c = "arn:aws:acm:${var.region}:${var.account_id}:certificate/08d1047e-a2fe-43c8-8df9-7c599e06f736"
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
  certificate_arn   = local.cert_a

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