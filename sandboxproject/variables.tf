variable "region" {
  description = "AWS region"
  type        = string
}

variable "account_id" {
  description = "AWS account ID"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID where the load balancers will be deployed"
  type        = string
}

variable "subnet_ids" {
  description = "List of subnet IDs for the load balancers"
  type        = list(string)
}

variable "ami_id" {
  description = "AMI ID of EC2 Instance"
  type        = string
}

variable "ec2_sg" {
  description = "SG of EC2 Instance"
  type        = string
}

variable "target01_group_arn" {
  description = "ARN of the target group to forward traffic to"
  type        = string
}

variable "target02_group_arn" {
  description = "ARN of the target group to forward traffic to"
  type        = string
}