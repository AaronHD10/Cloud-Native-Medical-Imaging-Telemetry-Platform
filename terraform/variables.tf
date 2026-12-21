variable "aws_region" {
  description = "AWS region for the EC2 deployment"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix applied to AWS resources"
  type        = string
  default     = "pyc-telehealth"
}

variable "instance_type" {
  description = "EC2 instance size"
  type        = string
  default     = "t3.micro"
}

variable "key_pair_name" {
  description = "Existing AWS EC2 SSH key pair name"
  type        = string
}

variable "allowed_ssh_cidr" {
  description = "CIDR block allowed to connect over SSH"
  type        = string
  default     = "0.0.0.0/0"
}

variable "root_volume_gb" {
  description = "Encrypted gp3 root volume size in GiB"
  type        = number
  default     = 20
}
