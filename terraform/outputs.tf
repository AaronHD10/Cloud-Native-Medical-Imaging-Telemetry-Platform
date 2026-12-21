output "ec2_public_ip" {
  description = "Public IPv4 address of the EC2 server"
  value       = aws_instance.pyc_server.public_ip
}

output "suggested_sslip_domain" {
  description = "Zero-config HTTPS domain compatible with Certbot"
  value       = "${aws_instance.pyc_server.public_ip}.sslip.io"
}

output "ssh_command" {
  description = "SSH connection command"
  value       = "ssh -i <path-to-key.pem> ubuntu@${aws_instance.pyc_server.public_ip}"
}
