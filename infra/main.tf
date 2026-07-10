# NimbusPay settlement infrastructure -- INTENTIONALLY INSECURE Terraform (demo).
# DO NOT DEPLOY. Planted: public S3 ACL (CWE-732), no SSE (CWE-311), open SSH (CWE-284).

# Settlement report bucket, world-readable -- VULN CWE-732 / CWE-311 (no encryption).
resource "aws_s3_bucket" "settlements" {
  bucket = "nimbuspay-settlement-reports-prod"
  acl    = "public-read"
}

# Separate ACL resource form (also world-readable) -- VULN CWE-732.
resource "aws_s3_bucket_acl" "settlements" {
  bucket = aws_s3_bucket.settlements.id
  acl    = "public-read"
}

# Bastion security group opening SSH (port 22) to the entire internet -- VULN CWE-284.
resource "aws_security_group" "bastion_ssh" {
  name = "nimbuspay-bastion-ssh"

  ingress {
    # Open to the entire internet:
    cidr_blocks = ["0.0.0.0/0"]
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
  }
}
