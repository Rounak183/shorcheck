resource "google_compute_ssl_policy" "legacy" {
  name            = "legacy-policy"
  profile         = "COMPATIBLE"
  min_tls_version = "TLS_1_0"
}

resource "google_compute_ssl_policy" "modern" {
  name            = "modern-policy"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "pq" {
  port       = 8443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
