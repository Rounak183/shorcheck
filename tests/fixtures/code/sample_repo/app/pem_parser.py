# A header used as a constant in parsing code is not a committed key.
BEGIN = "-----BEGIN RSA PRIVATE KEY-----"


def is_pem(line):
    return line.strip() == BEGIN
