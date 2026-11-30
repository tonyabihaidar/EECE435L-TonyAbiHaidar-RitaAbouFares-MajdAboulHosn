"""Print the current TOTP code for a base32 secret (demo helper for MFA).

Usage::

    python scripts/totp_code.py <BASE32_SECRET>

An authenticator app (Google Authenticator, Microsoft Authenticator, ...)
produces the same code; this helper only makes the Postman demonstration
reproducible on a machine without a phone.
"""
import argparse
import time

import pyotp


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("secret", help="Base32 secret returned by POST /mfa/enroll")
    args = parser.parse_args()
    totp = pyotp.TOTP(args.secret.strip().replace(" ", ""))
    remaining = 30 - int(time.time()) % 30
    print(f"Current code: {totp.now()}  (valid for about {remaining} more seconds)")


if __name__ == "__main__":
    main()
