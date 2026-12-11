"""Test values.

Secret-looking tokens are assembled at runtime from pieces, so this repository never contains a
literal that a secret scanner (or GitHub push protection) would flag. None of these are real.
"""

AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"  # AWS's documented example key
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"
SLACK_TOKEN = "xo" + "xb-" + "1234567890-" + "abcdefghijKLMNOP"
STRIPE_KEY = "sk" + "_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE_KEY = "AI" + "za" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
OPENAI_KEY = "sk-" + "proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"
# header {"alg":"HS256","typ":"JWT"} . payload {"sub":"1234567890"} . fake signature
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dGhpc2lzbm90YXJlYWxzaWc"
PRIVATE_KEY = (
    "-----BEGIN " + "RSA PRIVATE KEY-----\n"
    "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
    "-----END " + "RSA PRIVATE KEY-----"
)

VALID_CARDS = {
    "visa": "4242 4242 4242 4242",
    "mastercard": "5555-5555-5555-4444",
    "amex": "3782 822463 10005",
    "discover": "6011111111111117",
}
