# ADR 0088 — Bind named S3-compatible credentials to their endpoint

An S3-compatible provider can issue a static access key pair without offering
AWS STS. Hardening a named S3 profile explicitly imports the pair and the
resolved HTTPS endpoint as one Global Value. AWS keeps the existing
default-backed STS path for its native profiles.

The Approval Service resolves the named profile from the launcher’s config
snapshot. It accepts an S3-specific endpoint from a referenced services
section or the profile endpoint. The service emits only that S3 endpoint in
the generated config, checks it against the selected Global Value, and
restricts use to the verified official AWS CLI running S3 commands. Command
line endpoint, TLS and debug overrides are rejected before Secret Use. The
credential helper verifies its live parent through the existing PID, Target
and argument binding before applying the original keys. The endpoint is
checked again when the keys are loaded. A config change cannot redirect a
stored pair.

The operation goes through the AWS Secret Gate as Elevated Secret
Application, including reads. A read can require the same reusable keys as a
write. Existing AWS rules for Elevated Secret Application and Denial
Thresholds apply. The named route is created inside the Approval Service
after verification and cannot be selected by sending an inject request.

See [AWS Hardener](../../src/isotopes/hardeners/aws_cli.md#named-s3-compatible-profiles)
for setup.
