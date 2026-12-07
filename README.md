# cloud-infra-automation

Cloud Infrastructure team automation, co-hosted on the EC2 web server
`i-09daf85c55e1ab7f7` (dev) / prod in account **344327960130**. Two web apps run
as independent local services behind a single **nginx** reverse proxy, separated
by URL path:

| Path | App | Backend | Purpose |
|------|-----|---------|---------|
| `/url-lookup/` | `url-lookup/` (FastAPI) | 127.0.0.1:8000 | Resolve a URL/hostname to its AWS account + resource |
| `/zone-sharing/` | `zone-sharing/` (Flask) | 127.0.0.1:8080 | Cross-account Route 53 private hosted zone sharing |
| `/iam-sso/` | `iam-sso/` (Flask) | 127.0.0.1:8090 | Create Identity Center permission sets; edit child-account IAM policies (reads from AWS Config) |

Both bind to **loopback only**; nginx is the sole entry point and routes by path
(stripping the prefix so each app serves from `/`).

## Layout

```
cloud-infra-automation/
├── nginx/cloud-infra.conf         reverse-proxy path routing (both apps)
├── iam/                           CloudFormation for shared + spoke IAM + audit table
│   ├── CloudInfraEc2Role-tooling.yaml          instance role (344327960130)
│   ├── CsaaInfraResolverReadRole-stackset.yaml read-only Route53 spoke role (org-wide)
│   ├── CsaaRoute53ZoneSharingRole-stackset.yaml zone-sharing spoke role (org-wide)
│   └── csaa-url-resolver-table.yaml            audit DynamoDB table (344327960130)
├── url-lookup/                    FastAPI resolver app
│   ├── app.py resolver.py audit.py requirements.txt
│   └── deploy/ (url-lookup.service, install.sh)
└── zone-sharing/                  Flask zone-sharing app
    ├── ShareHostedZoneAutomation.py requirements.txt
    └── deploy/ (zone-sharing.service, install.sh)
```

## Shared IAM (account 344327960130 + org-wide)

The single instance role **`CloudInfraEc2Role`** serves BOTH apps:
- Assumes `CsaaRoute53ZoneSharingRole` (zone sharing) and `CsaaInfraResolverReadRole`
  (resolver reads) in any account.
- Reads the org Config aggregator (resolver zone discovery + ENI attribution).
- Reads Route 53 locally; writes audit records to `csaa-url-resolver`.
It replaced the former full-IAM `Cloud9Role` on the instance.

Deploy status: instance role, both spoke-role StackSets, and the audit table are
deployed. See `iam/` templates for details.

## Deploy the apps (per app, via SSM on the instance)

Clone/pull this repo on the instance, then run each app's installer:

```
# URL lookup
cd cloud-infra-automation/url-lookup && sudo bash deploy/install.sh
# Zone sharing
cd cloud-infra-automation/zone-sharing && sudo bash deploy/install.sh
```

Then install the reverse proxy:

```
sudo dnf install -y nginx
sudo cp cloud-infra-automation/nginx/cloud-infra.conf /etc/nginx/conf.d/
sudo nginx -t && sudo systemctl enable --now nginx && sudo systemctl reload nginx
```

## IAM Identity Center tool (iam-sso)
Deploy order:
1. StackSet `iam/CsaaIdentityCenterPolicyEditRole-stackset.yaml` to child accounts (write role, edits existing policies only).
2. `iam/CsaaIdentityCenterPermissionSetRole.yaml` once, in the Identity Center admin account.
3. Update the `CloudInfraEc2Role` stack (adds `sts:AssumeRole` on both roles).
4. On the instance: `cd iam-sso && sudo bash deploy/install.sh`, then set `SSO_ADMIN_ROLE_ARN` in `/etc/systemd/system/iam-sso.service` and restart (aggregator defaults to `us-regions`).
5. Until SSO is live, dev uses `nginx/cloud-infra-interim.conf` (no login): `sudo cp nginx/cloud-infra-interim.conf /etc/nginx/conf.d/cloud-infra.conf`, then `nginx -t` and reload. Once SSO is live, `nginx/cloud-infra.conf` allows any signed-in user on `/iam-sso/`; restrict later by pointing its `auth_request` at `/oauth2/auth/<GROUP_OBJECT_ID>`.
Every applied change also writes one item to DynamoDB table `csaa-identity-center-requests` (`iam/csaa-identity-center-requests-table.yaml`, 344327960130): `request_number`, `date`, `time` (UTC), `action`, `submitted_by`, `details`.
Every write is previewed first (dry run) and logged as a JSON `audit` line in journald (`journalctl -u iam-sso`).

## Acceptance test (URL lookup)

Direct (pre-nginx):
```
curl -s -X POST http://127.0.0.1:8000/api/resolve \
  -H 'Content-Type: application/json' \
  -d '{"url":"progress-p.private.np.aws.csaa.pri"}' | python3 -m json.tool
```
Through nginx:
```
curl -s -X POST http://127.0.0.1/url-lookup/api/resolve \
  -H 'Content-Type: application/json' \
  -d '{"url":"progress-p.private.np.aws.csaa.pri"}' | python3 -m json.tool
```
Expected: resolves to the `kh-test-progress` internal ELB in account
608859702194, and writes an audit item to the `csaa-url-resolver` DynamoDB table.

## Notes / TODO

- **Auth**: `url-lookup` records `requester` as `unknown` until fronted by SSO/an
  ALB injecting the user (the app honors `x-amzn-oidc-identity`/`x-forwarded-user`).
  Add auth before broad ("all users") exposure.
- **IMDSv2**: ensure the instance enforces `HttpTokens=required`.
- **zone-sharing** zone-sharing serves index.html from its bundled static/ folder; the form action is relative (create-vpc-association)
    so it stays prefix-safe when reached via /zone-sharing/ (nginx strips the prefix)..
- **TLS**: this config listens on :80. Add a TLS server block / cert for prod.
