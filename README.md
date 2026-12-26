# AWS Munshi by Cloud Karamchari

> *Munshi* (मुंशी): the trusted record-keeper. Munshi keeps the books for your cloud.

A self-hosted dashboard for one organisation's AWS accounts: **inventory**, **costs**, **risks** and **IAM audits** in one place.
It runs on your own computer or server, only reads from AWS, and keeps its data in your own MongoDB.

![AWS Munshi overview page with sample data](docs/images/overview.png)

| Module | What it gives you |
|---|---|
| **Inventory** | EC2, EBS, RDS, Lambda, EKS, S3, VPCs, load balancers, IAM and more, across accounts and regions. Search, tags, CSV export. |
| **FinOps and billing** | Daily and monthly cost by account and service, forecast, anomalies, and a savings list. Excel export. |
| **Risk** | Security findings with fixes. Accept a risk with a reason and an end date. |
| **Identity** | IAM users, keys, MFA, roles and who can assume them, and IAM Identity Center access. |
| **IAM audits** | Scheduled reviews of admin, privileged and normal users, what admins did in AWS, reminders until someone closes the audit. |
| **AWS activity** | Changes and sign-ins from CloudTrail. |
| **AI chat** | Questions answered from your Munshi data only, with your own model: Claude, ChatGPT, Gemini, or a local one such as Ollama. Off by default. |
| **Users and activity log** | Owner, admin and viewer roles, and a log of who did what in Munshi. |

There is no sign-up: the first person creates the owner's login, and admins add everyone else.

## Screenshots

All screenshots show sample data.

<table>
  <tr>
    <td width="50%"><a href="docs/images/finops.png"><img src="docs/images/finops.png" alt="FinOps page"></a><br><b>FinOps</b>: Cost by service, forecast, savings and anomalies</td>
    <td width="50%"><a href="docs/images/risk.png"><img src="docs/images/risk.png" alt="Risk page"></a><br><b>Risk</b>: Security findings and a score for each account</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/images/iam-audits.png"><img src="docs/images/iam-audits.png" alt="IAM audits page"></a><br><b>IAM audits</b>: Review admin and privileged users, then close the audit</td>
    <td width="50%"><a href="docs/images/identity.png"><img src="docs/images/identity.png" alt="Identity page"></a><br><b>Identity</b>: IAM users, MFA, access keys and root users</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/images/aws-activity.png"><img src="docs/images/aws-activity.png" alt="AWS activity page"></a><br><b>AWS activity</b>: Who changed what, from CloudTrail</td>
    <td width="50%"><a href="docs/images/inventory.png"><img src="docs/images/inventory.png" alt="Inventory page"></a><br><b>Inventory</b>: Every resource across accounts and regions</td>
  </tr>
</table>

## Start with Docker

You need Docker with Compose 2.24 or newer.

```sh
mkdir aws-munshi && cd aws-munshi
curl -fsSLO https://raw.githubusercontent.com/CloudKaramchari/aws-munshi/main/docker-compose.yml
docker compose up -d
docker compose logs munshi        # shows the setup code
```

Open <http://localhost:8080>, enter the setup code, and create the owner's login. Then add your AWS account under **Connections**.

The image is [`cloudkaramchari/aws-munshi`](https://hub.docker.com/r/cloudkaramchari/aws-munshi), for Intel/AMD and ARM. To build it from the source instead,
clone this repository and run `docker compose up -d --build`.

Update: `docker compose pull && docker compose up -d`. Stop: `docker compose down` (your data stays; adding `-v` deletes it).

## Start without Docker

You need Python 3.10+, Node.js 20+ and a MongoDB (your own or [Atlas](https://www.mongodb.com/atlas)). macOS or Linux.

```sh
MONGODB_URI="mongodb://localhost:27017" ./start.sh
```

The setup code appears in the terminal. `./start.sh --demo` shows Munshi with sample data and needs no database.
`./start.sh --memory` starts empty, and lets you choose a database under **Settings > Database**.

## Connect AWS

- **Access key**, the quickest: create an IAM user with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`, plus `ce:Get*` for costs.
- **IAM role**, without a long-lived key in Munshi: the Connections page gives you a CloudFormation template. The server needs an AWS identity
  of its own that may assume the role, such as an EC2 instance profile or the `AWS_*` values in `.env`.
- **A whole AWS Organization**: connect the management account, then deploy [`aws/member-role-org.yaml`](aws/member-role-org.yaml) to the member accounts
  with a StackSet.

**Permission check** in the menu shows what Munshi can and cannot read. AWS charges $0.01 for each Cost Explorer request; Munshi makes a few per
account every day.

## Settings

Copy [`.env.example`](.env.example) to `.env`. Mail server, AI model, organisation name and users are set in the dashboard.

A model running on the same computer as Docker is reached at `http://host.docker.internal:11434/v1`, not `localhost`. It must accept connections
from outside localhost (for Ollama on Linux: `OLLAMA_HOST=0.0.0.0`).

## Use it from other computers

Munshi listens on this computer only. It holds access to your AWS accounts, so before you open it to a network:

1. Put a reverse proxy with HTTPS in front (Caddy, nginx, Traefik), forwarding to `127.0.0.1:8080`. It must set `X-Real-IP` or add to `X-Forwarded-For`.
2. Set `MUNSHI_TRUST_PROXY=true`.
3. If the proxy runs on another machine, set `MUNSHI_BIND=0.0.0.0` and allow only the proxy in your firewall.

## Backups and passwords

- AWS keys, AI keys and the mail password are encrypted with `secret.key` in the data folder (`/data` in Docker, `data/` otherwise).
  Back it up together with the database, but store it separately. Without it, those credentials must be entered again; nothing else is lost.
- Forgot a password? An admin can reset it under **Users**. If the only owner is locked out:

  ```sh
  docker compose exec munshi python -m munshi.server reset-password you@example.com
  ```

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -r backend/requirements-dev.txt
cd backend && ../.venv/bin/python -m pytest -q          # AWS is simulated with moto; no account needed
cd backend && ../.venv/bin/python -m munshi.server --demo
cd frontend && npm ci && npm run dev                    # http://localhost:5173, uses the API on port 8080
```

A security or cost rule is a function with `@rule(...)` in `backend/munshi/rules/`; it appears in the dashboard by itself.
To report a security problem, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Cloud Karamchari.

AWS Munshi is an independent project. It is not affiliated with, endorsed by or sponsored by Amazon Web Services. AWS is a trademark of
Amazon.com, Inc. or its affiliates.
