# Group-Project-2 - CSU Info

Team: Blue Team
Members: 
Emerson Tomlinson
Maneeshka Thakur
Eli Schneckloth
Conor Lloyd-Wood

## Run (Docker — recommended)
Requires Docker Desktop (Windows/Mac, incl. Apple Silicon) or Docker Engine (Linux).

    docker compose up --build

Open **http://localhost:8000**

Stop: `docker compose down`
Reset to a clean state (wipes DB and sessions): `docker compose down -v`

## Run (no Docker)
Requires Python 3.8+ (standard library only, nothing to install).

- Mac/Linux: `./setup.sh`
- Windows (PowerShell): `.\setup.ps1`

Open **http://localhost:8000**. To reset, delete `app.db`.

## Pre-seeded accounts
| Username | Password  | Role  |
|----------|-----------|-------|
| user1    | user1pass | user  |
| user2    | user2pass | user  |
| admin    | adminpass | admin |

## Troubleshooting
- **Port 8000 in use:** stop whatever is using it, or change `8000:8000` in docker-compose.yml.
- **"Cannot connect to the Docker daemon":** start Docker Desktop first.
- **PowerShell blocks setup.ps1:** run `powershell -ExecutionPolicy Bypass -File setup.ps1`.