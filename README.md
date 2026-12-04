# Group-Project-2 - CSU Info

**Team:** Blue Team
**Members:**
- Emerson Tomlinson
- Maneeshka Thakur
- Eli Schneckloth
- Conor Lloyd-Wood

**Spec:** [docs/CS456_MGP2_Part1_ Secure Session Management.pdf](docs/CS456_MGP2_Part1_ Secure Session Management.pdf)

## Run (option 1: Python, nothing to install but Python 3.8+)
- Windows (PowerShell): `.\setup.ps1`
- Mac/Linux: `./setup.sh` (or `bash setup.sh`)

Open **http://localhost:8000**. To reset, stop the app and delete `app.db`.

## Run (option 2: Docker)
Requires Docker Desktop (Windows/Mac, incl. Apple Silicon) or Docker Engine (Linux).

    docker compose up --build

Open **http://localhost:8000**
Stop: `docker compose down`. Reset to a clean state: `docker compose down -v`

## What's in the app
Users manage private notes. Standard users can only view, edit, or delete their own notes. Admin can see and delete all notes at `/admin`.