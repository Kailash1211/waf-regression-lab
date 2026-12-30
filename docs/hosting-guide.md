# Hosting Guide — Sharing WAF Regression Test Lab with Your Project Leader & Testing Team

There are **two proper ways** to host this project depending on what your team needs:

| Option | Best For | What Reviewers See | Cost |
| :--- | :--- | :--- | :--- |
| **Option A — Render (Docker)** | Project leader & testing team reviewing results right away | Password-protected HTTPS dashboard pre-loaded with the **4 verified benchmarks (`PL1`, `PL2`, `PL3 untuned`, `PL3 tuned v2`)** | **Free** |
| **Option B — Linux VM + Caddy** *(Oracle Always Free or Company VM)* | Testing team running **live** WAF replays & uploading traffic | Full live `nginx + ModSecurity v3 + CRS` lab + authenticated HTTPS dashboard + persistent SQLite | **Free** (Oracle Always Free) or internal VM |

---

## Option A: Hosted Review Dashboard on Render (5 Minutes, Free HTTPS)

> Note: Render's free tier hosts the **authenticated dashboard** pre-loaded with `demo-results/` (100% synthetic benchmark runs — zero client data). It does **not** run ModSecurity containers inside the free web service.

### 1. Push the project to a GitHub repository
Keep `.env`, `data/`, `results/`, and `lab/waf/logs/*.log` excluded (`.gitignore` already handles this).

```bash
git init
git add .
git commit -m "WAF Regression Test Lab v1.1.0"
git branch -M main
git remote add origin https://github.com/<YOUR-ORG>/waf-regression-lab.git
git push -u origin main
```

### 2. Deploy via Render Blueprint (`render.yaml`)
1. Sign in to [Render](https://render.com) → **New +** → **Blueprint**.
2. Select your `waf-regression-lab` repository.
3. Render reads [`render.yaml`](../render.yaml) automatically:
   - Builds [`Dockerfile.dashboard`](../Dockerfile.dashboard) as a non-root container (`appuser`).
   - Loads the 4 verified benchmark runs from `demo-results/`.
   - Sets `WAF_LAB_DASHBOARD_USER=reviewer` and auto-generates a strong random `WAF_LAB_DASHBOARD_PASSWORD`.
   - Monitors `/health`.
4. Click **Apply**.

### 3. Get the reviewer login & share with your team
1. In Render → your service → **Environment** → copy the generated value of `WAF_LAB_DASHBOARD_PASSWORD`.
2. Share with your project leader and testing team:
   - **URL:** `https://waf-regression-lab-dashboard.onrender.com` *(exact URL shown by Render)*
   - **Username:** `reviewer`
   - **Password:** *(from Render Environment tab — share privately, not in public commits)*

*(On Render's free tier, the service sleeps after 15 min idle and wakes in ~30–50 seconds on the first visit.)*

---

## Option B: Full Live WAF Lab on a Linux VM (Team Testing + Live Replays)

Use an **Oracle Cloud Always Free Ubuntu VM** (Ampere A1 2+ OCPU / 4+ GB RAM) or your company's internal Linux VM with Docker Engine + Compose v2 and a DNS name pointing to the VM's IP (ports `80` and `443` open).

```bash
# 1. Unzip release on the VM and run one-command install
unzip waf-regression-lab-v1.1.0.zip
cd waf-regression-lab-v1.1.0
chmod +x install.sh uninstall.sh
./install.sh

# 2. Configure a strong dashboard password in .env
echo "WAF_LAB_DASHBOARD_PASSWORD=$(openssl rand -base64 24)" >> .env
echo "WAF_LAB_DASHBOARD_USER=reviewer" >> .env

# 3. Point Caddyfile at your domain
cp Caddyfile.example Caddyfile
nano Caddyfile   # replace waf-lab.your-domain.com

# 4. Start the full stack (nginx/ModSecurity WAF + test app + dashboard + HTTPS Caddy)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

- **Important:** Do **not** open ports `8088` (WAF), `8089` (test app), or `8090` (raw dashboard) to the public internet — they remain bound to `127.0.0.1` / internal Docker network, and **only Caddy (`443`)** faces reviewers over HTTPS with Basic Auth!
- Run new replays directly on the VM (`./.venv/bin/waf-lab run ...`); results appear automatically in the dashboard on clicking **Import Results**.

---

## Pre-Share Security Checklist
- Confirm `WAF_LAB_DASHBOARD_PASSWORD` is strong and **not** committed to git.
- Confirm only synthetic `demo-results/` (never real unredacted client HAR/log files) are bundled in public/free cloud deployments.
- Verify reviewers see all 4 tabs cleanly after signing in: **Overview**, **Requests & Drill-down**, **Config Diff** (compare `PL1` vs `PL3 untuned` vs `PL3 tuned v2`), and **Suggested Exclusions**.
