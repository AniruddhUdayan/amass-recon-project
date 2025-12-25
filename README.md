# Amass Recon API

This is a subdomain reconnaissance tool I built using OWASP Amass. It's basically a REST API wrapper around Amass that also does DNS lookups, WHOIS checks, and creates network graphs.

## What it does

- Finds subdomains for any domain using Amass
- Checks if subdomains are actually active (HTTP/HTTPS)
- Gets IP addresses for each subdomain
- Does WHOIS lookups to find hosting providers
- Figures out which cloud services are being used (AWS, Cloudflare, etc.)
- Makes a network graph showing everything visually
- Saves all results as JSON + PNG files

## Scan Modes

**Active Mode (default):**
- Direct DNS queries to target
- HTTP/HTTPS checks on subdomains
- WHOIS lookups for IP information
- Full infrastructure analysis
- Target will see your IP in logs

**Passive Mode:**
- Only queries public sources (VirusTotal, Certificate Transparency, etc.)
- No direct contact with target domain
- Requires API keys in config.yaml for best results
- Target has no idea you're scanning

## Tech used

- Node.js with Express for the API
- Python for running Amass and doing DNS/WHOIS stuff
- OWASP Amass for subdomain enumeration
- Libraries: dnspython, ipwhois, networkx, matplotlib
- Docker for containerization

## Setup

### Running locally

Install dependencies first:

```bash
cd express-api
npm install

cd ../python-script
pip install -r requirements.txt
```

Start the server:

```bash
cd express-api
npm start
```

Server runs on http://localhost:3000

### Running with Docker

Just use docker compose:

```bash
docker compose up -d
```

Check if it's running:

```bash
docker ps
```

## How to use

### 1. Check if server is up

```bash
curl http://localhost:3000/health
```

### 2. Scan a domain

**Active mode (default)** - Full enumeration with HTTP checks, DNS resolution, WHOIS:
```bash
curl -X POST http://localhost:3000/enumerate \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","mode":"active"}'
```

**Passive mode** - Only public sources, no direct target contact:
```bash
curl -X POST http://localhost:3000/enumerate \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","mode":"passive"}'
```

This takes around 5-10 minutes. It returns everything when done.

### 3. Get previous results

```bash
curl http://localhost:3000/results/example.com
```

### 4. List all scans

```bash
curl http://localhost:3000/results
```

## API Endpoints

- `GET /` - API info
- `GET /health` - Health check
- `POST /enumerate` - Run a scan (takes 5-10 mins)
- `GET /results/:domain` - Get results for a domain
- `GET /results` - List all available results

## Output files

Results get saved in the `outputs/` folder:

- `domain_results.json` - All the data (subdomains, IPs, WHOIS, etc.)
- `domain_network_graph.png` - Visual graph showing connections

## Example output

When you scan a domain you get:

- Total subdomains found
- Which ones are active vs inactive
- IP addresses for each subdomain
- WHOIS info (organization, country, ASN)
- Cloud services detected
- Network graph showing relationships

## Project structure

```
amass-recon-project/
├── express-api/          # Node.js API server
├── python-script/        # Python script that runs Amass
├── outputs/              # Where results get saved
├── amass.exe            # Amass binary
├── config.yaml          # Amass config
├── Dockerfile           # For Docker
└── docker-compose.yml   # Docker compose config
```

## Postman collection

There's a Postman collection file included: `Amass-API.postman_collection.json`

Import it into Postman to test all the endpoints easily without writing curl commands.

## Notes

- Make sure amass.exe is in the root folder
- The Python script needs matplotlib which can be tricky to install on Windows
- Scans take time because Amass needs to query multiple sources
- Results are cached so you can retrieve them later
- Only scan domains you own or have permission to test

## Issues I ran into

- Had to fix the Amass command because `-passive` flag is deprecated in v5
- WHOIS lookups can fail for some IPs, handled with try/catch
- Graph generation fails if matplotlib backend isn't configured right
- Had to use unbuffered Python output to see progress in real-time
- Docker needs both Node and Python which makes the image kinda large

## Docker stuff

The Dockerfile installs both Node.js and Python since we need both. Image size is around 800MB-1GB.

To rebuild:

```bash
docker compose build --no-cache
```

To see logs:

```bash
docker compose logs -f
```

To stop:

```bash
docker compose down
```

## Config

Edit `config.yaml` to add DNS resolvers or Amass API keys for better results (especially important for passive mode).

### Adding API Keys

To get better passive mode results, add API keys to config.yaml:

```yaml
# DNS Configuration
resolvers:
  - 8.8.8.8
  - 1.1.1.1

# API Keys (optional but recommended for passive mode)
datasources:
  - name: VirusTotal
    apikey: YOUR_VIRUSTOTAL_API_KEY

  - name: Shodan
    apikey: YOUR_SHODAN_API_KEY

  - name: Censys
    apikey: YOUR_CENSYS_API_ID
    secret: YOUR_CENSYS_SECRET
```

## Future improvements

Could add:
- Async job queue instead of blocking requests
- Database to store results instead of files
- Rate limiting
- API authentication
- Email notifications when scan completes
- More detailed vulnerability analysis

But for now it works fine for basic reconnaissance.
