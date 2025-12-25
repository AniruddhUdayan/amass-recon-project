const express = require('express');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const cors = require('cors');

const PORT = 3000;
const app = express();

const startTime = Date.now();

app.use(express.json());
app.use(cors());

app.use((req, res, next) => {
    const timestamp = new Date().toISOString();
    console.log(`${timestamp} ${req.method} ${req.path}`);
    next();
});

function isValidDomain(domain) {
    const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    return domainRegex.test(domain);
}

function getUptime() {
    const uptimeMs = Date.now() - startTime;
    const seconds = Math.floor(uptimeMs / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    const days = Math.floor(hours / 24);

    if (days > 0) return `${days}d ${hours % 24}h ${minutes % 60}m`;
    if (hours > 0) return `${hours}h ${minutes % 60}m ${seconds % 60}s`;
    if (minutes > 0) return `${minutes}m ${seconds % 60}s`;
    return `${seconds}s`;
}

app.get('/', (req, res) => {
    res.json({
        name: 'Amass Reconnaissance API',
        version: '1.0.0',
        description: 'REST API for subdomain enumeration using OWASP Amass',
        endpoints: {
            'GET /': {
                description: 'API documentation and usage information',
                method: 'GET'
            },
            'POST /enumerate': {
                description: 'Run subdomain enumeration and return results (takes 5-10 minutes)',
                method: 'POST',
                body: {
                    domain: 'example.com',
                    mode: 'active (or passive)'
                },
                modes: {
                    active: 'Full enumeration with HTTP checks, DNS resolution, WHOIS lookups (default)',
                    passive: 'Only public sources, no direct target contact'
                },
                returns: 'Complete enumeration results with discovered subdomains',
                note: 'This endpoint waits for scan completion before returning',
                example: 'curl -X POST http://localhost:3000/enumerate -H "Content-Type: application/json" -d \'{"domain":"example.com","mode":"active"}\''
            },
            'GET /results/:domain': {
                description: 'Get enumeration results for a specific domain',
                method: 'GET',
                params: {
                    domain: 'Domain name (e.g., example.com)'
                },
                example: 'curl http://localhost:3000/results/example.com'
            },
            'GET /results': {
                description: 'List all available result files',
                method: 'GET',
                example: 'curl http://localhost:3000/results'
            },
            'GET /health': {
                description: 'Server health check and status',
                method: 'GET',
                example: 'curl http://localhost:3000/health'
            }
        },
        usage: {
            step1: 'POST to /enumerate with domain - waits and returns complete results',
            step2: 'Alternatively, use GET /results/:domain to retrieve cached results'
        }
    });
});

app.post('/enumerate', async (req, res) => {
    const { domain, mode = 'active' } = req.body;

    if (!domain) {
        return res.status(400).json({
            error: 'Bad Request',
            message: 'Domain is required',
            example: { domain: 'example.com', mode: 'active' }
        });
    }

    if (!isValidDomain(domain)) {
        return res.status(400).json({
            error: 'Bad Request',
            message: 'Invalid domain format',
            provided: domain,
            example: 'example.com'
        });
    }

    if (mode !== 'active' && mode !== 'passive') {
        return res.status(400).json({
            error: 'Bad Request',
            message: 'Invalid mode. Must be "active" or "passive"',
            provided: mode,
            valid_modes: ['active', 'passive']
        });
    }

    const scriptPath = path.join(__dirname, '..', 'python-script', 'recon.py');

    if (!fs.existsSync(scriptPath)) {
        return res.status(400).json({
            error: 'Internal Server Error',
            message: 'Reconnaissance script not found',
            path: scriptPath
        });
    }

    console.log(`Starting enumeration for ${domain} in ${mode} mode`);
    console.log(`This may take 5-10 minutes`);

    const runEnumeration = new Promise((resolve, reject) => {
        const pythonProcess = spawn('python', ['-u', scriptPath, domain, mode], {
            cwd: path.join(__dirname, '..'),
            env: { ...process.env, PYTHONUNBUFFERED: '1' }
        });

        let stdout = '';
        let stderr = '';

        pythonProcess.stdout.on('data', (data) => {
            const output = data.toString();
            stdout += output;
            const trimmed = output.trim();
            if (trimmed) {
                console.log(trimmed);
            }
        });

        pythonProcess.stderr.on('data', (data) => {
            const error = data.toString();
            stderr += error;
        });

        pythonProcess.on('close', (code) => {
            const resultsPath = path.join(__dirname, '..', 'outputs', `${domain}_results.json`);
            const resultsExist = fs.existsSync(resultsPath);

            if (code === 0 || resultsExist) {
                console.log(`Enumeration completed for ${domain}`);
                resolve({ success: true, stdout, stderr });
            } else {
                console.error(`Enumeration failed for ${domain} (exit code: ${code})`);
                reject({
                    success: false,
                    code,
                    stdout,
                    stderr,
                    message: `Enumeration process exited with code ${code}`
                });
            }
        });

        pythonProcess.on('error', (error) => {
            console.error(`Failed to start enumeration for ${domain}:`, error.message);
            reject({
                success: false,
                message: error.message,
                error: error
            });
        });
    });

    try {
        await runEnumeration;

        const resultsPath = path.join(__dirname, '..', 'outputs', `${domain}_results.json`);

        if (!fs.existsSync(resultsPath)) {
            return res.status(500).json({
                error: 'Internal Server Error',
                message: 'Enumeration completed but results file not found',
                domain: domain
            });
        }

        const results = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));

        res.json({
            success: true,
            domain: domain,
            mode: mode,
            timestamp: new Date().toISOString(),
            results: results
        });

    } catch (error) {
        console.error('Enumeration error:', error);

        res.status(500).json({
            success: false,
            error: 'Enumeration Failed',
            message: error.message || 'Failed to complete enumeration',
            domain: domain,
            details: error.stderr || error.stdout || null
        });
    }
});

app.get('/results/:domain', (req, res) => {
    const { domain } = req.params;

    if (!isValidDomain(domain)) {
        return res.status(400).json({
            error: 'Bad Request',
            message: 'Invalid domain format',
            provided: domain
        });
    }

    const resultsPath = path.join(__dirname, '..', 'outputs', `${domain}_results.json`);

    if (!fs.existsSync(resultsPath)) {
        return res.status(404).json({
            error: 'Not Found',
            message: `No results found for domain: ${domain}`,
            suggestion: 'Start enumeration first using POST /enumerate',
            checkAvailable: '/results'
        });
    }

    try {
        const results = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
        res.json({
            success: true,
            domain: domain,
            results: results
        });
    } catch (error) {
        res.status(500).json({
            error: 'Internal Server Error',
            message: 'Failed to read results file',
            details: error.message
        });
    }
});

app.get('/results', (req, res) => {
    const outputsDir = path.join(__dirname, '..', 'outputs');

    if (!fs.existsSync(outputsDir)) {
        return res.json({
            count: 0,
            results: [],
            message: 'No results available yet'
        });
    }

    try {
        const files = fs.readdirSync(outputsDir);
        const resultFiles = files.filter(file => file.endsWith('_results.json'));

        const results = resultFiles.map(file => {
            const filePath = path.join(outputsDir, file);
            const stats = fs.statSync(filePath);
            const domain = file.replace('_results.json', '');

            return {
                domain: domain,
                filename: file,
                size: stats.size,
                created: stats.birthtime,
                modified: stats.mtime,
                url: `/results/${domain}`
            };
        });

        results.sort((a, b) => b.modified - a.modified);

        res.json({
            count: results.length,
            results: results
        });
    } catch (error) {
        res.status(500).json({
            error: 'Internal Server Error',
            message: 'Failed to list results',
            details: error.message
        });
    }
});

app.get('/health', (req, res) => {
    res.json({
        status: 'healthy',
        uptime: getUptime(),
        timestamp: new Date().toISOString(),
        server: {
            port: PORT,
            environment: process.env.NODE_ENV || 'development',
            nodeVersion: process.version
        }
    });
});

app.use((err, req, res, next) => {
    console.error('Error:', err.stack);
    res.status(500).json({
        error: 'Internal Server Error',
        message: err.message || 'An unexpected error occurred'
    });
});

app.use((req, res) => {
    res.status(404).json({
        error: 'Not Found',
        message: `Route ${req.method} ${req.path} not found`,
        availableEndpoints: ['/', '/enumerate', '/results', '/results/:domain', '/health']
    });
});

const server = app.listen(PORT, () => {
    console.log('Amass API server running on port', PORT);
});

server.on('error', (error) => {
    if (error.code === 'EADDRINUSE') {
        console.error(`Port ${PORT} is already in use`);
        console.error(`Please stop the other process or use a different port`);
        process.exit(1);
    } else {
        console.error('Server error:', error.message);
        process.exit(1);
    }
});
