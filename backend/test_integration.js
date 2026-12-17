/**
 * End-to-End Verification Test for AegisCampus IDS Backend
 * Binds to an ephemeral port so it can run safely even when port 3001 is live.
 */
const assert = require('assert');
const http = require('http');
const { server } = require('./server');

function makeRequest(options, postData) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    if (postData !== undefined) {
      req.write(typeof postData === 'string' ? postData : JSON.stringify(postData));
    }
    req.end();
  });
}

async function testBackend() {
  console.log('[TEST] Starting backend integration verification...');

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const testPort = server.address().port;
  console.log(`[TEST] Ephemeral test server bound on 127.0.0.1:${testPort}`);

  try {
    // 1. Health endpoint
    const health = await makeRequest({ hostname: '127.0.0.1', port: testPort, path: '/api/health', method: 'GET' });
    assert.strictEqual(health.status, 200);
    const healthData = JSON.parse(health.body);
    assert.strictEqual(healthData.status, 'online');
    console.log('[TEST] GET /api/health OK');

    // 2. Port Scan alert
    const scanAlert = await makeRequest(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path: '/api/alerts',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      {
        sourceIp: '192.168.1.185',
        targetPort: 80,
        attackType: 'High-Frequency Port Scan',
        details: { uniquePortsHit: 22 },
      }
    );
    assert.strictEqual(scanAlert.status, 201);
    const parsedScan = JSON.parse(scanAlert.body);
    assert.strictEqual(parsedScan.alert.severity, 'CRITICAL');
    assert.ok(parsedScan.alert.mitigationScript.includes('iptables'));
    console.log('[TEST] POST /api/alerts (Port Scan) OK');

    // 3. SSH Brute Force alert
    const sshAlert = await makeRequest(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path: '/api/alerts',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      { sourceIp: '10.0.0.99', targetPort: 22, attackType: 'SSH Brute Force' }
    );
    assert.strictEqual(sshAlert.status, 201);
    assert.strictEqual(JSON.parse(sshAlert.body).alert.severity, 'HIGH');
    console.log('[TEST] POST /api/alerts (SSH Brute Force) OK');

    // 4. DNS Exfiltration alert
    const dnsAlert = await makeRequest(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path: '/api/alerts',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      {
        sourceIp: '192.168.10.114',
        targetPort: 53,
        attackType: 'DNS Data Exfiltration / Tunneling',
        details: { anomalyScore: 0.72, entropy: 4.85, subdomainLen: 64 },
      }
    );
    assert.strictEqual(dnsAlert.status, 201);
    const parsedDns = JSON.parse(dnsAlert.body);
    assert.strictEqual(parsedDns.alert.severity, 'CRITICAL');
    assert.ok(parsedDns.alert.mitigationScript.includes('--dport 53'));
    console.log('[TEST] POST /api/alerts (DNS Exfiltration) OK');

    // 5. SYN Flood & EternalBlue playbook severities
    const floodAlert = await makeRequest(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path: '/api/alerts',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      { sourceIp: '10.10.10.55', targetPort: 80, attackType: 'TCP SYN Flood (DoS)' }
    );
    assert.strictEqual(floodAlert.status, 201);
    assert.strictEqual(JSON.parse(floodAlert.body).alert.severity, 'CRITICAL');
    console.log('[TEST] POST /api/alerts (SYN Flood) OK');

    // 6. Telemetry POST + GET
    const telPost = await makeRequest(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path: '/api/telemetry',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      { cpuUsage: 3.2, ramUsage: 18.5, packetsPerSec: 120, activeConnections: 7 }
    );
    assert.strictEqual(telPost.status, 200);
    const telGet = await makeRequest({ hostname: '127.0.0.1', port: testPort, path: '/api/telemetry', method: 'GET' });
    assert.strictEqual(telGet.status, 200);
    assert.ok(JSON.parse(telGet.body).length >= 1);
    console.log('[TEST] POST/GET /api/telemetry OK');

    // 7. GET /api/alerts
    const alertsGet = await makeRequest({ hostname: '127.0.0.1', port: testPort, path: '/api/alerts', method: 'GET' });
    assert.strictEqual(alertsGet.status, 200);
    assert.ok(JSON.parse(alertsGet.body).length >= 4);
    console.log('[TEST] GET /api/alerts OK');

    // 8. CSV Compliance report
    const csvGet = await makeRequest({ hostname: '127.0.0.1', port: testPort, path: '/api/reports/csv', method: 'GET' });
    assert.strictEqual(csvGet.status, 200);
    assert.ok(csvGet.headers['content-type'].includes('text/csv'));
    assert.ok(csvGet.body.includes('Timestamp (UTC)'));
    console.log('[TEST] GET /api/reports/csv OK');

    console.log('\n>>> [ALL INTEGRATION VERIFICATION TESTS PASSED SUCCESSFULLY] <<<');
    server.close(() => process.exit(0));
  } catch (err) {
    console.error('[TEST ERROR]', err);
    server.close(() => process.exit(1));
  }
}

testBackend();
