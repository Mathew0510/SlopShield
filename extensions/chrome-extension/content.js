(async () => {
  const host = window.location.hostname;
  const parts = window.location.pathname.split('/').filter(Boolean);
  let eco = null;
  let pkg = null;
  if (host.includes('pypi.org') && parts[0] === 'project' && parts[1]) {
    eco = 'pypi';
    pkg = parts[1];
  } else if (host.includes('npmjs.com') && parts[0] === 'package' && parts[1]) {
    eco = 'npm';
    pkg = parts[1].startsWith('@') && parts[2] ? `${parts[1]}/${parts[2]}` : parts[1];
  }
  if (!eco || !pkg) return;

  try {
    const res = await fetch('http://127.0.0.1:8000/api/scan/package', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package_name: pkg, ecosystem: eco, live_fetch: true }),
    });
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.createElement('div');
    const isBad = data.verdict === 'MALICIOUS' || data.verdict === 'BLOCKED_BY_POLICY';
    badge.style.cssText = `
      position: fixed; bottom: 20px; right: 20px; z-index: 99999;
      padding: 12px 16px; border-radius: 12px; font-family: system-ui, sans-serif;
      font-size: 13px; font-weight: 700; color: #fff; box-shadow: 0 10px 25px rgba(0,0,0,0.3);
      background: ${isBad ? '#dc2626' : data.verdict === 'SUSPICIOUS' ? '#d97706' : '#059669'};
    `;
    badge.textContent = `SlopShield: ${data.verdict} (${Math.round(data.overall_risk * 100)}% Risk)`;
    document.body.appendChild(badge);
  } catch (_) {}
})();
