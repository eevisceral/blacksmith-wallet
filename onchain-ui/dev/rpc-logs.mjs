export function rpcHostname(value) {
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' || url.protocol === 'http:') return url.hostname;
  } catch {
  }
  return '(invalid RPC URL)';
}

export function redactRpcLogs(message, urls) {
  let text = String(message);
  const secrets = new Set();
  for (const value of urls) {
    text = text.replaceAll(value, rpcHostname(value));
    try {
      const url = new URL(value);
      text = text.replaceAll(url.href, rpcHostname(value));
      const fields = [
        url.username, url.password, ...url.pathname.split('/'),
        ...url.searchParams.keys(), ...url.searchParams.values(), url.hash.slice(1),
      ];
      for (const field of fields.filter(Boolean)) {
        secrets.add(field);
        secrets.add(encodeURIComponent(field));
        try {
          secrets.add(decodeURIComponent(field));
        } catch {
        }
      }
    } catch {
    }
  }
  text = text.replace(/https?:\/\/[^\s<>"'\x00-\x1f]+/gi, rpcHostname);
  for (const secret of [...secrets].sort((a, b) => b.length - a.length)) {
    if (!secret) continue;
    const escaped = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    text = text.replace(new RegExp(`(?<![\\w])${escaped}(?![\\w])`, 'g'), '[redacted]');
  }
  return text;
}
