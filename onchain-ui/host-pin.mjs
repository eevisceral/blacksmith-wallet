export const VERSION_HOST = '0xF506a3dEbb571cBB11ea7fc88d70Ff69ff1a2bB5';
export const PAGE_KECCAK = '0xf1ed5bb42ac699dcc6bdc466606b504dff18520a86a70ddff5b24f2586874926';
export const PAGE_BYTES = 234153;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
