export const VERSION_HOST = '0x7ef249f8F2260b75ad6fde3da7B210EB00B7D47a';
export const PAGE_KECCAK = '0xa765511fc3ed5307cb3156cbaa05ab2ed5c2fa4e4fcf8cc418b154c1be794d45';
export const PAGE_BYTES = 250330;
export const PAGE_CHUNKS = 11;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
