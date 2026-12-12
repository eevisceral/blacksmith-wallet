export const VERSION_HOST = '0x7c8E04170C7f08111A050aE8F9dD445df4404128';
export const PAGE_KECCAK = '0x9040614d11ef26d64a00a5342516955ce516a84c66ff4b9c8e5ffdf414eedb48';
export const PAGE_BYTES = 215625;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
