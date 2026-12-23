export const VERSION_HOST = '0x6d5AEFb40ea3C0Ed10895F0b861Afeb72D6077DC';
export const PAGE_KECCAK = '0x609de809f06bd9cbf9091e2cfbff6f5a691880f884d268ad2908adce71659739';
export const PAGE_BYTES = 146864;
export const PAGE_CHUNKS = 6;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
