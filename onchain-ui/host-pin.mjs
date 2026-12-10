export const VERSION_HOST = '0xA3CdEB3C4038F313a2d5a4457220E2d5B7011C25';
export const PAGE_KECCAK = '0x69105b4196135e58f1aa1b0f8538db51b84539817539e047725f90cae776e810';
export const PAGE_BYTES = 200912;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
