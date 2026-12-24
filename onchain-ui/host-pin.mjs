export const VERSION_HOST = '0x0758d8F17418BC98Bb2EeB3FBA78004352A457b2';
export const PAGE_KECCAK = '0xadcd486c5af7f20f8f9bb4d7a7a646e257c1d8db72b5c1ca648840a8a89bdd05';
export const PAGE_BYTES = 235418;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
