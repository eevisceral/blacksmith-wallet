export const VERSION_HOST = '0x9a520779EE75E4104e929550ff211C76e8624DAf';
export const PAGE_KECCAK = '0x48336ff52784d5382b2e0c20d33f17489ef94e88a0b65e0e63771478af5e75f6';
export const PAGE_BYTES = 203046;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
