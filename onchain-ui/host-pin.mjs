export const VERSION_HOST = '0xEd836ab61cE56DFF0069B3ca03467E50d6226499';
export const PAGE_KECCAK = '0xf992d184a23d3747660925be2a3667e1b968787f060b7f2c6f134f6c6d475af3';
export const PAGE_BYTES = 234153;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
