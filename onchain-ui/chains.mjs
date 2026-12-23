import { CHAINS as V1_CHAINS, ACCOUNT_FACTORY, ENTRY_POINT, isAddress } from './kernel.mjs';
import { ALCH_NET as V1_ALCH_NET, alchKey } from './alchemy.mjs';
import { VERSION_HOST } from './host-pin.mjs';

function hexAddrs(s) {
  const o = [];
  for (let i = 0; i < s.length; i += 40) o.push('0x' + s.slice(i, i + 40));
  return o;
}

export const CHAINS = Object.freeze({
  ...V1_CHAINS,
  42161: {
    name: 'Arbitrum',
    rpcs: [
      'https://arb1.arbitrum.io/rpc',
      'https://arbitrum-one-rpc.publicnode.com',
      'https://arbitrum.drpc.org',
      'https://1rpc.io/arb',
      'https://gateway.tenderly.co/public/arbitrum',
    ],
    explorer: 'https://arbiscan.io/tx/',
    majors: hexAddrs(
      '82af49447d8a07e3bd95bd0d56f35241523fbab1af88d065e77c8cc2239327c5edb3a432268e5831ff970a61a04b1ca14834a43f5de4533ebddb5cc8fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb92f2a2543b76a4166549f7aab2e75bef0aefc5b0fda10009cbd5d07dd0cecc66161fc93d7c9000da1912ce59144191c1204e64559fe8253a0e49e65485979d7b546e38e414f7e9822514be443a4800529f97f4df75117a78c1a5a0dbb814af92458539fb4fa7f8980b0f1e64a2062791cc3b0871572f1f7f0',
    ),
  },
  10: {
    name: 'Optimism',
    rpcs: [
      'https://mainnet.optimism.io',
      'https://optimism-rpc.publicnode.com',
      'https://optimism.drpc.org',
      'https://1rpc.io/op',
      'https://gateway.tenderly.co/public/optimism',
    ],
    explorer: 'https://optimistic.etherscan.io/tx/',
    majors: hexAddrs(
      '42000000000000000000000000000000000000060b2c639c533813f4aa9d7837caf62653d097ff857f5c764cbc14f9669b88837ca1490cca17c3160794b008aa00579c1307b0ef2c499ad98a8ce58e5868f180fcce6836688e9084f035309e29bf0a2095da10009cbd5d07dd0cecc66161fc93d7c9000da142000000000000000000000000000000000000421f32b1c2345538c0c6f582fcb022739c4a194ebb350a791bfc2c21f9ed5d10980dad2e2638ffa7f68700daec35af8ff88c16bdf0418774cb3d7599b4',
    ),
  },
  137: {
    name: 'Polygon',
    rpcs: [
      'https://polygon-bor-rpc.publicnode.com',
      'https://polygon.drpc.org',
      'https://1rpc.io/matic',
      'https://polygon-rpc.com',
      'https://gateway.tenderly.co/public/polygon',
    ],
    explorer: 'https://polygonscan.com/tx/',
    majors: hexAddrs(
      '0d500b1d8e8ef31e21c99d1db9a6444d3adf12707ceb23fd6bc0add59e62ac25578270cff1b9f6193c499c542cef5e3811e1192ce70d8cc03d5c33592791bca1f2de4661ed88a30c99a7a9449aa84174c2132d05d31c914a87c6611c10748aeb04b58e8f1bfd67037b42cf73acf2047067bd4f2c47d9bfd68f3cf7ad23cd3cadbd9735aff958023239c6a06353e0bca35ec356bd5dddfebbd1fc0fd03fabad39d6df932a45c0f255f85145f286ea0b292b21c90bb33eaad8d922b1083446dc23f610c2567fb5180f',
    ),
  },
});

export const SUPPORTED_CHAIN_IDS = Object.freeze([1, 8453, 42161, 10, 137]);

export const ALCH_NET = Object.freeze({
  ...V1_ALCH_NET,
  42161: 'arb-mainnet',
  10: 'opt-mainnet',
  137: 'polygon-mainnet',
});

export const DEEP_BLOCK = Object.freeze({
  1: 17000000,
  8453: 4000000,
  42161: 100000000,
  10: 100000000,
  137: 45000000,
});

export const CHAIN_RPC_ENV = Object.freeze({
  1: 'ETH_RPC',
  8453: 'BASE_RPC',
  42161: 'ARB_RPC',
  10: 'OP_RPC',
  137: 'POLYGON_RPC',
});

export function isSupportedChain(chainId) {
  return Object.prototype.hasOwnProperty.call(CHAINS, Number(chainId));
}

export function normChain(v) {
  const s = String(v ?? '')
    .trim()
    .toLowerCase();
  if (s === '1' || s === 'ethereum' || s === 'eth' || s === 'mainnet') return 1;
  if (s === '8453' || s === 'base') return 8453;
  if (s === '42161' || s === 'arbitrum' || s === 'arb' || s === 'arbitrum-one') return 42161;
  if (s === '10' || s === 'optimism' || s === 'op') return 10;
  if (s === '137' || s === 'polygon' || s === 'matic' || s === 'pol') return 137;
  throw new Error('chain must be 1 (Ethereum), 8453 (Base), 42161 (Arbitrum), 10 (Optimism), or 137 (Polygon).');
}

export function alchRpc(key, chain) {
  const n = ALCH_NET[Number(chain)];
  const k = alchKey(key);
  return n && k ? `https://${n}.g.alchemy.com/v2/${k}` : '';
}

function explorerJoin(chain, suffix) {
  return CHAINS[chain].explorer.replace(/\/tx\/?$/, suffix);
}

export function explorerTx(chain, hash) {
  return CHAINS[chain].explorer + hash;
}

export function explorerAddress(chain, addr) {
  return explorerJoin(chain, '/address/') + addr;
}

export function explorerToken(chain, addr) {
  return explorerJoin(chain, '/token/') + addr;
}

export function gatewayUrl(chain) {
  const c = Number(chain);
  const label = isSupportedChain(c) ? String(c) : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}

export function pageHostFromLocation(loc, pinned = '') {
  const hn = String(loc?.hostname || '').toLowerCase();
  const m = hn.match(/^(0x[a-f0-9]{40})(?:\.(\d+))?\.(w3link\.io|w3eth\.io)$/);
  if (m) return { addr: m[1], chain: m[2] ? Number(m[2]) : 1 };
  if (String(loc?.protocol || '') === 'web3:') {
    const blob = `${loc['host'] || ''}${loc.pathname || ''}`.toLowerCase();
    const a = blob.match(/0x[a-f0-9]{40}/);
    if (a) {
      const c = blob.match(/:(1|8453|42161|10|137)(?=\/|$)/);
      return { addr: a[0], chain: c ? Number(c[1]) : 1 };
    }
  }
  if (pinned && isAddress(pinned)) return { addr: pinned.toLowerCase(), chain: 1 };
  return null;
}

export { ACCOUNT_FACTORY, ENTRY_POINT, VERSION_HOST };
