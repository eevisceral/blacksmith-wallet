/**
 * MCP server capability profiles (--profile) for tool-graph scoping.
 * Restricts which tools and actions are advertised and callable.
 */

export const PROFILES = ['read-only', 'drafter', 'session-agent', 'operator', 'owner'];

const READ_ONLY_TOOLS = new Set([
  'resolve_account',
  'get_balances',
  'list_tokens',
  'get_activity',
  'explain_userop',
  'wallet_url',
]);

const DRAFTER_TOOLS = new Set([...READ_ONLY_TOOLS, 'prepare_userop', 'submit_userop', 'plan_userops', 'plan_status']);

const SESSION_AGENT_TOOLS = new Set([
  ...DRAFTER_TOOLS,
  'keystore',
  'session',
  'sign_userop',
  'delegation',
]);

export function resolveProfile(name) {
  const raw = String(name ?? process.env.BLACKSMITH_PROFILE ?? 'operator')
    .trim()
    .toLowerCase();
  if (!raw) return 'operator';
  if (!PROFILES.includes(raw)) {
    throw new Error(`Invalid --profile "${name}". Expected one of: ${PROFILES.join(', ')}.`);
  }
  return raw;
}

function cloneTool(tool) {
  return JSON.parse(JSON.stringify(tool));
}

/**
 * Return the filtered (and schema-narrowed) list of tools advertised for a profile.
 */
export function toolsForProfile(allTools, profileName) {
  const profile = resolveProfile(profileName);
  if (profile === 'operator' || profile === 'owner') return allTools;

  if (profile === 'read-only') {
    return allTools.filter((t) => READ_ONLY_TOOLS.has(t.name));
  }

  if (profile === 'drafter') {
    return allTools
      .filter((t) => DRAFTER_TOOLS.has(t.name))
      .map((t) => {
        if (t.name !== 'submit_userop' && t.name !== 'plan_userops') return t;
        const copy = cloneTool(t);
        copy.description = t.name === 'plan_userops'
          ? 'Create, dry-run or abort a plan. Live broadcast is disabled in the drafter profile.'
          : 'Dry-run eth_call EntryPoint.handleOps only (live broadcast disabled in drafter profile).';
        if (copy.inputSchema && copy.inputSchema.properties) {
          delete copy.inputSchema.properties.live;
          delete copy.inputSchema.properties.gas_payer;
        }
        return copy;
      });
  }

  // session-agent: no owner keystore unlock, no session create/enable/revoke, session-only signing & relayer gas.
  return allTools
    .filter((t) => SESSION_AGENT_TOOLS.has(t.name))
    .map((t) => {
      const copy = cloneTool(t);
      if (copy.name === 'keystore' && copy.inputSchema && copy.inputSchema.properties) {
        copy.description =
          'Keystore status and relayer gas-payer unlock/lock (owner keystore operations disabled in session-agent profile).';
        copy.inputSchema.properties.role = {
          type: 'string',
          enum: ['relayer'],
          description: 'Relayer role only in session-agent profile.',
        };
      } else if (copy.name === 'session' && copy.inputSchema && copy.inputSchema.properties) {
        copy.description =
          'Kernel v2 session status and unlock (create/enable/revoke disabled in session-agent profile).';
        copy.inputSchema.properties.action = {
          type: 'string',
          enum: ['status', 'unlock'],
        };
        delete copy.inputSchema.properties.targets;
        delete copy.inputSchema.properties.selectors;
        delete copy.inputSchema.properties.from_policy;
        delete copy.inputSchema.properties.value_limit;
        delete copy.inputSchema.properties.valid_until;
        delete copy.inputSchema.properties.unrestricted;
      } else if (copy.name === 'sign_userop' && copy.inputSchema && copy.inputSchema.properties) {
        copy.description = 'Sign a UserOp v0.6 with the unlocked session key (owner sudo disabled in session-agent profile).';
        copy.inputSchema.properties.signer = { type: 'string', enum: ['session'] };
      } else if (copy.name === 'delegation') {
        copy.inputSchema.properties.action.enum = ['mint', 'verify', 'list'];
        copy.description = 'List, verify or mint narrower delegations. Revocation requires an operator or owner.';
      } else if (copy.name === 'submit_userop' || copy.name === 'plan_userops') {
        if (copy.name === 'plan_userops') {
          copy.inputSchema.properties.signer = { type: 'string', enum: ['session'] };
        }
        copy.inputSchema.properties.gas_payer = {
          type: 'string',
          enum: ['relayer'],
          description: 'Relayer gas payer only in session-agent profile.',
        };
      }
      return copy;
    });
}

/**
 * Enforce tool-graph capability profile before executing a tool call.
 * Returns normalized/scoped arguments for the tool or throws an error.
 */
export function enforceProfile(profileName, toolName, args = {}) {
  const profile = resolveProfile(profileName);
  if (profile === 'operator' || profile === 'owner') return args;

  const toolNotAllowed = () => {
    const err = new Error(`Tool "${toolName}" is not permitted under profile "${profile}".`);
    err.code = -32602;
    throw err;
  };

  if (profile === 'read-only') {
    if (!READ_ONLY_TOOLS.has(toolName)) toolNotAllowed();
    return args;
  }

  if (profile === 'drafter') {
    if (!DRAFTER_TOOLS.has(toolName)) toolNotAllowed();
    if (toolName === 'submit_userop' || toolName === 'plan_userops') {
      if (args.live === true) {
        throw new Error('profile "drafter": live broadcast is disabled. Use dry_run only.');
      }
      return { ...args, live: false, dry_run: true };
    }
    return args;
  }

  // session-agent
  if (!SESSION_AGENT_TOOLS.has(toolName)) toolNotAllowed();

  if (toolName === 'keystore') {
    const action = String(args.action || 'status').toLowerCase();
    const role = String(args.role || '').toLowerCase();
    if (action === 'status') return args;
    if ((action === 'unlock' || action === 'lock') && role === 'relayer') return args;
    throw new Error(
      `profile "session-agent": keystore action "${action}" on role "${role || 'owner'}" is disabled. Only status and relayer unlock/lock are permitted.`,
    );
  }

  if (toolName === 'session') {
    const action = String(args.action || 'status').toLowerCase();
    if (action === 'status' || action === 'unlock') return args;
    throw new Error(
      `profile "session-agent": session action "${action}" is disabled. Only status and unlock are permitted.`,
    );
  }

  if (toolName === 'delegation') {
    const action = String(args.action || 'list').toLowerCase();
    if (action === 'list' || action === 'verify' || action === 'mint') return args;
    throw new Error(
      `profile "session-agent": delegation action "${action}" is disabled. Only list, verify, and mint (sub-attenuation) are permitted.`,
    );
  }

  if (toolName === 'sign_userop') {
    const signer = String(args.signer || 'session').toLowerCase();
    if (signer === 'owner') {
      throw new Error('profile "session-agent": owner sudo signing is disabled. Use session signer only.');
    }
    return { ...args, signer: 'session' };
  }

  if (toolName === 'submit_userop') {
    const gp = String(args.gas_payer || 'auto').toLowerCase();
    if (gp === 'owner') {
      throw new Error('profile "session-agent": owner gas_payer is disabled. Use relayer only.');
    }
    if (args.live === true) {
      return { ...args, gas_payer: 'relayer' };
    }
    return args;
  }

  if (toolName === 'plan_userops') {
    const signer = String(args.signer || 'session').toLowerCase();
    if (signer === 'owner') {
      throw new Error('profile "session-agent": owner sudo signing is disabled. Use session signer only.');
    }
    const gp = String(args.gas_payer || 'auto').toLowerCase();
    if (gp === 'owner') {
      throw new Error('profile "session-agent": owner gas_payer is disabled. Use relayer only.');
    }
    return { ...args, signer: 'session', ...(args.live === true ? { gas_payer: 'relayer' } : {}) };
  }

  return args;
}
