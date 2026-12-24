// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title BlacksmithSpendHook
/// @notice ERC-7579 Hook (Module Type 4) enforcing per-account rolling-window native ETH
///         and ERC-20 spend ceilings via post-execution balance deltas, recipient allowlists,
///         and (target, selector) bounds.
/// @dev Isolated under src/v2/; does not touch immutable V1 freeze contracts.
contract BlacksmithSpendHook {
    uint256 public constant MODULE_TYPE_HOOK = 4;
    uint256 public constant MAX_WATCHED_TOKENS = 8;

    bytes4 internal constant ERC7579_EXECUTE_SELECTOR = 0xe9ae5c53;
    bytes4 internal constant ERC20_TRANSFER_SELECTOR = 0xa9059cbb;
    bytes4 internal constant ERC20_APPROVE_SELECTOR = 0x095ea7b3;
    bytes4 internal constant ERC20_TRANSFER_FROM_SELECTOR = 0x23b872dd;
    bytes4 internal constant ERC20_BALANCE_OF_SELECTOR = 0x70a08231;

    bytes1 internal constant CALLTYPE_SINGLE = 0x00;
    bytes1 internal constant CALLTYPE_BATCH = 0x01;
    bytes1 internal constant CALLTYPE_DELEGATECALL = 0xff;

    // Transient storage slot seed for EIP-1153 reentrancy lock: keccak256("blacksmith.spendhook.lock")
    bytes32 internal constant LOCK_SLOT_SEED =
        0x7c8f1a0c1b4d8e4e6c9c2e9c4a7b5d3f1e2a3b4c5d6e7f8091a2b3c4d5e6f708;

    struct AccountState {
        bool initialized;
        bool paused;
        bool inExecution;
        bool recipientAllowlistEnabled;
        bool targetSelectorAllowlistEnabled;
        uint64 configVersion;
    }

    struct SpendConfig {
        uint128 limit;
        uint64 windowSeconds;
        bool configured;
    }

    struct SpendWindow {
        uint128 spent;
        uint64 windowStart;
    }

    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    mapping(address account => AccountState) internal _accounts;
    mapping(address account => address[]) internal _watchedTokens;
    mapping(address account => mapping(address token => bool)) internal _isWatchedToken;
    mapping(address account => mapping(address token => SpendConfig)) internal _spendConfig;
    mapping(address account => mapping(address token => SpendWindow)) internal _spendWindow;
    mapping(address account => mapping(uint64 version => mapping(address recipient => bool)))
        internal _allowedRecipients;
    mapping(address account => mapping(uint64 version => mapping(bytes32 targetSelKey => bool)))
        internal _allowedTargetSelectors;

    event HookInstalled(
        address indexed account,
        address indexed token,
        uint128 limit,
        uint64 windowSeconds,
        uint256 recipientCount
    );
    event HookUninstalled(address indexed account, uint64 nextConfigVersion);
    event SpendLimitUpdated(address indexed account, address indexed token, uint128 limit, uint64 windowSeconds);
    event SpendLimitRemoved(address indexed account, address indexed token);
    event RecipientAllowlistUpdated(address indexed account, address indexed recipient, bool allowed);
    event RecipientAllowlistToggled(address indexed account, bool enabled);
    event TargetSelectorUpdated(address indexed account, address indexed target, bytes4 indexed selector, bool allowed);
    event TargetSelectorAllowlistToggled(address indexed account, bool enabled);
    event AccountPausedUpdated(address indexed account, bool paused);
    event SpendRecorded(
        address indexed account,
        address indexed token,
        uint256 amount,
        uint128 windowSpent,
        uint128 windowLimit,
        uint64 windowStart
    );

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error AccountPaused(address account);
    error ReentrancyDetected(address account);
    error NotInExecution(address account);
    error InvalidHookData();
    error InvalidSpendLimit(uint256 limit);
    error InvalidWindowSeconds(uint64 windowSeconds);
    error ZeroAddress();
    error MaxWatchedTokensExceeded(uint256 maxTokens);
    error DelegateCallNotAllowed();
    error UnsupportedCallType(bytes1 callType);
    error MalformedExecutionCalldata();
    error RecipientNotAllowed(address recipient);
    error TargetSelectorNotAllowed(address target, bytes4 selector);
    error BalanceQueryFailed(address token);
    error SpendLimitExceeded(address token, uint256 attempted, uint256 remaining);

    modifier onlyInitialized() {
        if (!_accounts[msg.sender].initialized) revert NotInitialized(msg.sender);
        _;
    }

    // -------------------------------------------------------------------------
    // ERC-7579 IModule Lifecycle
    // -------------------------------------------------------------------------

    /// @notice Install the spend-limit hook for `msg.sender`.
    /// @param data ABI-encoded `(address token, uint256 limitWei, uint64 windowSeconds, address[] allowedRecipients)`.
    function onInstall(bytes calldata data) external {
        AccountState storage st = _accounts[msg.sender];
        if (st.initialized) revert AlreadyInitialized(msg.sender);

        (address token, uint256 limitWei, uint64 windowSeconds, address[] memory allowedRecipients) =
            abi.decode(data, (address, uint256, uint64, address[]));

        if (limitWei == 0 || limitWei > type(uint128).max) revert InvalidSpendLimit(limitWei);
        if (windowSeconds == 0) revert InvalidWindowSeconds(windowSeconds);

        uint64 ver = st.configVersion;
        st.initialized = true;
        st.paused = false;
        st.inExecution = false;
        st.targetSelectorAllowlistEnabled = false;

        _upsertSpendLimit(msg.sender, token, uint128(limitWei), windowSeconds);

        uint256 recipientCount = allowedRecipients.length;
        if (recipientCount > 0) {
            st.recipientAllowlistEnabled = true;
            for (uint256 i; i < recipientCount; ++i) {
                address r = allowedRecipients[i];
                if (r == address(0)) revert ZeroAddress();
                _allowedRecipients[msg.sender][ver][r] = true;
            }
        } else {
            st.recipientAllowlistEnabled = false;
        }

        emit HookInstalled(msg.sender, token, uint128(limitWei), windowSeconds, recipientCount);
    }

    /// @notice Uninstall the spend-limit hook for `msg.sender` and clear all account policy state.
    function onUninstall(bytes calldata) external onlyInitialized {
        AccountState storage st = _accounts[msg.sender];
        if (_getLock(msg.sender)) revert ReentrancyDetected(msg.sender);

        address[] storage watched = _watchedTokens[msg.sender];
        uint256 len = watched.length;
        for (uint256 i; i < len; ++i) {
            address tok = watched[i];
            delete _spendConfig[msg.sender][tok];
            delete _spendWindow[msg.sender][tok];
            delete _isWatchedToken[msg.sender][tok];
        }
        delete _watchedTokens[msg.sender];

        uint64 nextVer = st.configVersion + 1;
        st.initialized = false;
        st.paused = false;
        st.recipientAllowlistEnabled = false;
        st.targetSelectorAllowlistEnabled = false;
        st.configVersion = nextVer;

        emit HookUninstalled(msg.sender, nextVer);
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_HOOK;
    }

    function isInitialized(address smartAccount) external view returns (bool) {
        return _accounts[smartAccount].initialized;
    }

    // -------------------------------------------------------------------------
    // Account-Only Policy Configuration
    // -------------------------------------------------------------------------

    function setSpendLimit(address token, uint128 limit, uint64 windowSeconds) external onlyInitialized {
        if (limit == 0) revert InvalidSpendLimit(limit);
        if (windowSeconds == 0) revert InvalidWindowSeconds(windowSeconds);
        _upsertSpendLimit(msg.sender, token, limit, windowSeconds);
        emit SpendLimitUpdated(msg.sender, token, limit, windowSeconds);
    }

    function removeSpendLimit(address token) external onlyInitialized {
        if (!_isWatchedToken[msg.sender][token]) return;
        delete _spendConfig[msg.sender][token];
        delete _spendWindow[msg.sender][token];
        delete _isWatchedToken[msg.sender][token];

        address[] storage watched = _watchedTokens[msg.sender];
        uint256 len = watched.length;
        for (uint256 i; i < len; ++i) {
            if (watched[i] == token) {
                watched[i] = watched[len - 1];
                watched.pop();
                break;
            }
        }
        emit SpendLimitRemoved(msg.sender, token);
    }

    function setRecipientAllowed(address recipient, bool allowed) external onlyInitialized {
        if (recipient == address(0)) revert ZeroAddress();
        uint64 ver = _accounts[msg.sender].configVersion;
        _allowedRecipients[msg.sender][ver][recipient] = allowed;
        emit RecipientAllowlistUpdated(msg.sender, recipient, allowed);
    }

    function setRecipientAllowlistEnabled(bool enabled) external onlyInitialized {
        _accounts[msg.sender].recipientAllowlistEnabled = enabled;
        emit RecipientAllowlistToggled(msg.sender, enabled);
    }

    function setTargetSelectorAllowed(address target, bytes4 selector, bool allowed) external onlyInitialized {
        if (target == address(0)) revert ZeroAddress();
        uint64 ver = _accounts[msg.sender].configVersion;
        bytes32 key = keccak256(abi.encodePacked(target, selector));
        _allowedTargetSelectors[msg.sender][ver][key] = allowed;
        emit TargetSelectorUpdated(msg.sender, target, selector, allowed);
    }

    function setTargetSelectorAllowlistEnabled(bool enabled) external onlyInitialized {
        _accounts[msg.sender].targetSelectorAllowlistEnabled = enabled;
        emit TargetSelectorAllowlistToggled(msg.sender, enabled);
    }

    function setPaused(bool isPaused) external onlyInitialized {
        _accounts[msg.sender].paused = isPaused;
        emit AccountPausedUpdated(msg.sender, isPaused);
    }

    // -------------------------------------------------------------------------
    // ERC-7579 IHook preCheck / postCheck
    // -------------------------------------------------------------------------

    function preCheck(address, uint256, bytes calldata msgData) external returns (bytes memory hookData) {
        address account = msg.sender;
        AccountState memory st = _accounts[account];

        // Checks
        if (!st.initialized) revert NotInitialized(account);
        if (st.paused) revert AccountPaused(account);
        if (_getLock(account)) revert ReentrancyDetected(account);

        if (msgData.length >= 4 && bytes4(msgData[:4]) == ERC7579_EXECUTE_SELECTOR) {
            if (!st.recipientAllowlistEnabled && !st.targetSelectorAllowlistEnabled) {
                if (msgData.length < 36) revert MalformedExecutionCalldata();
                bytes1 callType = msgData[4];
                if (callType == CALLTYPE_DELEGATECALL) revert DelegateCallNotAllowed();
                if (callType != CALLTYPE_SINGLE && callType != CALLTYPE_BATCH) {
                    revert UnsupportedCallType(callType);
                }
            } else {
                _checkExecuteCalldata(
                    account,
                    st.configVersion,
                    st.recipientAllowlistEnabled,
                    st.targetSelectorAllowlistEnabled,
                    msgData[4:]
                );
            }
        }

        // Effects (EIP-1153 transient reentrancy lock before external balance staticcalls)
        _setLock(account, true);

        // Interactions (read-only balance snapshots for watched assets)
        address[] storage watched = _watchedTokens[account];
        uint256 len = watched.length;
        address[] memory tokens = new address[](len);
        uint256[] memory preBalances = new uint256[](len);

        for (uint256 i; i < len; ++i) {
            address tok = watched[i];
            tokens[i] = tok;
            preBalances[i] = _readBalance(account, tok);
        }

        hookData = abi.encode(account, tokens, preBalances);
    }

    function postCheck(bytes calldata hookData) external {
        address account = msg.sender;
        if (!_accounts[account].initialized) revert NotInitialized(account);
        if (!_getLock(account)) revert NotInExecution(account);

        (address expectedAccount, address[] memory tokens, uint256[] memory preBalances) =
            abi.decode(hookData, (address, address[], uint256[]));
        if (expectedAccount != account || tokens.length != preBalances.length) {
            revert InvalidHookData();
        }

        // Effects: release EIP-1153 transient execution lock
        _setLock(account, false);

        // Verify post-execution balances and enforce rolling-window ceilings
        uint256 len = tokens.length;
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i; i < len; ++i) {
            address tok = tokens[i];
            uint256 preBal = preBalances[i];
            uint256 postBal = _readBalance(account, tok);
            if (postBal >= preBal) continue;

            uint256 outflow = preBal - postBal;
            SpendConfig memory cfg = _spendConfig[account][tok];
            if (!cfg.configured) continue;

            SpendWindow storage win = _spendWindow[account][tok];
            uint64 winStart = win.windowStart;
            uint128 spent = win.spent;

            if (winStart == 0 || nowTs >= winStart + cfg.windowSeconds) {
                winStart = nowTs;
                spent = 0;
            }

            uint256 remaining = spent >= cfg.limit ? 0 : uint256(cfg.limit) - spent;
            if (outflow > remaining) {
                revert SpendLimitExceeded(tok, outflow, remaining);
            }

            uint128 newSpent = uint128(uint256(spent) + outflow);
            win.windowStart = winStart;
            win.spent = newSpent;

            emit SpendRecorded(account, tok, outflow, newSpent, cfg.limit, winStart);
        }
    }

    // -------------------------------------------------------------------------
    // View Helpers
    // -------------------------------------------------------------------------

    function getAccountState(address account) external view returns (AccountState memory st) {
        st = _accounts[account];
        st.inExecution = _getLock(account);
    }

    function getWatchedTokens(address account) external view returns (address[] memory) {
        return _watchedTokens[account];
    }

    function getSpendPolicy(address account, address token)
        external
        view
        returns (uint128 limit, uint128 spent, uint64 windowStart, uint64 windowSeconds, bool configured)
    {
        SpendConfig memory cfg = _spendConfig[account][token];
        SpendWindow memory win = _spendWindow[account][token];
        return (cfg.limit, win.spent, win.windowStart, cfg.windowSeconds, cfg.configured);
    }

    function remainingBudget(address account, address token)
        external
        view
        returns (uint256 remaining, uint64 windowResetAt)
    {
        SpendConfig memory cfg = _spendConfig[account][token];
        if (!cfg.configured) return (0, 0);
        SpendWindow memory win = _spendWindow[account][token];
        uint64 nowTs = uint64(block.timestamp);
        if (win.windowStart == 0 || nowTs >= win.windowStart + cfg.windowSeconds) {
            return (cfg.limit, nowTs + cfg.windowSeconds);
        }
        return (win.spent >= cfg.limit ? 0 : uint256(cfg.limit) - win.spent, win.windowStart + cfg.windowSeconds);
    }

    function isRecipientAllowed(address account, address recipient) external view returns (bool) {
        return _allowedRecipients[account][_accounts[account].configVersion][recipient];
    }

    function isTargetSelectorAllowed(address account, address target, bytes4 selector) external view returns (bool) {
        bytes32 key = keccak256(abi.encodePacked(target, selector));
        return _allowedTargetSelectors[account][_accounts[account].configVersion][key];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _upsertSpendLimit(address account, address token, uint128 limit, uint64 windowSeconds) internal {
        if (!_isWatchedToken[account][token]) {
            if (_watchedTokens[account].length >= MAX_WATCHED_TOKENS) {
                revert MaxWatchedTokensExceeded(MAX_WATCHED_TOKENS);
            }
            _watchedTokens[account].push(token);
            _isWatchedToken[account][token] = true;
        }
        _spendConfig[account][token] = SpendConfig({limit: limit, windowSeconds: windowSeconds, configured: true});
    }

    function _checkExecuteCalldata(
        address account,
        uint64 ver,
        bool checkRecip,
        bool checkTargetSel,
        bytes calldata encodedArgs
    ) internal view {
        (bytes32 mode, bytes memory executionCalldata) = abi.decode(encodedArgs, (bytes32, bytes));
        bytes1 callType = bytes1(mode);

        if (callType == CALLTYPE_DELEGATECALL) {
            revert DelegateCallNotAllowed();
        }

        if (callType == CALLTYPE_SINGLE) {
            if (executionCalldata.length < 52) revert MalformedExecutionCalldata();
            address target;
            uint256 value;
            assembly {
                target := shr(96, mload(add(executionCalldata, 32)))
                value := mload(add(executionCalldata, 52))
            }
            bytes memory innerData = _sliceMemory(executionCalldata, 52);
            _enforceCallBounds(account, ver, checkRecip, checkTargetSel, target, value, innerData);
            return;
        }

        if (callType == CALLTYPE_BATCH) {
            Execution[] memory execs = abi.decode(executionCalldata, (Execution[]));
            uint256 n = execs.length;
            for (uint256 i; i < n; ++i) {
                _enforceCallBounds(
                    account, ver, checkRecip, checkTargetSel, execs[i].target, execs[i].value, execs[i].callData
                );
            }
            return;
        }

        revert UnsupportedCallType(callType);
    }

    function _enforceCallBounds(
        address account,
        uint64 ver,
        bool checkRecip,
        bool checkTargetSel,
        address target,
        uint256 value,
        bytes memory data
    ) internal view {
        bytes4 sel = data.length >= 4 ? _readSelector(data) : bytes4(0);

        if (checkTargetSel) {
            bytes32 key = keccak256(abi.encodePacked(target, sel));
            if (!_allowedTargetSelectors[account][ver][key]) {
                revert TargetSelectorNotAllowed(target, sel);
            }
        }

        if (checkRecip) {
            address recipient = _extractRecipient(target, value, sel, data);
            if (!_allowedRecipients[account][ver][recipient]) {
                revert RecipientNotAllowed(recipient);
            }
        }
    }

    function _extractRecipient(address target, uint256 value, bytes4 sel, bytes memory data)
        internal
        pure
        returns (address)
    {
        if (sel == ERC20_TRANSFER_SELECTOR || sel == ERC20_APPROVE_SELECTOR) {
            if (data.length < 68) revert MalformedExecutionCalldata();
            return _readAddressAt(data, 4);
        }
        if (sel == ERC20_TRANSFER_FROM_SELECTOR) {
            if (data.length < 100) revert MalformedExecutionCalldata();
            return _readAddressAt(data, 36);
        }
        if (value > 0 || data.length == 0) {
            return target;
        }
        return target;
    }

    function _readSelector(bytes memory data) internal pure returns (bytes4 sel) {
        assembly {
            sel := mload(add(data, 32))
        }
    }

    function _readAddressAt(bytes memory data, uint256 byteOffset) internal pure returns (address addr) {
        uint256 word;
        assembly {
            word := mload(add(add(data, 32), byteOffset))
        }
        if (word >> 160 != 0) revert MalformedExecutionCalldata();
        addr = address(uint160(word));
    }

    function _sliceMemory(bytes memory src, uint256 start) internal pure returns (bytes memory out) {
        uint256 outLen = src.length - start;
        out = new bytes(outLen);
        uint256 srcPtr;
        uint256 dstPtr;
        assembly {
            srcPtr := add(add(src, 32), start)
            dstPtr := add(out, 32)
        }
        for (uint256 i; i < outLen; i += 32) {
            assembly {
                mstore(add(dstPtr, i), mload(add(srcPtr, i)))
            }
        }
    }

    function _lockSlot(address account) internal pure returns (bytes32 slot) {
        bytes32 seed = LOCK_SLOT_SEED;
        assembly {
            mstore(0x00, account)
            mstore(0x20, seed)
            slot := keccak256(0x00, 0x40)
        }
    }

    function _getLock(address account) internal view returns (bool locked) {
        bytes32 slot = _lockSlot(account);
        assembly {
            locked := tload(slot)
        }
    }

    function _setLock(address account, bool locked) internal {
        bytes32 slot = _lockSlot(account);
        assembly {
            tstore(slot, locked)
        }
    }

    function _readBalance(address account, address token) internal view returns (uint256) {
        if (token == address(0)) {
            return account.balance;
        }
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSelector(ERC20_BALANCE_OF_SELECTOR, account));
        if (!ok || ret.length < 32) revert BalanceQueryFailed(token);
        return abi.decode(ret, (uint256));
    }
}
