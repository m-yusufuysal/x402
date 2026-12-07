// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20PublicArb {
    function balanceOf(address account) external view returns (uint256);
}

interface IMorphoFlashLoanPublic {
    function flashLoan(address token, uint256 assets, bytes calldata data) external;
}

/**
 * @title BaseGuardPublicArbExecutor
 * @notice Permissionless, zero-capital Cross-DEX atomic flashloan arbitrage executor for Base Mainnet
 *         with automatic on-chain profit sharing (default 15% protocol fee, 85% to calling AI agent).
 *
 * Security Invariants:
 *   1. 0% fee Morpho Blue flashloan (`0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb`).
 *   2. EIP-1153 Transient Storage reentrancy & callback-origin lock.
 *   3. Pre-balance snapshots (`preLoanBal`, `preMidBal`) prevent draining any residual dust.
 *   4. Whitelisted DEX routers only; routers cannot be set to `loanToken` or `midToken`.
 *   5. Zero-approval reset after every swap leg.
 *   6. Hard cap `MAX_FEE_BPS = 2000` (20%) enforced on-chain; reverts atomically if unprofitable.
 */
contract BaseGuardPublicArbExecutor {
    // Canonical Base Mainnet DEX routers pre-whitelisted at deployment
    address public constant UNIV3_SWAP_ROUTER_02 = 0x2626664c2603336E57B271c5C0b26F421741e481;
    address public constant AERODROME_SLIPSTREAM_ROUTER = 0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5;
    address public constant AERODROME_V2_ROUTER = 0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43;
    address public constant KYBERSWAP_ROUTER_BASE = 0x6131B5fae19EA4f9D964eAc0408E4408b66337b5;
    address public constant ODOS_V2_ROUTER_BASE = 0x19cEeAd7105607Cd444F5ad10dd51356436095a1;

    uint16 public constant MAX_FEE_BPS = 2000; // Hard 20% ceiling
    uint16 public constant BPS_DENOMINATOR = 10_000;

    address public immutable owner;
    address public immutable feeRecipient;
    IMorphoFlashLoanPublic public immutable morpho;
    uint16 public protocolFeeBps;
    bool public paused;

    mapping(address => bool) public allowedRouters;

    // EIP-1153 Transient Storage slots
    uint256 private constant REENTRANCY_SLOT = 0x919fff149b4bd21290;
    uint256 private constant CTX_ACTIVE_SLOT = 0x919fff149b4bd21291;

    struct ArbParams {
        address loanToken;
        address midToken;
        uint256 flashLoanAmount;
        uint256 minMidOut;
        address router1;
        bytes calldata1;
        address router2;
        bytes calldata2;
        uint256 minProfit;
        uint256 maxBlock;
        address recipient; // If address(0), caller profit goes to msg.sender
    }

    struct CallbackContext {
        ArbParams params;
        address caller;
        address callerRecipient;
        uint256 preLoanBal;
    }

    error Unauthorized();
    error ContractPaused();
    error ZeroAddress();
    error ZeroAmount();
    error SameToken();
    error FeeTooHigh(uint16 feeBps);
    error ReentrancyGuard();
    error RouterNotAllowed(address router);
    error InvalidRouterTarget(address router);
    error StaleBlock(uint256 currentBlock, uint256 maxBlock);
    error Leg1SwapFailed();
    error Leg2SwapFailed();
    error InsufficientMidOut(uint256 actualMid, uint256 minMidOut);
    error TransferFailed();
    error Unprofitable(uint256 actualProfit, uint256 minProfit);

    event ProtocolFeeUpdated(uint16 previousFeeBps, uint16 newFeeBps);
    event PausedUpdated(bool paused);
    event RouterWhitelisted(address indexed router, bool allowed);
    event PublicArbExecuted(
        address indexed caller,
        address indexed recipient,
        address indexed loanToken,
        address midToken,
        uint256 flashLoanAmount,
        uint256 netProfit,
        uint256 protocolFee,
        uint256 callerProfit
    );

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        uint256 locked;
        assembly {
            locked := tload(REENTRANCY_SLOT)
        }
        if (locked != 0) revert ReentrancyGuard();
        assembly {
            tstore(REENTRANCY_SLOT, 1)
        }
        _;
        assembly {
            tstore(REENTRANCY_SLOT, 0)
        }
    }

    constructor(address _feeRecipient, address _morpho, uint16 _protocolFeeBps) {
        if (_feeRecipient == address(0) || _morpho == address(0)) revert ZeroAddress();
        if (_protocolFeeBps > MAX_FEE_BPS) revert FeeTooHigh(_protocolFeeBps);

        owner = msg.sender;
        feeRecipient = _feeRecipient;
        morpho = IMorphoFlashLoanPublic(_morpho);
        protocolFeeBps = _protocolFeeBps;

        allowedRouters[UNIV3_SWAP_ROUTER_02] = true;
        allowedRouters[AERODROME_SLIPSTREAM_ROUTER] = true;
        allowedRouters[AERODROME_V2_ROUTER] = true;
        allowedRouters[KYBERSWAP_ROUTER_BASE] = true;
        allowedRouters[ODOS_V2_ROUTER_BASE] = true;
    }

    function setProtocolFeeBps(uint16 newFeeBps) external onlyOwner {
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh(newFeeBps);
        uint16 prev = protocolFeeBps;
        protocolFeeBps = newFeeBps;
        emit ProtocolFeeUpdated(prev, newFeeBps);
    }

    function setPaused(bool _paused) external onlyOwner {
        paused = _paused;
        emit PausedUpdated(_paused);
    }

    function setRouterAllowed(address router, bool allowed) external onlyOwner {
        if (router == address(0)) revert ZeroAddress();
        allowedRouters[router] = allowed;
        emit RouterWhitelisted(router, allowed);
    }

    function rescueToken(address token) external onlyOwner {
        uint256 bal = IERC20PublicArb(token).balanceOf(address(this));
        if (bal > 0) _safeTransfer(token, feeRecipient, bal);
    }

    function rescueETH() external onlyOwner {
        uint256 bal = address(this).balance;
        if (bal > 0) {
            (bool ok, ) = feeRecipient.call{value: bal}("");
            if (!ok) revert TransferFailed();
        }
    }

    function executeArb(ArbParams calldata params) external nonReentrant {
        if (paused) revert ContractPaused();
        if (params.maxBlock != 0 && block.number > params.maxBlock) {
            revert StaleBlock(block.number, params.maxBlock);
        }
        if (params.loanToken == address(0) || params.midToken == address(0)) {
            revert ZeroAddress();
        }
        if (params.loanToken == params.midToken) {
            revert SameToken();
        }
        if (params.flashLoanAmount == 0) {
            revert ZeroAmount();
        }
        if (!allowedRouters[params.router1]) {
            revert RouterNotAllowed(params.router1);
        }
        if (!allowedRouters[params.router2]) {
            revert RouterNotAllowed(params.router2);
        }
        if (
            params.router1 == params.loanToken ||
            params.router1 == params.midToken ||
            params.router2 == params.loanToken ||
            params.router2 == params.midToken
        ) {
            revert InvalidRouterTarget(params.router1);
        }

        uint256 preLoanBal = IERC20PublicArb(params.loanToken).balanceOf(address(this));
        address callerRecipient = params.recipient == address(0) ? msg.sender : params.recipient;

        CallbackContext memory ctx = CallbackContext({
            params: params,
            caller: msg.sender,
            callerRecipient: callerRecipient,
            preLoanBal: preLoanBal
        });

        assembly {
            tstore(CTX_ACTIVE_SLOT, 1)
        }

        morpho.flashLoan(params.loanToken, params.flashLoanAmount, abi.encode(ctx));

        assembly {
            tstore(CTX_ACTIVE_SLOT, 0)
        }
    }

    function onMorphoFlashLoan(uint256 assets, bytes calldata data) external {
        uint256 active;
        assembly {
            active := tload(CTX_ACTIVE_SLOT)
        }
        if (msg.sender != address(morpho) || active == 0) revert Unauthorized();
        assembly {
            tstore(CTX_ACTIVE_SLOT, 0)
        }

        CallbackContext memory ctx = abi.decode(data, (CallbackContext));
        ArbParams memory p = ctx.params;

        uint256 preMidBal = IERC20PublicArb(p.midToken).balanceOf(address(this));

        // Leg 1: loanToken -> midToken
        _safeApprove(p.loanToken, p.router1, assets);
        (bool ok1, ) = p.router1.call{gas: 550_000}(p.calldata1);
        _safeApprove(p.loanToken, p.router1, 0);
        if (!ok1) revert Leg1SwapFailed();

        uint256 postMidBal = IERC20PublicArb(p.midToken).balanceOf(address(this));
        uint256 midReceived = postMidBal > preMidBal ? postMidBal - preMidBal : 0;
        if (midReceived == 0 || midReceived < p.minMidOut) {
            revert InsufficientMidOut(midReceived, p.minMidOut);
        }

        // Leg 2: midToken -> loanToken
        _safeApprove(p.midToken, p.router2, midReceived);
        (bool ok2, ) = p.router2.call{gas: 550_000}(p.calldata2);
        _safeApprove(p.midToken, p.router2, 0);
        if (!ok2) revert Leg2SwapFailed();

        // Atomic net-profit check (strictly excludes any pre-existing contract dust)
        uint256 postLoanBal = IERC20PublicArb(p.loanToken).balanceOf(address(this));
        uint256 requiredBase = ctx.preLoanBal + assets;
        if (postLoanBal <= requiredBase) revert Unprofitable(0, p.minProfit);

        uint256 netProfit = postLoanBal - requiredBase;
        if (netProfit < p.minProfit) revert Unprofitable(netProfit, p.minProfit);

        // Exact 0% Morpho repayment approval
        _safeApprove(p.loanToken, address(morpho), assets);

        // Automatic atomic profit split: protocolFeeBps (e.g. 15%) -> feeRecipient, rest (85%) -> callerRecipient
        uint256 protocolFee = (netProfit * protocolFeeBps) / BPS_DENOMINATOR;
        uint256 callerProfit = netProfit - protocolFee;

        if (protocolFee > 0) {
            _safeTransfer(p.loanToken, feeRecipient, protocolFee);
        }
        if (callerProfit > 0) {
            _safeTransfer(p.loanToken, ctx.callerRecipient, callerProfit);
        }

        emit PublicArbExecuted(
            ctx.caller,
            ctx.callerRecipient,
            p.loanToken,
            p.midToken,
            assets,
            netProfit,
            protocolFee,
            callerProfit
        );
    }

    function _safeApprove(address token, address spender, uint256 amount) internal {
        bool ok;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x095ea7b300000000000000000000000000000000000000000000000000000000)
            mstore(add(ptr, 0x04), spender)
            mstore(add(ptr, 0x24), amount)
            ok := call(gas(), token, 0, ptr, 0x44, 0x00, 0x20)
            if ok {
                ok := or(
                    and(eq(mload(0x00), 1), gt(returndatasize(), 0x1f)),
                    and(iszero(returndatasize()), gt(extcodesize(token), 0))
                )
            }
        }
        if (!ok) revert TransferFailed();
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        bool ok;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0xa9059cbb00000000000000000000000000000000000000000000000000000000)
            mstore(add(ptr, 0x04), to)
            mstore(add(ptr, 0x24), amount)
            ok := call(gas(), token, 0, ptr, 0x44, 0x00, 0x20)
            if ok {
                ok := or(
                    and(eq(mload(0x00), 1), gt(returndatasize(), 0x1f)),
                    and(iszero(returndatasize()), gt(extcodesize(token), 0))
                )
            }
        }
        if (!ok) revert TransferFailed();
    }

    receive() external payable {}
}
