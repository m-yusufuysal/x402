// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function approve(address spender, uint256 value) external returns (bool);
}

interface IMorpho {
    function flashLoan(address token, uint256 assets, bytes calldata data) external;
}

interface IMorphoFlashLoanCallback {
    function onMorphoFlashLoan(uint256 assets, bytes calldata data) external;
}

interface ISwapRouter02 {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }
    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

interface IAerodromeSlipstreamRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        int24 tickSpacing;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }
    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

/**
 * @title BaseGuardPublicArbExecutorV2
 * @notice 0%-fee Morpho Blue flashloan arbitrage executor on Base Mainnet with:
 *         - Tiered competitive protocol fee: 8% standard (92% caller) / 5% high-volume (95% caller)
 *         - Multi-DEX leg support: Uniswap v3, Aerodrome Slipstream, and allowlisted Uniswap v4 Universal Router
 *         - Zero-revert profit floor + strict callback & reentrancy guards
 */
contract BaseGuardPublicArbExecutorV2 is IMorphoFlashLoanCallback {
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant STANDARD_PROTOCOL_FEE_BPS = 800; // 8% protocol / 92% searcher
    uint256 public constant HIGH_VOLUME_PROTOCOL_FEE_BPS = 500; // 5% protocol / 95% searcher
    uint256 public constant HIGH_VOLUME_PROFIT_THRESHOLD = 1_000e6; // $1,000 cumulative USDC profit

    address public immutable morphoBlue;
    address public immutable treasury;
    address public owner;

    mapping(address => bool) public allowedRouters;
    mapping(address => uint256) public cumulativeCallerProfit;
    mapping(address => bool) public vipSearchers;

    address private activeCaller;

    enum RouterKind {
        UNISWAP_V3,
        AERODROME_SLIPSTREAM,
        UNIVERSAL_ROUTER_V4
    }

    struct SwapLeg {
        RouterKind kind;
        address router;
        address tokenIn;
        address tokenOut;
        uint24 fee;          // Used for UNISWAP_V3
        int24 tickSpacing;   // Used for AERODROME_SLIPSTREAM
        uint256 minAmountOut;
        bytes routerCalldata; // Used for UNIVERSAL_ROUTER_V4
    }

    struct ArbParams {
        address loanToken;
        uint256 loanAmount;
        uint256 minNetProfit;
        SwapLeg[] legs;
    }

    event ArbExecuted(
        address indexed caller,
        address indexed loanToken,
        uint256 loanAmount,
        uint256 netProfit,
        uint256 protocolFee,
        uint256 callerPayout,
        uint256 feeBps
    );
    event RouterAllowed(address indexed router, bool allowed);
    event VipSearcherUpdated(address indexed searcher, bool isVip);

    error Unauthorized();
    error ReentrancyBlocked();
    error RouterNotAllowed(address router);
    error InvalidLegs();
    error InsufficientProfit(uint256 actualProfit, uint256 minRequired);
    error SwapFailed();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(address _morphoBlue, address _treasury, address[] memory _initialRouters) {
        if (_morphoBlue == address(0) || _treasury == address(0)) revert Unauthorized();
        morphoBlue = _morphoBlue;
        treasury = _treasury;
        owner = msg.sender;
        for (uint256 i = 0; i < _initialRouters.length; i++) {
            allowedRouters[_initialRouters[i]] = true;
            emit RouterAllowed(_initialRouters[i], true);
        }
    }

    function setAllowedRouter(address router, bool allowed) external onlyOwner {
        allowedRouters[router] = allowed;
        emit RouterAllowed(router, allowed);
    }

    function setVipSearcher(address searcher, bool isVip) external onlyOwner {
        vipSearchers[searcher] = isVip;
        emit VipSearcherUpdated(searcher, isVip);
    }

    function effectiveFeeBps(address caller) public view returns (uint256) {
        if (vipSearchers[caller] || cumulativeCallerProfit[caller] >= HIGH_VOLUME_PROFIT_THRESHOLD) {
            return HIGH_VOLUME_PROTOCOL_FEE_BPS;
        }
        return STANDARD_PROTOCOL_FEE_BPS;
    }

    function executeArb(ArbParams calldata params) external {
        if (activeCaller != address(0)) revert ReentrancyBlocked();
        if (params.legs.length < 2 || params.loanAmount == 0) revert InvalidLegs();
        if (params.legs[0].tokenIn != params.loanToken) revert InvalidLegs();
        if (params.legs[params.legs.length - 1].tokenOut != params.loanToken) revert InvalidLegs();

        for (uint256 i = 0; i < params.legs.length; i++) {
            if (!allowedRouters[params.legs[i].router]) {
                revert RouterNotAllowed(params.legs[i].router);
            }
        }

        activeCaller = msg.sender;
        IMorpho(morphoBlue).flashLoan(params.loanToken, params.loanAmount, abi.encode(params));
        activeCaller = address(0);
    }

    function onMorphoFlashLoan(uint256 assets, bytes calldata data) external override {
        if (msg.sender != morphoBlue) revert Unauthorized();
        address caller = activeCaller;
        if (caller == address(0)) revert Unauthorized();

        ArbParams memory params = abi.decode(data, (ArbParams));
        uint256 balanceBefore = IERC20(params.loanToken).balanceOf(address(this));
        uint256 currentAmount = assets;

        for (uint256 i = 0; i < params.legs.length; i++) {
            SwapLeg memory leg = params.legs[i];
            currentAmount = _executeLeg(leg, currentAmount);
        }

        uint256 balanceAfter = IERC20(params.loanToken).balanceOf(address(this));
        uint256 netProfit = balanceAfter > balanceBefore ? balanceAfter - balanceBefore : 0;
        if (netProfit < params.minNetProfit || balanceAfter < assets) {
            revert InsufficientProfit(netProfit, params.minNetProfit);
        }

        // Approve Morpho Blue to pull back exact principal (0% fee)
        if (!IERC20(params.loanToken).approve(morphoBlue, assets)) revert TransferFailed();

        uint256 feeBps = effectiveFeeBps(caller);
        uint256 protocolFee = (netProfit * feeBps) / BPS_DENOMINATOR;
        uint256 callerPayout = netProfit - protocolFee;

        cumulativeCallerProfit[caller] += netProfit;

        if (protocolFee > 0 && !IERC20(params.loanToken).transfer(treasury, protocolFee)) {
            revert TransferFailed();
        }
        if (callerPayout > 0 && !IERC20(params.loanToken).transfer(caller, callerPayout)) {
            revert TransferFailed();
        }

        emit ArbExecuted(caller, params.loanToken, assets, netProfit, protocolFee, callerPayout, feeBps);
    }

    function _executeLeg(SwapLeg memory leg, uint256 amountIn) internal returns (uint256 amountOut) {
        if (!IERC20(leg.tokenIn).approve(leg.router, amountIn)) revert TransferFailed();

        if (leg.kind == RouterKind.UNISWAP_V3) {
            amountOut = ISwapRouter02(leg.router).exactInputSingle(
                ISwapRouter02.ExactInputSingleParams({
                    tokenIn: leg.tokenIn,
                    tokenOut: leg.tokenOut,
                    fee: leg.fee,
                    recipient: address(this),
                    amountIn: amountIn,
                    amountOutMinimum: leg.minAmountOut,
                    sqrtPriceLimitX96: 0
                })
            );
        } else if (leg.kind == RouterKind.AERODROME_SLIPSTREAM) {
            amountOut = IAerodromeSlipstreamRouter(leg.router).exactInputSingle(
                IAerodromeSlipstreamRouter.ExactInputSingleParams({
                    tokenIn: leg.tokenIn,
                    tokenOut: leg.tokenOut,
                    tickSpacing: leg.tickSpacing,
                    recipient: address(this),
                    deadline: block.timestamp,
                    amountIn: amountIn,
                    amountOutMinimum: leg.minAmountOut,
                    sqrtPriceLimitX96: 0
                })
            );
        } else {
            uint256 outBefore = IERC20(leg.tokenOut).balanceOf(address(this));
            (bool ok, ) = leg.router.call(leg.routerCalldata);
            if (!ok) revert SwapFailed();
            uint256 outAfter = IERC20(leg.tokenOut).balanceOf(address(this));
            amountOut = outAfter > outBefore ? outAfter - outBefore : 0;
            if (amountOut < leg.minAmountOut) revert SwapFailed();
        }

        // Reset residual approval for safety
        IERC20(leg.tokenIn).approve(leg.router, 0);
    }
}
