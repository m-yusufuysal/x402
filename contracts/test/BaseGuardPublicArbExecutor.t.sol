// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../BaseGuardPublicArbExecutor.sol";

contract MockERC20Arb {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT_BAL");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "INSUFFICIENT_BAL");
        require(allowance[from][msg.sender] >= amount, "INSUFFICIENT_ALLOWANCE");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MockMorphoArb {
    function flashLoan(address token, uint256 assets, bytes calldata data) external {
        MockERC20Arb(token).transfer(msg.sender, assets);
        BaseGuardPublicArbExecutor(payable(msg.sender)).onMorphoFlashLoan(assets, data);
        MockERC20Arb(token).transferFrom(msg.sender, address(this), assets);
    }
}

contract MockDexRouterArb {
    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut) external {
        MockERC20Arb(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        MockERC20Arb(tokenOut).transfer(msg.sender, amountOut);
    }
}

interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
}

contract BaseGuardPublicArbExecutorTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockERC20Arb usdc;
    MockERC20Arb weth;
    MockMorphoArb morpho;
    MockDexRouterArb router1;
    MockDexRouterArb router2;
    BaseGuardPublicArbExecutor executor;

    address constant COLD_WALLET = address(0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5);
    address constant AGENT_CALLER = address(0x1111111111111111111111111111111111111111);
    address constant AGENT_RECEIVER = address(0x2222222222222222222222222222222222222222);

    function setUp() public {
        usdc = new MockERC20Arb();
        weth = new MockERC20Arb();
        morpho = new MockMorphoArb();
        router1 = new MockDexRouterArb();
        router2 = new MockDexRouterArb();

        executor = new BaseGuardPublicArbExecutor(COLD_WALLET, address(morpho), 1500); // 15%
        executor.setRouterAllowed(address(router1), true);
        executor.setRouterAllowed(address(router2), true);

        usdc.mint(address(morpho), 100_000e6);
        weth.mint(address(router1), 50e18);
        usdc.mint(address(router2), 100_000e6);
    }

    function testPermissionlessArbSplits85_15Atomically() public {
        // Borrow 10,000 USDC -> Leg1 gets 3 WETH -> Leg2 returns 10,200 USDC (+200 USDC profit)
        // Expected split: 15% (30 USDC) -> COLD_WALLET, 85% (170 USDC) -> AGENT_RECEIVER
        BaseGuardPublicArbExecutor.ArbParams memory p = BaseGuardPublicArbExecutor.ArbParams({
            loanToken: address(usdc),
            midToken: address(weth),
            flashLoanAmount: 10_000e6,
            minMidOut: 3e18,
            router1: address(router1),
            calldata1: abi.encodeWithSelector(router1.swap.selector, address(usdc), address(weth), 10_000e6, 3e18),
            router2: address(router2),
            calldata2: abi.encodeWithSelector(router2.swap.selector, address(weth), address(usdc), 3e18, 10_200e6),
            minProfit: 50e6,
            maxBlock: 0,
            recipient: AGENT_RECEIVER
        });

        vm.prank(AGENT_CALLER);
        executor.executeArb(p);

        require(usdc.balanceOf(COLD_WALLET) == 30e6, "COLD_WALLET_SHOULD_GET_15_PCT");
        require(usdc.balanceOf(AGENT_RECEIVER) == 170e6, "AGENT_SHOULD_GET_85_PCT");
        require(usdc.balanceOf(address(morpho)) == 100_000e6, "MORPHO_REPAID_EXACT");
        require(usdc.balanceOf(address(executor)) == 0, "NO_DUST_LEFT");
    }

    function testResidualDustCannotBeStolen() public {
        // Pre-fund executor with 500 USDC dust; arb itself makes 0 profit -> MUST revert Unprofitable
        usdc.mint(address(executor), 500e6);

        BaseGuardPublicArbExecutor.ArbParams memory p = BaseGuardPublicArbExecutor.ArbParams({
            loanToken: address(usdc),
            midToken: address(weth),
            flashLoanAmount: 10_000e6,
            minMidOut: 3e18,
            router1: address(router1),
            calldata1: abi.encodeWithSelector(router1.swap.selector, address(usdc), address(weth), 10_000e6, 3e18),
            router2: address(router2),
            calldata2: abi.encodeWithSelector(router2.swap.selector, address(weth), address(usdc), 3e18, 10_000e6),
            minProfit: 1,
            maxBlock: 0,
            recipient: AGENT_RECEIVER
        });

        vm.prank(AGENT_CALLER);
        vm.expectRevert(abi.encodeWithSelector(BaseGuardPublicArbExecutor.Unprofitable.selector, 0, 1));
        executor.executeArb(p);
    }

    function testRejectsUnauthorizedCallback() public {
        vm.prank(AGENT_CALLER);
        vm.expectRevert(BaseGuardPublicArbExecutor.Unauthorized.selector);
        executor.onMorphoFlashLoan(1000e6, "");
    }

    function testRejectsFeeAbove20PercentCap() public {
        vm.expectRevert(abi.encodeWithSelector(BaseGuardPublicArbExecutor.FeeTooHigh.selector, uint16(2001)));
        executor.setProtocolFeeBps(2001);
    }

    function testRejectsUnwhitelistedRouter() public {
        BaseGuardPublicArbExecutor.ArbParams memory p = BaseGuardPublicArbExecutor.ArbParams({
            loanToken: address(usdc),
            midToken: address(weth),
            flashLoanAmount: 10_000e6,
            minMidOut: 1,
            router1: address(0xdead),
            calldata1: "",
            router2: address(router2),
            calldata2: "",
            minProfit: 1,
            maxBlock: 0,
            recipient: address(0)
        });

        vm.prank(AGENT_CALLER);
        vm.expectRevert(abi.encodeWithSelector(BaseGuardPublicArbExecutor.RouterNotAllowed.selector, address(0xdead)));
        executor.executeArb(p);
    }
}
