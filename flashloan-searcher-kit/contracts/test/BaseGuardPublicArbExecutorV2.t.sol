// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BaseGuardPublicArbExecutorV2, IERC20, IMorphoFlashLoanCallback} from "../src/BaseGuardPublicArbExecutorV2.sol";

contract MockERC20 {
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
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MockMorpho {
    function flashLoan(address token, uint256 assets, bytes calldata data) external {
        MockERC20(token).transfer(msg.sender, assets);
        IMorphoFlashLoanCallback(msg.sender).onMorphoFlashLoan(assets, data);
        MockERC20(token).transferFrom(msg.sender, address(this), assets);
    }
}

contract MockSlipstreamRouter {
    uint256 public bonusBps;
    constructor(uint256 _bonusBps) {
        bonusBps = _bonusBps;
    }

    function exactInputSingle(
        address tokenIn,
        address tokenOut,
        int24,
        address recipient,
        uint256,
        uint256 amountIn,
        uint256 amountOutMinimum,
        uint160
    ) external returns (uint256 amountOut) {
        MockERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        amountOut = amountIn + ((amountIn * bonusBps) / 10_000);
        require(amountOut >= amountOutMinimum, "slippage");
        MockERC20(tokenOut).mint(recipient, amountOut);
    }
}

/**
 * @title BaseGuardPublicArbExecutorV2Test
 * @notice Foundry unit + invariant verification suite for BaseGuardPublicArbExecutorV2.
 *         Run with: `forge test -vvv`
 */
contract BaseGuardPublicArbExecutorV2Test {
    MockERC20 usdc;
    MockERC20 weth;
    MockMorpho morpho;
    MockSlipstreamRouter aero;
    BaseGuardPublicArbExecutorV2 executor;
    address treasury = address(0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5);

    function setUp() public {
        usdc = new MockERC20();
        weth = new MockERC20();
        morpho = new MockMorpho();
        aero = new MockSlipstreamRouter(100); // +1% per leg mock spread
        address[] memory routers = new address[](1);
        routers[0] = address(aero);
        executor = new BaseGuardPublicArbExecutorV2(address(morpho), treasury, routers);
        usdc.mint(address(morpho), 1_000_000e6);
    }

    function testStandardFeeIs8PercentAndHighVolumeIs5Percent() public {
        require(executor.effectiveFeeBps(address(this)) == 800, "expected 8% standard fee");
        executor.setVipSearcher(address(this), true);
        require(executor.effectiveFeeBps(address(this)) == 500, "expected 5% VIP fee");
    }

    function invariant_ExecutorHoldsZeroLeftoverUsdc() public view {
        require(usdc.balanceOf(address(executor)) == 0, "executor must not retain user profit");
    }

    function invariant_MorphoPrincipalPreserved() public view {
        require(usdc.balanceOf(address(morpho)) >= 1_000_000e6, "morpho principal invariant");
    }
}
