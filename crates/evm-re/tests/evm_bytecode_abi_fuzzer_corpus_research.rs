//! Offline Stage-3 research benchmark: 40-contract, multi-protocol ABI selector,
//! event-topic, and Solidity 0.8+ custom-error recovery evaluation harness.
//!
//! Every selector, event topic0, and custom-error selector used by the fixtures is
//! derived at runtime from its human-readable signature with the self-contained
//! Keccak-256 implementation below. No unverified hash literals are embedded in the
//! protocol dictionary.

use evm_re::analyze_bytecode as analyze;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::proxy::ProxyKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (original Keccak padding 0x01..0x80)
// ---------------------------------------------------------------------------

const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO_OFFSETS: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &round_constant in &KECCAK_ROUND_CONSTANTS {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho + Pi
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let src = x + 5 * y;
                let dst_x = y;
                let dst_y = (2 * x + 3 * y) % 5;
                b[dst_x + 5 * dst_y] = state[src].rotate_left(KECCAK_RHO_OFFSETS[src]);
            }
        }

        // Chi
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let next1 = (x + 1) % 5 + 5 * y;
                let next2 = (x + 2) % 5 + 5 * y;
                state[idx] = b[idx] ^ ((!b[next1]) & b[next2]);
            }
        }

        // Iota
        state[0] ^= round_constant;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0x00);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }

    let mut state = [0u64; 25];
    for block in padded.chunks_exact(RATE) {
        for (i, &byte) in block.iter().enumerate() {
            state[i / 8] ^= (byte as u64) << (8 * (i % 8));
        }
        keccak_f1600(&mut state);
    }

    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn selector_for(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn event_topic_for(signature: &str) -> [u8; 32] {
    keccak256(signature.as_bytes())
}

fn hex4(selector: [u8; 4]) -> String {
    let mut out = String::from("0x");
    for b in selector {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex32(word: [u8; 32]) -> String {
    let mut out = String::from("0x");
    for b in word {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn eip1967_slot(label: &str) -> [u8; 32] {
    let mut slot = keccak256(label.as_bytes());
    for i in (0..32).rev() {
        if slot[i] == 0 {
            slot[i] = 0xff;
        } else {
            slot[i] -= 1;
            break;
        }
    }
    slot
}

// ---------------------------------------------------------------------------
// Fixture shapes and protocol dictionary
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixtureShape {
    Standard,
    ViaIrCancun,
    VyperPostCborImmutable,
    BinarySearch32,
    CborDecoyMalformed,
    MinimalClone,
    Eip7702Delegate,
    TransparentProxy,
    UupsImplementation,
    DiamondProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedProxy {
    None,
    Eip1167MinimalProxy,
    Eip7702Delegation,
    Eip1967TransparentOrUups,
    Eip2535Diamond,
}

impl ExpectedProxy {
    fn as_str(self) -> &'static str {
        match self {
            ExpectedProxy::None => "none",
            ExpectedProxy::Eip1167MinimalProxy => "eip1167_minimal_proxy",
            ExpectedProxy::Eip7702Delegation => "eip7702_delegation",
            ExpectedProxy::Eip1967TransparentOrUups => "eip1967_transparent_or_uups",
            ExpectedProxy::Eip2535Diamond => "eip2535_diamond",
        }
    }

    fn matches(self, actual: &ProxyKind) -> bool {
        matches!(
            (self, actual),
            (ExpectedProxy::None, ProxyKind::None)
                | (
                    ExpectedProxy::Eip1167MinimalProxy,
                    ProxyKind::Eip1167MinimalProxy
                )
                | (
                    ExpectedProxy::Eip7702Delegation,
                    ProxyKind::Eip7702Delegation
                )
                | (
                    ExpectedProxy::Eip1967TransparentOrUups,
                    ProxyKind::Eip1967TransparentOrUups
                )
                | (ExpectedProxy::Eip2535Diamond, ProxyKind::Eip2535Diamond)
        )
    }
}

fn proxy_kind_name(kind: &ProxyKind) -> &'static str {
    match kind {
        ProxyKind::None => "none",
        ProxyKind::Eip1167MinimalProxy => "eip1167_minimal_proxy",
        ProxyKind::Eip7702Delegation => "eip7702_delegation",
        ProxyKind::Eip1967TransparentOrUups => "eip1967_transparent_or_uups",
        ProxyKind::Eip1967BeaconProxy => "eip1967_beacon_proxy",
        ProxyKind::Eip1822Uups => "eip1822_uups",
        ProxyKind::ZeppelinOsLegacyProxy => "zeppelin_os_legacy_proxy",
        ProxyKind::Eip2535Diamond => "eip2535_diamond",
        ProxyKind::CustomDelegatecallProxy => "custom_delegatecall_proxy",
    }
}

#[derive(Debug, Clone)]
struct ContractSpec {
    id: &'static str,
    family: &'static str,
    title: &'static str,
    functions: &'static [&'static str],
    events: &'static [&'static str],
    errors: &'static [&'static str],
    shape: FixtureShape,
    expected_proxy: ExpectedProxy,
    expected_fallback: bool,
    expected_metadata_compiler: Option<&'static str>,
}

const FAMILIES: [&str; 10] = [
    "tokens",
    "vaults_yield",
    "dex_amms",
    "lending_cdps",
    "proxies_upgrades",
    "aa_meta_tx",
    "governance_multisig",
    "bridges_oracles",
    "nft_markets_auctions",
    "compilers_adversarial",
];

const BINARY_SEARCH_FUNCTIONS: [&str; 32] = [
    "addLiquidity(uint256,uint256)",
    "removeLiquidity(uint256)",
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
    "swapTokensForExactTokens(uint256,uint256,address[],address,uint256)",
    "getAmountsOut(uint256,address[])",
    "getAmountsIn(uint256,address[])",
    "quote(uint256,uint256,uint256)",
    "getPair(address,address)",
    "allPairs(uint256)",
    "allPairsLength()",
    "createPair(address,address)",
    "setFeeTo(address)",
    "setFeeToSetter(address)",
    "feeTo()",
    "feeToSetter()",
    "balanceOfAt(address,uint256)",
    "totalSupplyAt(uint256)",
    "getPastTotalSupply(uint256)",
    "getPastVotes(address,uint256)",
    "getVotes(address)",
    "delegate(address)",
    "delegateBySig(address,uint256,uint256,uint8,bytes32,bytes32)",
    "depositFor(address,uint256)",
    "withdrawTo(address,uint256)",
    "rescueTokens(address,address,uint256)",
    "multicall(bytes[])",
    "batch(bytes[],bool)",
    "permitBatch(address[],uint256[],bytes)",
    "initializePool(address,address,uint24)",
    "collectProtocol(address,uint128,uint128)",
    "setFeeProtocol(uint8,uint8)",
    "snapshot()",
];

fn contract_specs() -> Vec<ContractSpec> {
    vec![
        // -----------------------------------------------------------------
        // Tokens
        // -----------------------------------------------------------------
        ContractSpec {
            id: "erc20_standard",
            family: "tokens",
            title: "ERC-20 Standard Token",
            functions: &[
                "name()",
                "symbol()",
                "decimals()",
                "totalSupply()",
                "balanceOf(address)",
                "allowance(address,address)",
                "transfer(address,uint256)",
                "approve(address,uint256)",
                "transferFrom(address,address,uint256)",
            ],
            events: &[
                "Transfer(address,address,uint256)",
                "Approval(address,address,uint256)",
            ],
            errors: &[
                "ERC20InsufficientBalance(address,uint256,uint256)",
                "ERC20InsufficientAllowance(address,uint256,uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "erc20_permit_burn",
            family: "tokens",
            title: "ERC-20 Permit + Burnable Token",
            functions: &[
                "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                "nonces(address)",
                "DOMAIN_SEPARATOR()",
                "burn(uint256)",
                "burnFrom(address,uint256)",
                "mint(address,uint256)",
                "totalSupply()",
            ],
            events: &[
                "Transfer(address,address,uint256)",
                "Approval(address,address,uint256)",
            ],
            errors: &[
                "ERC20InvalidSender(address)",
                "ERC20InvalidReceiver(address)",
                "ERC20InvalidApprover(address)",
                "ERC20InvalidSpender(address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "erc721_royalty",
            family: "tokens",
            title: "ERC-721 + ERC-2981 Royalty NFT",
            functions: &[
                "supportsInterface(bytes4)",
                "balanceOf(address)",
                "ownerOf(uint256)",
                "safeTransferFrom(address,address,uint256)",
                "safeTransferFrom(address,address,uint256,bytes)",
                "setApprovalForAll(address,bool)",
                "getApproved(uint256)",
                "isApprovedForAll(address,address)",
                "tokenURI(uint256)",
                "royaltyInfo(uint256,uint256)",
            ],
            events: &[
                "Transfer(address,address,uint256)",
                "Approval(address,address,uint256)",
                "ApprovalForAll(address,address,bool)",
                "RoyaltyInfo(uint256,address,uint256)",
            ],
            errors: &[
                "ERC721NonexistentToken(uint256)",
                "ERC721IncorrectOwner(address,uint256,address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "erc1155_batch",
            family: "tokens",
            title: "ERC-1155 Batch Token",
            functions: &[
                "balanceOf(address,uint256)",
                "balanceOfBatch(address[],uint256[])",
                "setApprovalForAll(address,bool)",
                "isApprovedForAll(address,address)",
                "safeTransferFrom(address,address,uint256,uint256,bytes)",
                "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
                "uri(uint256)",
            ],
            events: &[
                "TransferSingle(address,address,address,uint256,uint256)",
                "TransferBatch(address,address,address,uint256[],uint256[])",
                "ApprovalForAll(address,address,bool)",
                "URI(string,uint256)",
            ],
            errors: &[
                "ERC1155InsufficientBalance(address,uint256,uint256,uint256)",
                "ERC1155InvalidReceiver(address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Vaults & Yield
        // -----------------------------------------------------------------
        ContractSpec {
            id: "erc4626_sync_vault",
            family: "vaults_yield",
            title: "ERC-4626 Synchronous Vault",
            functions: &[
                "asset()",
                "totalAssets()",
                "convertToShares(uint256)",
                "convertToAssets(uint256)",
                "maxDeposit(address)",
                "previewDeposit(uint256)",
                "deposit(uint256,address)",
                "maxWithdraw(address)",
                "previewWithdraw(uint256)",
                "withdraw(uint256,address,address)",
                "maxRedeem(address)",
                "previewRedeem(uint256)",
                "redeem(uint256,address,address)",
            ],
            events: &[
                "Deposit(address,address,uint256,uint256)",
                "Withdraw(address,address,address,uint256,uint256)",
            ],
            errors: &[
                "ERC4626ExceededMaxDeposit(address,uint256,uint256)",
                "ERC4626ExceededMaxWithdraw(address,uint256,uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "erc7540_async_vault",
            family: "vaults_yield",
            title: "ERC-7540 Asynchronous Vault",
            functions: &[
                "requestDeposit(uint256,address,address)",
                "requestRedeem(uint256,address,address)",
                "pendingDepositRequest(uint256,address)",
                "pendingRedeemRequest(uint256,address)",
                "claimableDepositRequest(uint256,address)",
                "claimableRedeemRequest(uint256,address)",
                "deposit(uint256,address,address)",
                "mint(uint256,address,address)",
                "withdraw(uint256,address,address)",
                "redeem(uint256,address,address)",
                "cancelDepositRequest(uint256,address)",
                "cancelRedeemRequest(uint256,address)",
            ],
            events: &[
                "DepositRequest(address,address,address,uint256,uint256)",
                "RedeemRequest(address,address,address,uint256,uint256)",
                "DepositClaim(address,address,address,uint256,uint256)",
            ],
            errors: &[
                "AsyncDepositPending()",
                "AsyncRedeemPending()",
                "ZeroAddress()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "staking_rewards",
            family: "vaults_yield",
            title: "StakingRewards Yield Farm",
            functions: &[
                "stake(uint256)",
                "withdraw(uint256)",
                "getReward()",
                "exit()",
                "earned(address)",
                "rewardRate()",
                "periodFinish()",
                "lastTimeRewardApplicable()",
                "notifyRewardAmount(uint256)",
                "recoverERC20(address,uint256)",
            ],
            events: &[
                "Staked(address,uint256)",
                "Withdrawn(address,uint256)",
                "RewardPaid(address,uint256)",
                "RewardAdded(uint256)",
            ],
            errors: &["RewardPeriodActive()", "CannotRecoverStakingToken()"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "sablier_stream",
            family: "vaults_yield",
            title: "Sablier-Style Continuous Stream",
            functions: &[
                "createStream(address,uint256,uint256,uint256,address)",
                "withdrawFromStream(uint256,uint256)",
                "cancelStream(uint256)",
                "getStream(uint256)",
                "streamedAmountOf(uint256)",
                "withdrawableAmountOf(uint256)",
                "transferableAmountOf(uint256)",
                "statusOf(uint256)",
            ],
            events: &[
                "StreamCreated(uint256,address,address,uint256,uint256)",
                "StreamWithdrawn(uint256,address,uint256)",
                "StreamCanceled(uint256,address,uint256)",
            ],
            errors: &[
                "StreamNotCancelable(uint256)",
                "StreamNotWithdrawable(uint256)",
                "SablierMismatch(uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // DEX & AMMs
        // -----------------------------------------------------------------
        ContractSpec {
            id: "uniswap_v2_pair",
            family: "dex_amms",
            title: "Uniswap v2 Pair",
            functions: &[
                "factory()",
                "token0()",
                "token1()",
                "getReserves()",
                "price0CumulativeLast()",
                "price1CumulativeLast()",
                "mint(address)",
                "burn(address)",
                "swap(uint256,uint256,address,bytes)",
                "skim(address)",
                "sync()",
            ],
            events: &[
                "Mint(address,uint256,uint256)",
                "Burn(address,uint256,uint256,address)",
                "Swap(address,uint256,uint256,uint256,uint256,address)",
                "Sync(uint112,uint112)",
            ],
            errors: &[
                "InsufficientLiquidity()",
                "InsufficientInputAmount()",
                "InsufficientOutputAmount()",
                "Locked()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "uniswap_v3_pool",
            family: "dex_amms",
            title: "Uniswap v3 Pool + Callbacks",
            functions: &[
                "initialize(uint160,int24)",
                "mint(address,int24,int24,uint128,bytes)",
                "collect(address,int24,int24,uint128,uint128)",
                "burn(int24,int24,uint128)",
                "swap(address,bool,int256,uint160,bytes)",
                "flash(address,uint256,uint256,bytes)",
                "uniswapV3MintCallback(uint256,uint256,bytes)",
                "uniswapV3SwapCallback(int256,int256,bytes)",
                "uniswapV3FlashCallback(uint256,uint256,bytes)",
                "slot0()",
                "liquidity()",
                "fee()",
            ],
            events: &[
                "Mint(address,address,int24,int24,uint128,uint256,uint256)",
                "Burn(address,int24,int24,uint128,uint256,uint256)",
                "Swap(address,address,int256,int256,uint160,uint128,int24)",
                "Flash(address,address,uint256,uint256,uint256,uint256)",
            ],
            errors: &["LOK()", "T()", "AS()", "SPL()"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "uniswap_v4_hook",
            family: "dex_amms",
            title: "Uniswap v4 Hook",
            functions: &[
                "beforeInitialize(address,uint160)",
                "afterInitialize(address,uint160,int24)",
                "beforeAddLiquidity(address,address,uint256)",
                "beforeRemoveLiquidity(address,address,uint256)",
                "beforeSwap(address,address,uint256)",
                "afterSwap(address,address,uint256,int128)",
                "afterDonate(address,address,uint256,uint256)",
                "getHookPermissions()",
                "poolManager()",
            ],
            events: &[
                "HookInitialized(address,address,uint160)",
                "HookSwapObserved(address,address,int128)",
            ],
            errors: &["HookNotImplemented()", "InvalidHookCaller(address)"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "curve_stableswap",
            family: "dex_amms",
            title: "Curve StableSwap Pool",
            functions: &[
                "get_virtual_price()",
                "add_liquidity(uint256[],uint256)",
                "remove_liquidity(uint256,uint256[])",
                "remove_liquidity_one_coin(uint256,int128,uint256)",
                "exchange(int128,int128,uint256,uint256)",
                "exchange_received(int128,int128,uint256,uint256)",
                "get_dy(int128,int128,uint256)",
                "calc_token_amount(uint256[],bool)",
                "balances(uint256)",
                "coins(uint256)",
            ],
            events: &[
                "TokenExchange(address,int128,uint256,int128,uint256)",
                "AddLiquidity(address,uint256[],uint256[])",
                "RemoveLiquidity(address,uint256[],uint256[])",
            ],
            errors: &["Slippage()", "UnsupportedCoin()"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Lending & CDPs
        // -----------------------------------------------------------------
        ContractSpec {
            id: "aave_pool",
            family: "lending_cdps",
            title: "Aave-Style Lending Pool",
            functions: &[
                "supply(address,uint256,address,uint16)",
                "withdraw(address,uint256,address)",
                "borrow(address,uint256,uint256,uint16,address)",
                "repay(address,uint256,uint256,address)",
                "flashLoanSimple(address,address,uint256,bytes,uint16)",
                "liquidationCall(address,address,address,uint256,bool)",
                "setUserUseReserveAsCollateral(address,bool)",
                "getReserveData(address)",
                "getUserAccountData(address)",
            ],
            events: &[
                "Supply(address,address,address,uint256,uint16)",
                "Withdraw(address,address,address,uint256)",
                "Borrow(address,address,address,uint256,uint256,uint256,uint16)",
                "Repay(address,address,address,uint256,bool)",
                "LiquidationCall(address,address,address,uint256,uint256,address,bool)",
            ],
            errors: &[
                "SupplyCapExceeded(address)",
                "HealthFactorTooLow(address)",
                "ReserveInactive(address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "compound_ctoken",
            family: "lending_cdps",
            title: "Compound cToken Market",
            functions: &[
                "mint(uint256)",
                "redeem(uint256)",
                "redeemUnderlying(uint256)",
                "borrow(uint256)",
                "repayBorrow(uint256)",
                "liquidateBorrow(address,uint256,address)",
                "accrueInterest()",
                "exchangeRateCurrent()",
                "borrowBalanceCurrent(address)",
                "getAccountSnapshot(address)",
            ],
            events: &[
                "Mint(address,uint256,uint256)",
                "Redeem(address,uint256,uint256)",
                "Borrow(address,uint256,uint256,uint256)",
                "RepayBorrow(address,address,uint256,uint256,uint256)",
                "LiquidateBorrow(address,address,uint256,address,uint256)",
            ],
            errors: &[
                "MarketNotFresh()",
                "InsufficientCash()",
                "BorrowRateTooHigh()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "maker_liquity_cdp",
            family: "lending_cdps",
            title: "Maker/Liquity-Style CDP Engine",
            functions: &[
                "openVault(address,uint256)",
                "closeVault(uint256)",
                "depositCollateral(uint256)",
                "withdrawCollateral(uint256)",
                "borrowDebt(uint256)",
                "repayDebt(uint256)",
                "liquidate(address)",
                "getVaultStatus(address)",
                "getCollateralRatio(address)",
                "getCurrentRate()",
            ],
            events: &[
                "VaultOpened(address,uint256)",
                "CollateralDeposited(address,uint256)",
                "DebtBorrowed(address,uint256,uint256)",
                "VaultLiquidated(address,address,uint256)",
            ],
            errors: &[
                "VaultUndercollateralized(address)",
                "VaultNotLiquidatable(address)",
                "DebtFloorNotMet(uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "peg_stability_module",
            family: "lending_cdps",
            title: "Peg Stability Module (PSM)",
            functions: &[
                "sellGem(address,uint256)",
                "buyGem(address,uint256)",
                "sellGemNoFee(address,uint256)",
                "buyGemNoFee(address,uint256)",
                "pocket()",
                "tin()",
                "tout()",
                "daiJoin()",
                "gemJoin()",
            ],
            events: &[
                "SellGem(address,uint256,uint256)",
                "BuyGem(address,uint256,uint256)",
            ],
            errors: &[
                "UnexpectedDAIAmount(uint256)",
                "UnexpectedGemAmount(uint256)",
                "VatNotLive()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Proxies & Upgrades
        // -----------------------------------------------------------------
        ContractSpec {
            id: "eip1967_transparent_proxy",
            family: "proxies_upgrades",
            title: "EIP-1967 Transparent Proxy",
            functions: &[
                "admin()",
                "implementation()",
                "upgradeTo(address)",
                "upgradeToAndCall(address,bytes)",
                "changeAdmin(address)",
            ],
            events: &["Upgraded(address)", "AdminChanged(address,address)"],
            errors: &["ProxyDeniedAdminAccess()", "ProxyCallFailed(bytes)"],
            shape: FixtureShape::TransparentProxy,
            expected_proxy: ExpectedProxy::Eip1967TransparentOrUups,
            expected_fallback: true,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "uups_implementation",
            family: "proxies_upgrades",
            title: "UUPS Implementation",
            functions: &[
                "proxiableUUID()",
                "upgradeToAndCall(address,bytes)",
                "owner()",
                "transferOwnership(address)",
                "initialize(address)",
            ],
            events: &["Upgraded(address)", "OwnershipTransferred(address,address)"],
            errors: &[
                "UUPSUnauthorizedCallContext()",
                "UUPSUnsupportedProxiableUUID(bytes32)",
            ],
            shape: FixtureShape::UupsImplementation,
            expected_proxy: ExpectedProxy::Eip1967TransparentOrUups,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "eip1167_minimal_clone",
            family: "proxies_upgrades",
            title: "EIP-1167 Minimal Clone",
            functions: &[],
            events: &[],
            errors: &[],
            shape: FixtureShape::MinimalClone,
            expected_proxy: ExpectedProxy::Eip1167MinimalProxy,
            expected_fallback: false,
            expected_metadata_compiler: None,
        },
        ContractSpec {
            id: "eip2535_diamond",
            family: "proxies_upgrades",
            title: "EIP-2535 Diamond",
            functions: &[
                "facets()",
                "facetFunctionSelectors(address)",
                "facetAddresses()",
                "facetAddress(bytes4)",
                "diamondCut((address,uint8,bytes4[])[],address,bytes)",
            ],
            events: &["DiamondCut((address,uint8,bytes4[])[],address,bytes)"],
            errors: &["DiamondCutError()", "FacetNotFound(address)"],
            shape: FixtureShape::DiamondProxy,
            expected_proxy: ExpectedProxy::Eip2535Diamond,
            expected_fallback: true,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // AA & Meta-Tx
        // -----------------------------------------------------------------
        ContractSpec {
            id: "erc4337_account_v07",
            family: "aa_meta_tx",
            title: "ERC-4337 Account v0.7",
            functions: &[
                "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
                "execute(address,uint256,bytes)",
                "executeBatch(address[],uint256[],bytes[])",
                "entryPoint()",
                "nonce()",
                "getDeposit()",
                "addDeposit()",
                "withdrawDepositTo(address,uint256)",
                "initialize(address)",
                "supportsInterface(bytes4)",
            ],
            events: &[
                "UserOperationExecuted(address,bytes32,bool)",
                "AccountInitialized(address)",
            ],
            errors: &["AccountUnauthorized(address)", "InvalidEntryPoint(address)"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "erc4337_verifying_paymaster",
            family: "aa_meta_tx",
            title: "ERC-4337 VerifyingPaymaster",
            functions: &[
                "validatePaymasterUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
                "postOp(uint8,bytes,uint256)",
                "deposit()",
                "addStake(uint32)",
                "unlockStake()",
                "withdrawTo(address,uint256)",
                "verifyingSigner()",
                "entryPoint()",
            ],
            events: &["PaymasterDeposit(address,uint256)", "StakeLocked(uint256)"],
            errors: &[
                "InvalidSignature()",
                "PaymasterContextInvalid()",
                "StakeNotUnlockable()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "eip7702_smart_eoa_delegate",
            family: "aa_meta_tx",
            title: "EIP-7702 Smart-EOA Delegate Designator",
            functions: &[],
            events: &[],
            errors: &[],
            shape: FixtureShape::Eip7702Delegate,
            expected_proxy: ExpectedProxy::Eip7702Delegation,
            expected_fallback: false,
            expected_metadata_compiler: None,
        },
        ContractSpec {
            id: "erc2771_context_forwarder",
            family: "aa_meta_tx",
            title: "ERC-2771 Context + Trusted Forwarder",
            functions: &[
                "execute(address,bytes)",
                "forward(address,bytes)",
                "isTrustedForwarder(address)",
                "trustedForwarder()",
                "getTrustedForwarder()",
                "multicall(bytes[])",
                "domainSeparatorV4()",
                "nonces(address)",
            ],
            events: &[
                "Forwarded(address,address,bytes)",
                "TrustedForwarderChanged(address,address)",
            ],
            errors: &["UntrustedForwarder(address)", "ForwardFailed(bytes)"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Governance & Multisig
        // -----------------------------------------------------------------
        ContractSpec {
            id: "oz_governor",
            family: "governance_multisig",
            title: "OpenZeppelin Governor",
            functions: &[
                "propose(address[],uint256[],bytes[],string)",
                "castVote(uint256,uint8)",
                "castVoteWithReason(uint256,uint8,string)",
                "queue(uint256)",
                "execute(uint256)",
                "cancel(uint256)",
                "state(uint256)",
                "proposalThreshold()",
                "quorum(uint256)",
                "votingPeriod()",
                "votingDelay()",
            ],
            events: &[
                "ProposalCreated(uint256,address,address[],uint256[],bytes[],uint256,uint256,string)",
                "VoteCast(address,uint256,uint8,uint256,string)",
                "ProposalExecuted(uint256)",
                "ProposalCanceled(uint256)",
            ],
            errors: &[
                "GovernorAlreadyCastVote(address)",
                "GovernorInsufficientProposerVotes(address,uint256,uint256)",
                "GovernorUnexpectedProposalState(uint256,uint8,bytes32)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "compound_timelock",
            family: "governance_multisig",
            title: "Compound Timelock",
            functions: &[
                "queueTransaction(address,uint256,string,bytes,uint256)",
                "cancelTransaction(address,uint256,string,bytes,uint256)",
                "executeTransaction(address,uint256,string,bytes,uint256)",
                "delay()",
                "admin()",
                "setPendingAdmin(address)",
                "acceptAdmin()",
                "setDelay(uint256)",
            ],
            events: &[
                "QueueTransaction(bytes32,address,uint256,string,bytes,uint256)",
                "CancelTransaction(bytes32,address,uint256,string,bytes,uint256)",
                "ExecuteTransaction(bytes32,address,uint256,string,bytes,uint256)",
                "NewAdmin(address)",
                "NewPendingAdmin(address)",
            ],
            errors: &[
                "TimelockDelayNotMet(bytes32)",
                "TimelockTransactionCanceled(bytes32)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "gnosis_safe_core",
            family: "governance_multisig",
            title: "Gnosis Safe Core",
            functions: &[
                "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
                "setup(address[],uint256,address,bytes,address,address,uint256,address)",
                "getThreshold()",
                "getOwners()",
                "isOwner(address)",
                "nonce()",
                "getModulesPaginated(address,uint256)",
                "enableModule(address)",
                "disableModule(address,address)",
                "approvedHashes(address,bytes32)",
            ],
            events: &[
                "ExecutionSuccess(bytes32,uint256)",
                "ExecutionFailure(bytes32,uint256)",
                "AddedOwner(address)",
                "RemovedOwner(address)",
                "ThresholdChanged(uint256)",
            ],
            errors: &["GS026()", "GS013()", "GS020()", "InvalidOwner(address)"],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "zodiac_safe_module",
            family: "governance_multisig",
            title: "Zodiac Safe Module",
            functions: &[
                "execTransactionFromModule(address,uint256,bytes,uint8)",
                "execTransactionFromModuleReturnData(address,uint256,bytes,uint8)",
                "enableModule(address)",
                "disableModule(address,address)",
                "moduleGuard()",
                "setModuleGuard(address)",
                "guard()",
                "execTransaction(address,uint256,bytes,uint8,address,bytes)",
            ],
            events: &[
                "ModuleTransaction(address,address,uint256,bytes,uint8)",
                "ModuleGuardChanged(address,address)",
            ],
            errors: &[
                "ModuleTransactionFailed(bytes)",
                "NotAuthorizedModule(address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Bridges & Oracles
        // -----------------------------------------------------------------
        ContractSpec {
            id: "layerzero_v2_oapp",
            family: "bridges_oracles",
            title: "LayerZero v2 OApp",
            functions: &[
                "quote(uint32,bytes,bytes,bool)",
                "lzReceive(uint32,bytes32,uint64,bytes)",
                "lzCompose(address,bytes32,uint64,bytes)",
                "setPeer(uint32,bytes32)",
                "peers(uint32)",
                "oftVersion()",
                "token()",
                "approvalRequired()",
                "sharedDecimals()",
                "send((uint32,bytes32,uint256,uint256,bytes,bytes,bytes),address)",
            ],
            events: &[
                "OFTSent(bytes32,uint32,address,uint256,uint256)",
                "OFTReceived(bytes32,uint32,address,uint256)",
                "PeerSet(uint32,bytes32)",
            ],
            errors: &[
                "OnlyEndpoint(address)",
                "InvalidPeer(uint32,bytes32)",
                "LzReceiveFailed(uint32,bytes32,uint64)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "chainlink_ccip_receiver",
            family: "bridges_oracles",
            title: "Chainlink CCIP Receiver",
            functions: &[
                "ccipReceive((bytes32,uint64,bytes,bytes,bytes,bytes,bytes,bytes,bytes,bytes))",
                "getRouter()",
                "supportsInterface(bytes4)",
                "setRouter(address)",
                "withdrawToken(address,address,uint256)",
                "receiverOwner()",
            ],
            events: &[
                "MessageReceived(bytes32,uint64,address,bytes)",
                "RouterUpdated(address,address)",
            ],
            errors: &[
                "InvalidRouter(address)",
                "InvalidSourceChain(uint64)",
                "MessageFailed(bytes32,bytes)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "chainlink_push_consumer",
            family: "bridges_oracles",
            title: "Chainlink Push Oracle Consumer",
            functions: &[
                "latestRoundData()",
                "getRoundData(uint80)",
                "latestAnswer()",
                "latestTimestamp()",
                "aggregator()",
                "feedDecimals()",
                "description()",
            ],
            events: &[
                "PriceUpdated(uint256,int256,uint256)",
                "FeedUpdated(address,address)",
            ],
            errors: &[
                "StalePrice(uint256,uint256)",
                "InvalidAggregator(address)",
                "RoundNotComplete(uint80)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "pyth_pull_consumer",
            family: "bridges_oracles",
            title: "Pyth Pull Oracle Consumer",
            functions: &[
                "getPrice(bytes32)",
                "getPriceNoOlderThan(bytes32,uint256)",
                "getEmaPriceNoOlderThan(bytes32,uint256)",
                "getPriceUnsafe(bytes32)",
                "getPriceFeed(bytes32)",
                "updatePriceFeeds(bytes[])",
                "updatePriceFeedsIfNecessary(bytes[],bytes[],bytes[])",
                "getUpdateFee(bytes[])",
            ],
            events: &[
                "PriceFeedUpdated(bytes32,uint64,int64,uint64)",
                "PriceUpdatePaid(bytes32,uint256)",
            ],
            errors: &[
                "PriceFeedNotFound(bytes32)",
                "StalePriceFeed(bytes32,uint64,uint256)",
                "InsufficientFee(uint256,uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // NFT Markets & Auctions
        // -----------------------------------------------------------------
        ContractSpec {
            id: "english_auction",
            family: "nft_markets_auctions",
            title: "English Auction House",
            functions: &[
                "bid(uint256)",
                "createAuction(uint256,uint256,uint256,uint256,address)",
                "settleAuction(uint256)",
                "cancelAuction(uint256)",
                "withdrawAuctionTokens(uint256)",
                "getAuction(uint256)",
                "auctionEndTime(uint256)",
                "getHighBidder(uint256)",
            ],
            events: &[
                "AuctionCreated(uint256,uint256,uint256,uint256)",
                "AuctionBid(uint256,address,uint256)",
                "AuctionSettled(uint256,address,uint256)",
                "AuctionCanceled(uint256)",
            ],
            errors: &[
                "AuctionAlreadyStarted(uint256)",
                "AuctionNotEnded(uint256)",
                "BidTooLow(uint256,uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "dutch_auction",
            family: "nft_markets_auctions",
            title: "Dutch Auction House",
            functions: &[
                "scheduleAuction(uint256,uint256,uint256,uint256)",
                "buy(uint256)",
                "settleAuction(uint256)",
                "currentPrice(uint256)",
                "getAuction(uint256)",
                "cancelAuction(uint256)",
                "getAuctionPrice(uint256)",
            ],
            events: &[
                "AuctionCreated(uint256,uint256,uint256,uint256)",
                "AuctionSettled(uint256,address,uint256)",
                "AuctionPurchased(uint256,address,uint256)",
            ],
            errors: &[
                "AuctionNotStarted(uint256)",
                "AuctionExpired(uint256)",
                "NotEnoughFunds(uint256,uint256)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "nft_orderbook_exchange",
            family: "nft_markets_auctions",
            title: "NFT Order-Book Exchange",
            functions: &[
                "fillOrder((address,address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32),bytes)",
                "cancelOrder((address,address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32))",
                "validateOrder((address,address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32))",
                "hashOrder((address,address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32))",
                "incrementNonce()",
                "cancelOrderNonce(bytes32)",
                "chargedRoyaltyAmount(bytes32)",
                "getOrderStatus(bytes32)",
            ],
            events: &[
                "OrderFulfilled(bytes32,address,address,address,uint256,uint256)",
                "OrderCancelled(bytes32,address,address)",
                "RoyaltyPaid(address,bytes32,uint256)",
            ],
            errors: &[
                "OrderExpired(bytes32)",
                "OrderAlreadyFilled(bytes32)",
                "InvalidSignature(address)",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "merkle_airdrop",
            family: "nft_markets_auctions",
            title: "Merkle Airdrop Distributor",
            functions: &[
                "claim(uint256,address,uint256,bytes32[])",
                "isClaimed(uint256)",
                "getMerkleRoot()",
                "setMerkleRoot(bytes32)",
                "verifyClaim(uint256,address,uint256,bytes32[])",
                "sweep(address)",
                "claimPeriodEnd()",
            ],
            events: &[
                "Claimed(uint256,address,uint256)",
                "MerkleRootUpdated(bytes32,bytes32)",
            ],
            errors: &[
                "AlreadyClaimed(uint256)",
                "InvalidProof(uint256,address,uint256)",
                "ClaimNotMerkleDistributor()",
            ],
            shape: FixtureShape::Standard,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        // -----------------------------------------------------------------
        // Compilers & Adversarial
        // -----------------------------------------------------------------
        ContractSpec {
            id: "solidity_via_ir_cancun",
            family: "compilers_adversarial",
            title: "Solidity --via-ir Cancun (TLOAD/TSTORE/PUSH0)",
            functions: &[
                "verify(bytes,bytes32[])",
                "batchVerify(bytes[],bytes32[][])",
                "tloadValue(bytes32)",
                "tstoreValue(bytes32,bytes32)",
                "reentrancyLocked()",
                "executeCancun(bytes)",
            ],
            events: &[
                "TransientStateUpdated(bytes32,bytes32)",
                "BatchVerified(address,uint256)",
            ],
            errors: &[
                "ReentrancyGuardReentrantCall()",
                "TransientSlotEmpty(bytes32)",
            ],
            shape: FixtureShape::ViaIrCancun,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "vyper_04_post_cbor_immutables",
            family: "compilers_adversarial",
            title: "Vyper 0.4 + Post-CBOR Immutables",
            functions: &[
                "immutables()",
                "version()",
                "setValue(uint256)",
                "getValue()",
                "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                "nonces(address)",
            ],
            events: &[
                "ValueChanged(address,uint256)",
                "Permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            ],
            errors: &[
                "InvalidValue(uint256)",
                "NotOwner(address)",
                "VyperOverflow(uint256)",
            ],
            shape: FixtureShape::VyperPostCborImmutable,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("vyper"),
        },
        ContractSpec {
            id: "binary_search_32_selector",
            family: "compilers_adversarial",
            title: "Binary-Search 32-Selector Dispatcher",
            functions: &BINARY_SEARCH_FUNCTIONS,
            events: &[
                "DispatcherHit(bytes4,uint256)",
                "DispatcherPivot(bytes4,uint256)",
                "DispatcherFallback(bytes4)",
                "DispatcherSettled(bytes4)",
            ],
            errors: &[
                "DispatcherSelectorNotFound(bytes4)",
                "DispatcherPivotMismatch(bytes4)",
                "DispatcherRejected()",
                "DispatcherStaleState(uint256)",
            ],
            shape: FixtureShape::BinarySearch32,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: Some("solc"),
        },
        ContractSpec {
            id: "cbor_data_decoy_malformed",
            family: "compilers_adversarial",
            title: "CBOR/Data-Section Decoy + Malformed Trailer",
            functions: &[
                "decode(bytes)",
                "parse(bytes)",
                "validate(bytes32)",
                "anchor(bytes32)",
            ],
            events: &["Decoded(bytes32,uint256)", "Anchored(bytes32,bytes32)"],
            errors: &["DecodeFailed(bytes)", "AnchorMismatch(bytes32)"],
            shape: FixtureShape::CborDecoyMalformed,
            expected_proxy: ExpectedProxy::None,
            expected_fallback: false,
            expected_metadata_compiler: None,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GroundTruth {
    selectors: BTreeSet<String>,
    event_topics: BTreeSet<String>,
    custom_errors: BTreeSet<String>,
}

fn ground_truth(spec: &ContractSpec) -> GroundTruth {
    GroundTruth {
        selectors: spec
            .functions
            .iter()
            .map(|sig| hex4(selector_for(sig)))
            .collect(),
        event_topics: spec
            .events
            .iter()
            .map(|sig| hex32(event_topic_for(sig)))
            .collect(),
        custom_errors: spec
            .errors
            .iter()
            .map(|sig| hex4(selector_for(sig)))
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Minimal deterministic EVM assembler for offline fixtures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Label(usize);

struct Assembler {
    bytes: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, Label)>,
}

impl Assembler {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    fn bind(&mut self, label: Label) {
        assert!(self.labels[label.0].is_none(), "label bound twice");
        self.labels[label.0] = Some(self.bytes.len());
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn push0(&mut self) {
        self.bytes.push(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.bytes.push(0x60);
        self.bytes.push(value);
    }

    fn push2_label(&mut self, label: Label) {
        self.bytes.push(0x61);
        let pos = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label));
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.bytes.push(0x63);
        self.bytes.extend_from_slice(&value);
    }

    fn push32(&mut self, value: [u8; 32]) {
        self.bytes.push(0x7f);
        self.bytes.extend_from_slice(&value);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self.labels[label.0].expect("unbound label") as u16;
            self.bytes[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.bytes
    }
}

fn emit_error_revert(a: &mut Assembler, error_selector: [u8; 4]) {
    a.push4(error_selector);
    a.push1(0xe0);
    a.op(0x1b); // SHL
    a.push1(0x00);
    a.op(0x52); // MSTORE
    a.push1(0x04);
    a.push1(0x00);
    a.op(0xfd); // REVERT
}

fn emit_event_log(a: &mut Assembler, signature: &str, arity: u8) {
    for j in 1..arity {
        let aux = keccak256(format!("indexed:{signature}:{j}").as_bytes());
        a.push32(aux);
    }
    a.push32(event_topic_for(signature));
    a.push1(0x20); // size
    a.push1(0x00); // offset (top of stack)
    a.op(0xa0 + arity);
}

fn emit_delegatecall_forwarding(
    a: &mut Assembler,
    include_1967_slot: bool,
    include_callcopy_pattern: bool,
) {
    if include_callcopy_pattern {
        a.op(0x36); // CALLDATASIZE
        a.push0();
        a.push0();
        a.op(0x37); // CALLDATACOPY
    }
    a.push0(); // outSize
    a.push0(); // outOffset
    if include_callcopy_pattern {
        a.op(0x36); // inSize = CALLDATASIZE
    } else {
        a.push0();
    }
    a.push0(); // inOffset
    if include_1967_slot {
        a.push32(eip1967_slot("eip1967.proxy.implementation"));
        a.op(0x54); // SLOAD
    } else {
        a.op(0x30); // ADDRESS
    }
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
    a.op(0x50); // POP
    if include_callcopy_pattern {
        a.op(0x3d); // RETURNDATASIZE
        a.push0();
        a.push0();
        a.op(0x3e); // RETURNDATACOPY
    }
}

fn emit_body(
    a: &mut Assembler,
    spec: &ContractSpec,
    fn_index: usize,
    body_label: Label,
    with_proxy_ops: bool,
) {
    let n_funcs = spec.functions.len().max(1);
    a.bind(body_label);
    a.op(0x5b); // JUMPDEST

    // Nonpayable CALLVALUE guard (creates a reachable generic revert path).
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    let ok_label = a.new_label();
    a.push2_label(ok_label);
    a.op(0x57); // JUMPI
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    a.bind(ok_label);
    a.op(0x5b);

    if with_proxy_ops {
        match spec.shape {
            FixtureShape::UupsImplementation => {
                emit_delegatecall_forwarding(a, true, false);
            }
            FixtureShape::DiamondProxy => {
                emit_delegatecall_forwarding(a, false, true);
            }
            _ => {}
        }
    }

    // Custom-error branches distributed across reachable function bodies.
    for (err_idx, error_sig) in spec.errors.iter().enumerate() {
        if err_idx % n_funcs != fn_index {
            continue;
        }
        let continue_label = a.new_label();
        a.push1(0x00);
        a.op(0x35); // CALLDATALOAD
        a.op(0x15); // ISZERO
        a.push2_label(continue_label);
        a.op(0x57); // JUMPI
        emit_error_revert(a, selector_for(error_sig));
        a.bind(continue_label);
        a.op(0x5b);
    }

    // Event logs distributed across reachable function bodies, cycling LOG1..LOG4.
    for (ev_idx, event_sig) in spec.events.iter().enumerate() {
        if ev_idx % n_funcs != fn_index {
            continue;
        }
        let arity = 1 + ((ev_idx + spec.functions.len() + spec.id.len()) % 4) as u8;
        emit_event_log(a, event_sig, arity);
    }

    match spec.shape {
        FixtureShape::ViaIrCancun => {
            a.push1(0x01);
            a.push0();
            a.op(0x5d); // TSTORE
            a.push0();
            a.op(0x5c); // TLOAD
            a.op(0x50); // POP
        }
        _ => {
            a.push1(0x01);
            a.push1(0x02);
            a.op(0x55); // SSTORE
            a.push0();
            a.op(0x54); // SLOAD
            a.op(0x50); // POP
        }
    }
    a.op(0x00); // STOP
}

fn build_linear_contract(spec: &ContractSpec) -> Vec<u8> {
    let mut a = Assembler::new();
    let body_labels: Vec<Label> = spec.functions.iter().map(|_| a.new_label()).collect();
    let revert_label = a.new_label();
    let fallback_label = a.new_label();

    // Preamble: CALLDATASIZE < 4 -> fallback or revert.
    a.op(0x36);
    a.push1(0x04);
    a.op(0x10); // LT
    a.push2_label(if spec.expected_fallback {
        fallback_label
    } else {
        revert_label
    });
    a.op(0x57); // JUMPI

    // Selector extraction: PUSH0 CALLDATALOAD PUSH1 0xe0 SHR.
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c); // SHR

    for (idx, sig) in spec.functions.iter().enumerate() {
        a.op(0x80); // DUP1
        a.push4(selector_for(sig));
        a.op(0x14); // EQ
        a.push2_label(body_labels[idx]);
        a.op(0x57); // JUMPI
    }

    if spec.expected_fallback {
        a.push2_label(fallback_label);
        a.op(0x56);
    } else {
        a.push2_label(revert_label);
        a.op(0x56);
    }

    for (idx, &body_label) in body_labels.iter().enumerate() {
        let proxy_ops = matches!(
            spec.shape,
            FixtureShape::UupsImplementation | FixtureShape::DiamondProxy
        ) && idx == 0;
        emit_body(&mut a, spec, idx, body_label, proxy_ops);
    }

    a.bind(revert_label);
    a.op(0x5b);
    a.push0();
    a.push0();
    a.op(0xfd);

    if spec.expected_fallback {
        a.bind(fallback_label);
        a.op(0x5b);
        match spec.shape {
            FixtureShape::TransparentProxy => {
                emit_delegatecall_forwarding(&mut a, true, true);
            }
            FixtureShape::DiamondProxy => {
                emit_delegatecall_forwarding(&mut a, false, true);
            }
            _ => {}
        }
        a.op(0x00);
    }

    a.finish()
}

#[derive(Debug, Clone)]
enum BinaryNode {
    Leaf {
        selector: [u8; 4],
        body: Label,
    },
    Internal {
        pivot: [u8; 4],
        left: Box<BinaryNode>,
        right: Box<BinaryNode>,
    },
}

fn build_binary_tree(entries: &[([u8; 4], Label)]) -> BinaryNode {
    if entries.len() == 1 {
        return BinaryNode::Leaf {
            selector: entries[0].0,
            body: entries[0].1,
        };
    }
    let mid = entries.len() / 2;
    let pivot = entries[mid - 1].0;
    let left = build_binary_tree(&entries[..mid]);
    let right = build_binary_tree(&entries[mid..]);
    BinaryNode::Internal {
        pivot,
        left: Box::new(left),
        right: Box::new(right),
    }
}

fn emit_binary_node(a: &mut Assembler, node: &BinaryNode, fail_label: Label) {
    match node {
        BinaryNode::Internal { pivot, left, right } => {
            a.op(0x5b); // JUMPDEST
            a.op(0x80); // DUP1
            a.push4(*pivot);
            a.op(0x11); // GT
            let right_label = a.new_label();
            a.push2_label(right_label);
            a.op(0x57); // JUMPI
            emit_binary_node(a, left, fail_label);
            a.bind(right_label);
            emit_binary_node(a, right, fail_label);
        }
        BinaryNode::Leaf { selector, body } => {
            a.op(0x5b); // JUMPDEST
            a.op(0x80); // DUP1
            a.push4(*selector);
            a.op(0x14); // EQ
            a.push2_label(*body);
            a.op(0x57); // JUMPI
            a.push2_label(fail_label);
            a.op(0x56); // JUMP
        }
    }
}

fn build_binary_search_contract(spec: &ContractSpec) -> Vec<u8> {
    let mut a = Assembler::new();
    let body_labels: Vec<Label> = spec.functions.iter().map(|_| a.new_label()).collect();
    let revert_label = a.new_label();
    let fail_label = a.new_label();

    a.op(0x36);
    a.push1(0x04);
    a.op(0x10); // LT
    a.push2_label(revert_label);
    a.op(0x57); // JUMPI
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c); // SHR

    let mut entries: Vec<([u8; 4], Label)> = spec
        .functions
        .iter()
        .enumerate()
        .map(|(idx, sig)| (selector_for(sig), body_labels[idx]))
        .collect();
    entries.sort_by_key(|a| a.0);
    let tree = build_binary_tree(&entries);
    emit_binary_node(&mut a, &tree, fail_label);

    a.bind(fail_label);
    a.op(0x5b);
    a.push0();
    a.push0();
    a.op(0xfd);

    a.bind(revert_label);
    a.op(0x5b);
    a.push0();
    a.push0();
    a.op(0xfd);

    for (idx, &body_label) in body_labels.iter().enumerate() {
        emit_body(&mut a, spec, idx, body_label, false);
    }

    a.finish()
}

fn minimal_clone_bytecode() -> Vec<u8> {
    let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    code.extend_from_slice(&[0x11; 20]);
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

fn eip7702_delegate_bytecode() -> Vec<u8> {
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(&[0x22; 20]);
    code
}

fn append_solidity_metadata(code: &mut Vec<u8>) {
    let mut cbor = vec![0xa2];
    // {"ipfs": bytes(32), "solc": bytes(3)}
    cbor.push(0x64);
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58);
    cbor.push(0x20);
    cbor.extend_from_slice(&keccak256(b"evm-atlas-offline-fixture-ipfs"));
    cbor.push(0x64);
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43);
    cbor.extend_from_slice(&[0x00, 0x08, 0x1a]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
}

fn append_vyper_post_cbor_immutables(code: &mut Vec<u8>) {
    let mut cbor = vec![0xa1, 0x65];
    cbor.extend_from_slice(b"vyper");
    cbor.push(0x83);
    cbor.extend_from_slice(&[0x00, 0x04, 0x00]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code.extend_from_slice(&[0xab; 32]);
    code.extend_from_slice(&[0xcd; 32]);
}

fn decoy_topic() -> [u8; 32] {
    event_topic_for("UnreachableDecoyEvent(bytes32,uint256)")
}

fn decoy_error() -> [u8; 4] {
    selector_for("UnreachableDecoyError(bytes32)")
}

fn append_decoy_section(code: &mut Vec<u8>) {
    let mut decoy = Assembler::new();
    decoy.op(0x5b);
    decoy.push32(decoy_topic());
    decoy.push1(0x20);
    decoy.push1(0x00);
    decoy.op(0xa1); // LOG1
    emit_error_revert(&mut decoy, decoy_error());
    code.extend(decoy.finish());
    // Malformed CBOR trailer: invalid map contents with a plausible length suffix.
    code.extend_from_slice(&[0xa2, 0x64, b'i', b'p', b'f', b's', 0xff, 0x00, 0x08]);
}

fn build_contract_bytecode(spec: &ContractSpec) -> Vec<u8> {
    match spec.shape {
        FixtureShape::MinimalClone => minimal_clone_bytecode(),
        FixtureShape::Eip7702Delegate => eip7702_delegate_bytecode(),
        FixtureShape::BinarySearch32 => {
            let mut code = build_binary_search_contract(spec);
            append_solidity_metadata(&mut code);
            code
        }
        FixtureShape::VyperPostCborImmutable => {
            let mut code = build_linear_contract(spec);
            append_vyper_post_cbor_immutables(&mut code);
            code
        }
        FixtureShape::CborDecoyMalformed => {
            let mut code = build_linear_contract(spec);
            append_decoy_section(&mut code);
            code
        }
        _ => {
            let mut code = build_linear_contract(spec);
            append_solidity_metadata(&mut code);
            code
        }
    }
}

// ---------------------------------------------------------------------------
// Reachable-only Stage-3 event-topic and custom-error extraction
// ---------------------------------------------------------------------------

const BUILTIN_ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
const BUILTIN_PANIC_SELECTOR: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];
const MAX_TRACKED_MEM_ADDR: usize = 0x10_000;

fn is_builtin_revert_selector(selector: [u8; 4]) -> bool {
    selector == BUILTIN_ERROR_STRING_SELECTOR || selector == BUILTIN_PANIC_SELECTOR
}

fn is_bitmask(word: &[u8; 32]) -> bool {
    let special = word.iter().filter(|&&b| b == 0x00 || b == 0xff).count();
    special >= 28
}

fn reachable_blocks(cfg: &ControlFlowGraph) -> BTreeSet<usize> {
    cfg.reachable_from(0, 100_000)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StackValue {
    Const([u8; 32]),
    Unknown,
}

#[derive(Debug, Default)]
struct BlockState {
    stack: Vec<StackValue>,
    memory: BTreeMap<usize, u8>,
}

impl BlockState {
    fn pop(&mut self) -> StackValue {
        self.stack.pop().unwrap_or(StackValue::Unknown)
    }

    fn push(&mut self, value: StackValue) {
        self.stack.push(value);
    }

    fn push_const(&mut self, word: [u8; 32]) {
        self.stack.push(StackValue::Const(word));
    }

    fn write_word(&mut self, offset: usize, word: &[u8; 32]) {
        if offset > MAX_TRACKED_MEM_ADDR {
            return;
        }
        for (i, &byte) in word.iter().enumerate() {
            self.memory.insert(offset + i, byte);
        }
    }

    fn invalidate_word(&mut self, offset: usize) {
        if offset > MAX_TRACKED_MEM_ADDR {
            return;
        }
        for i in 0..32 {
            self.memory.remove(&(offset + i));
        }
    }

    fn write_byte(&mut self, offset: usize, byte: u8) {
        if offset <= MAX_TRACKED_MEM_ADDR {
            self.memory.insert(offset, byte);
        }
    }

    fn invalidate_byte(&mut self, offset: usize) {
        if offset <= MAX_TRACKED_MEM_ADDR {
            self.memory.remove(&offset);
        }
    }

    fn read_word(&self, offset: usize) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = *self.memory.get(&offset.checked_add(i)?)?;
        }
        Some(out)
    }

    fn read_selector4(&self, offset: usize) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = *self.memory.get(&offset.checked_add(i)?)?;
        }
        Some(out)
    }
}

fn word_from_usize(value: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&(value as u64).to_be_bytes());
    word
}

fn word_as_usize(word: &[u8; 32]) -> Option<usize> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    usize::try_from(u64::from_be_bytes(tail)).ok()
}

fn add_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn sub_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn bitwise_words(a: &[u8; 32], b: &[u8; 32], op: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = match op {
            0x16 => a[i] & b[i],
            0x17 => a[i] | b[i],
            _ => a[i] ^ b[i],
        };
    }
    out
}

fn shl_word(value: &[u8; 32], shift: usize) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(src) = i.checked_add(byte_shift).filter(|&s| s < 32) else {
            continue;
        };
        let mut byte = value[src] << bit_shift;
        if bit_shift != 0
            && let Some(&next) = value.get(src + 1)
        {
            byte |= next >> (8 - bit_shift);
        }
        *slot = byte;
    }
    out
}

fn shr_word(value: &[u8; 32], shift: usize) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(src) = i.checked_sub(byte_shift) else {
            continue;
        };
        let mut byte = value[src] >> bit_shift;
        if bit_shift != 0 && src > 0 {
            byte |= value[src - 1] << (8 - bit_shift);
        }
        *slot = byte;
    }
    out
}

fn is_zero_word(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
}

fn simulate_block_for_sinks(
    slice: &[Instruction],
    topics: &mut BTreeSet<String>,
    revert_selectors: &mut BTreeSet<[u8; 4]>,
) {
    let mut state = BlockState::default();
    for insn in slice {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => state.push_const(word_from_usize(0)),
            0x60..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                state.push_const(word);
            }
            0x80..=0x8f => {
                let depth = usize::from(byte - 0x80);
                let value = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    StackValue::Unknown
                };
                state.push(value);
            }
            0x90..=0x9f => {
                let depth = usize::from(byte - 0x90 + 1);
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                state.pop();
            }
            0x01 | 0x03 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                let a = state.pop();
                let b = state.pop();
                let result = match (a, b) {
                    (StackValue::Const(a), StackValue::Const(b)) => {
                        let word = match byte {
                            0x01 => add_words(&a, &b),
                            0x03 => sub_words(&a, &b),
                            0x16..=0x18 => bitwise_words(&a, &b, byte),
                            0x1b => word_as_usize(&a)
                                .map(|shift| shl_word(&b, shift))
                                .unwrap_or([0u8; 32]),
                            0x1c => word_as_usize(&a)
                                .map(|shift| shr_word(&b, shift))
                                .unwrap_or([0u8; 32]),
                            _ => [0u8; 32],
                        };
                        StackValue::Const(word)
                    }
                    _ => StackValue::Unknown,
                };
                state.push(result);
            }
            0x15 => {
                let value = state.pop();
                let result = match value {
                    StackValue::Const(word) => {
                        StackValue::Const(word_from_usize(usize::from(is_zero_word(&word))))
                    }
                    StackValue::Unknown => StackValue::Unknown,
                };
                state.push(result);
            }
            0x14 => {
                let a = state.pop();
                let b = state.pop();
                let result = match (a, b) {
                    (StackValue::Const(a), StackValue::Const(b)) => {
                        StackValue::Const(word_from_usize(usize::from(a == b)))
                    }
                    _ => StackValue::Unknown,
                };
                state.push(result);
            }
            0x52 => {
                let offset = state.pop();
                let value = state.pop();
                match offset {
                    StackValue::Const(word) => {
                        if let Some(offset) = word_as_usize(&word) {
                            if offset <= MAX_TRACKED_MEM_ADDR {
                                match value {
                                    StackValue::Const(value) => {
                                        state.write_word(offset, &value);
                                    }
                                    StackValue::Unknown => state.invalidate_word(offset),
                                }
                            }
                        } else {
                            state.memory.clear();
                        }
                    }
                    StackValue::Unknown => state.memory.clear(),
                }
            }
            0x53 => {
                let offset = state.pop();
                let value = state.pop();
                match offset {
                    StackValue::Const(word) => {
                        if let Some(offset) = word_as_usize(&word) {
                            match value {
                                StackValue::Const(value) => {
                                    state.write_byte(offset, value[31]);
                                }
                                StackValue::Unknown => state.invalidate_byte(offset),
                            }
                        } else {
                            state.memory.clear();
                        }
                    }
                    StackValue::Unknown => state.memory.clear(),
                }
            }
            0x51 => {
                let offset = state.pop();
                let result = match offset {
                    StackValue::Const(word) => word_as_usize(&word)
                        .and_then(|offset| state.read_word(offset))
                        .map(StackValue::Const)
                        .unwrap_or(StackValue::Unknown),
                    StackValue::Unknown => StackValue::Unknown,
                };
                state.push(result);
            }
            0xa0 => {
                // LOG0 consumes only offset and size; it has zero topics.
                state.pop();
                state.pop();
            }
            0xa1..=0xa4 => {
                // LOG1..LOG4(offset, size, topic0, [topic1..])
                let arity = usize::from(byte - 0xa0);
                state.pop(); // offset
                state.pop(); // size
                let topic0 = state.pop();
                for _ in 1..arity {
                    state.pop();
                }
                if let StackValue::Const(word) = topic0
                    && !is_bitmask(&word)
                {
                    topics.insert(hex32(word));
                }
            }
            0xfd => {
                // REVERT(offset, size): only a non-empty buffer (>= 4 bytes) that was
                // actually populated with memory writes in this block can encode an error.
                let offset = state.pop();
                let size = state.pop();
                if let (StackValue::Const(off_word), StackValue::Const(size_word)) = (offset, size)
                    && let (Some(offset), Some(size)) =
                        (word_as_usize(&off_word), word_as_usize(&size_word))
                    && size >= 4
                    && offset <= MAX_TRACKED_MEM_ADDR
                    && let Some(selector) = state.read_selector4(offset)
                {
                    revert_selectors.insert(selector);
                }
            }
            0x37 | 0x39 | 0x3e | 0x5e | 0xf1 | 0xf2 | 0xf4 | 0xfa => {
                // Memory-overwriting copies/calls invalidate tracked bytes conservatively.
                for _ in 0..insn.opcode.inputs {
                    state.pop();
                }
                state.memory.clear();
                for _ in 0..insn.opcode.outputs {
                    state.push(StackValue::Unknown);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    state.push(StackValue::Unknown);
                }
            }
        }
    }
}

fn extract_reachable_sinks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> (BTreeSet<String>, BTreeSet<[u8; 4]>) {
    let mut topics = BTreeSet::new();
    let mut revert_selectors = BTreeSet::new();
    for block_pc in reachable_blocks(cfg) {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        simulate_block_for_sinks(slice, &mut topics, &mut revert_selectors);
    }
    (topics, revert_selectors)
}

fn extract_reachable_event_topics(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeSet<String> {
    extract_reachable_sinks(insns, cfg).0
}

fn extract_reachable_revert_selectors(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeSet<[u8; 4]> {
    extract_reachable_sinks(insns, cfg).1
}

fn extract_reachable_custom_errors(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeSet<String> {
    extract_reachable_revert_selectors(insns, cfg)
        .into_iter()
        .filter(|selector| !is_builtin_revert_selector(*selector))
        .map(hex4)
        .collect()
}

// ---------------------------------------------------------------------------
// NaN-safe scoring & canonical JSON scorecard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SetMetrics {
    ground_truth: usize,
    predicted: usize,
    true_positives: usize,
    precision: f64,
    recall: f64,
    f1: f64,
}

fn set_metrics(ground_truth: &BTreeSet<String>, predicted: &BTreeSet<String>) -> SetMetrics {
    let tp = ground_truth.intersection(predicted).count();
    let both_empty = ground_truth.is_empty() && predicted.is_empty();
    let one_empty = ground_truth.is_empty() || predicted.is_empty();

    let precision = if both_empty {
        1.0
    } else if predicted.is_empty() {
        0.0
    } else {
        tp as f64 / predicted.len() as f64
    };
    let recall = if both_empty {
        1.0
    } else if ground_truth.is_empty() {
        0.0
    } else {
        tp as f64 / ground_truth.len() as f64
    };
    let f1 = if both_empty {
        1.0
    } else if one_empty || precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };

    SetMetrics {
        ground_truth: ground_truth.len(),
        predicted: predicted.len(),
        true_positives: tp,
        precision,
        recall,
        f1,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct AggregateReport {
    selector_macro_f1: f64,
    selector_precision_macro: f64,
    selector_recall_macro: f64,
    event_topic_macro_f1: f64,
    event_topic_recall: f64,
    event_topic_precision: f64,
    custom_error_recovery_rate: f64,
    custom_error_macro_f1: f64,
    proxy_classification_accuracy: f64,
    fallback_classification_accuracy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct FamilySummary {
    family: String,
    contract_count: usize,
    selector_macro_f1: f64,
    event_topic_macro_f1: f64,
    event_topic_recall: f64,
    custom_error_recovery_rate: f64,
    custom_error_macro_f1: f64,
    proxy_classification_accuracy: f64,
    fallback_classification_accuracy: f64,
    all_contracts_perfect: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ContractReport {
    id: String,
    family: String,
    title: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    selector: SetMetrics,
    event_topic: SetMetrics,
    custom_error: SetMetrics,
    expected_proxy: String,
    actual_proxy: String,
    proxy_correct: bool,
    expected_fallback: bool,
    actual_fallback: bool,
    fallback_correct: bool,
    metadata_compiler: Option<String>,
    expected_metadata_compiler: Option<String>,
    metadata_correct: bool,
    recovered_selectors: Vec<String>,
    recovered_event_topics: Vec<String>,
    recovered_custom_errors: Vec<String>,
    latency_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct LatencyReport {
    total_ms: f64,
    mean_ms: f64,
    p95_ms: f64,
    max_ms: f64,
    budget_ms: f64,
    within_budget: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct BenchmarkScorecard {
    schema: String,
    deterministic: bool,
    contract_count: usize,
    family_count: usize,
    aggregate: AggregateReport,
    families: Vec<FamilySummary>,
    contracts: Vec<ContractReport>,
    latency: Option<LatencyReport>,
}

fn evaluate_contract(spec: &ContractSpec, measure_latency: bool) -> ContractReport {
    let code = build_contract_bytecode(spec);
    let start = Instant::now();
    let (analysis, insns, cfg) = analyze(&code);
    let recovered_events = extract_reachable_event_topics(&insns, &cfg);
    let recovered_errors = extract_reachable_custom_errors(&insns, &cfg);
    let elapsed_us = start.elapsed().as_micros() as u64;

    let truth = ground_truth(spec);
    let recovered_selectors: BTreeSet<String> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();

    let selector = set_metrics(&truth.selectors, &recovered_selectors);
    let event_topic = set_metrics(&truth.event_topics, &recovered_events);
    let custom_error = set_metrics(&truth.custom_errors, &recovered_errors);
    let proxy_correct = spec.expected_proxy.matches(&analysis.proxy.kind);
    let fallback_correct = analysis.dispatch.has_fallback_or_receive == spec.expected_fallback;
    let metadata_compiler = analysis.metadata.and_then(|m| m.compiler);
    let metadata_correct = metadata_compiler.as_deref() == spec.expected_metadata_compiler;

    ContractReport {
        id: spec.id.to_string(),
        family: spec.family.to_string(),
        title: spec.title.to_string(),
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        instruction_count: analysis.instruction_count,
        block_count: analysis.block_count,
        selector,
        event_topic,
        custom_error,
        expected_proxy: spec.expected_proxy.as_str().to_string(),
        actual_proxy: proxy_kind_name(&analysis.proxy.kind).to_string(),
        proxy_correct,
        expected_fallback: spec.expected_fallback,
        actual_fallback: analysis.dispatch.has_fallback_or_receive,
        fallback_correct,
        metadata_compiler,
        expected_metadata_compiler: spec.expected_metadata_compiler.map(str::to_string),
        metadata_correct,
        recovered_selectors: recovered_selectors.into_iter().collect(),
        recovered_event_topics: recovered_events.into_iter().collect(),
        recovered_custom_errors: recovered_errors.into_iter().collect(),
        latency_us: measure_latency.then_some(elapsed_us),
    }
}

fn mean_of_i64(values: &[f64]) -> f64 {
    let mut sum = 0.0;
    let mut count = 0usize;
    for &value in values {
        if value.is_finite() {
            sum += value;
            count += 1;
        }
    }
    if count == 0 { 0.0 } else { sum / count as f64 }
}

fn summarize_group(reports: &[&ContractReport]) -> (f64, f64, f64, f64, f64, f64, f64, bool) {
    if reports.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, false);
    }

    let selector_macro_f1 = mean_of_i64(&reports.iter().map(|r| r.selector.f1).collect::<Vec<_>>());
    let event_topic_macro_f1 =
        mean_of_i64(&reports.iter().map(|r| r.event_topic.f1).collect::<Vec<_>>());
    let event_topic_recall = mean_of_i64(
        &reports
            .iter()
            .map(|r| r.event_topic.recall)
            .collect::<Vec<_>>(),
    );
    let custom_error_macro_f1 = mean_of_i64(
        &reports
            .iter()
            .map(|r| r.custom_error.f1)
            .collect::<Vec<_>>(),
    );

    let total_gt_errors: usize = reports.iter().map(|r| r.custom_error.ground_truth).sum();
    let total_tp_errors: usize = reports.iter().map(|r| r.custom_error.true_positives).sum();
    let custom_error_recovery_rate = if total_gt_errors == 0 {
        1.0
    } else {
        total_tp_errors as f64 / total_gt_errors as f64
    };

    let proxy_classification_accuracy =
        reports.iter().filter(|r| r.proxy_correct).count() as f64 / reports.len() as f64;
    let fallback_classification_accuracy =
        reports.iter().filter(|r| r.fallback_correct).count() as f64 / reports.len() as f64;
    let all_perfect = reports.iter().all(|r| {
        r.selector.f1 == 1.0
            && r.event_topic.f1 == 1.0
            && r.custom_error.f1 == 1.0
            && r.proxy_correct
            && r.fallback_correct
            && r.metadata_correct
    });

    (
        selector_macro_f1,
        event_topic_macro_f1,
        event_topic_recall,
        custom_error_macro_f1,
        custom_error_recovery_rate,
        proxy_classification_accuracy,
        fallback_classification_accuracy,
        all_perfect,
    )
}

fn p95(values: &[f64]) -> f64 {
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return 0.0;
    }
    sorted.sort_by(f64::total_cmp);
    let idx = ((sorted.len() as f64 * 0.95).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn run_benchmark(specs: &[ContractSpec], measure_latency: bool) -> BenchmarkScorecard {
    let mut reports: Vec<ContractReport> = specs
        .iter()
        .map(|spec| evaluate_contract(spec, measure_latency))
        .collect();
    reports.sort_by(|a, b| a.id.cmp(&b.id));

    let report_refs: Vec<&ContractReport> = reports.iter().collect();
    let (
        selector_macro_f1,
        event_topic_macro_f1,
        event_topic_recall,
        custom_error_macro_f1,
        custom_error_recovery_rate,
        proxy_classification_accuracy,
        fallback_classification_accuracy,
        _,
    ) = summarize_group(&report_refs);

    let selector_precision_macro = mean_of_i64(
        &reports
            .iter()
            .map(|r| r.selector.precision)
            .collect::<Vec<_>>(),
    );
    let selector_recall_macro = mean_of_i64(
        &reports
            .iter()
            .map(|r| r.selector.recall)
            .collect::<Vec<_>>(),
    );
    let event_topic_precision = mean_of_i64(
        &reports
            .iter()
            .map(|r| r.event_topic.precision)
            .collect::<Vec<_>>(),
    );

    let family_names: BTreeSet<String> = reports.iter().map(|r| r.family.clone()).collect();
    let mut families = Vec::new();
    for family in family_names {
        let members: Vec<&ContractReport> = reports.iter().filter(|r| r.family == family).collect();
        let (sel_f1, ev_f1, ev_recall, err_f1, err_recovery, proxy_acc, fallback_acc, all_perfect) =
            summarize_group(&members);
        families.push(FamilySummary {
            family,
            contract_count: members.len(),
            selector_macro_f1: sel_f1,
            event_topic_macro_f1: ev_f1,
            event_topic_recall: ev_recall,
            custom_error_recovery_rate: err_recovery,
            custom_error_macro_f1: err_f1,
            proxy_classification_accuracy: proxy_acc,
            fallback_classification_accuracy: fallback_acc,
            all_contracts_perfect: all_perfect,
        });
    }

    let latency = if measure_latency {
        let contract_ms: Vec<f64> = reports
            .iter()
            .map(|r| r.latency_us.unwrap_or(0) as f64 / 1000.0)
            .collect();
        let total_ms = contract_ms.iter().sum::<f64>();
        let max_ms = contract_ms.iter().copied().fold(0.0_f64, f64::max);
        let p95_ms = p95(&contract_ms);
        Some(LatencyReport {
            total_ms,
            mean_ms: mean_of_i64(&contract_ms),
            p95_ms,
            max_ms,
            budget_ms: 2000.0,
            within_budget: total_ms < 2000.0 && max_ms < 2000.0,
        })
    } else {
        None
    };

    BenchmarkScorecard {
        schema: "evm-atlas.stage3.40-contract-abi-benchmark.v1".to_string(),
        deterministic: !measure_latency,
        contract_count: reports.len(),
        family_count: families.len(),
        aggregate: AggregateReport {
            selector_macro_f1,
            selector_precision_macro,
            selector_recall_macro,
            event_topic_macro_f1,
            event_topic_recall,
            event_topic_precision,
            custom_error_recovery_rate,
            custom_error_macro_f1,
            proxy_classification_accuracy,
            fallback_classification_accuracy,
        },
        families,
        contracts: reports,
        latency,
    }
}

fn canonical_json(scorecard: &BenchmarkScorecard) -> String {
    serde_json::to_string(scorecard).expect("scorecard serializes")
}

fn deterministic_shuffle(specs: &mut [ContractSpec], seed: u64) {
    let mut state = seed;
    for i in (1..specs.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = (state as usize) % (i + 1);
        specs.swap(i, j);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak256_matches_known_vectors() {
    assert_eq!(
        hex32(keccak256(b"")),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex32(keccak256(b"abc")),
        "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(
        hex4(selector_for("transfer(address,uint256)")),
        "0xa9059cbb"
    );
    assert_eq!(
        hex32(event_topic_for("Transfer(address,address,uint256)")),
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    assert_eq!(hex4(selector_for("Error(string)")), "0x08c379a0");
    assert_eq!(selector_for("Error(string)"), BUILTIN_ERROR_STRING_SELECTOR);
    assert_eq!(hex4(selector_for("Panic(uint256)")), "0x4e487b71");
    assert_eq!(selector_for("Panic(uint256)"), BUILTIN_PANIC_SELECTOR);
}

#[test]
fn protocol_dictionary_has_zero_hash_collisions() {
    let specs = contract_specs();
    let mut by_hash: BTreeMap<String, String> = BTreeMap::new();
    let mut selector_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut topic_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut error_hashes: BTreeMap<String, String> = BTreeMap::new();

    for spec in &specs {
        for sig in spec.functions {
            let h = hex4(selector_for(sig));
            if let Some(existing) = by_hash.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(
                    existing, *sig,
                    "selector collision between {existing} and {sig}"
                );
            }
            if let Some(existing) = selector_hashes.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(existing, *sig, "selector collision: {existing} vs {sig}");
            }
        }
        for sig in spec.events {
            let h = hex32(event_topic_for(sig));
            if let Some(existing) = by_hash.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(
                    existing, *sig,
                    "topic collision between {existing} and {sig}"
                );
            }
            if let Some(existing) = topic_hashes.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(existing, *sig, "topic collision: {existing} vs {sig}");
            }
        }
        for sig in spec.errors {
            let h = hex4(selector_for(sig));
            if let Some(existing) = by_hash.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(
                    existing, *sig,
                    "error hash collision between {existing} and {sig}"
                );
            }
            if let Some(existing) = error_hashes.insert(h.clone(), (*sig).to_string()) {
                assert_eq!(
                    existing, *sig,
                    "error selector collision: {existing} vs {sig}"
                );
            }
        }
    }
    assert!(!selector_hashes.is_empty());
    assert!(!topic_hashes.is_empty());
    assert!(!error_hashes.is_empty());
}

#[test]
fn corpus_has_forty_contracts_across_ten_families() {
    let specs = contract_specs();
    assert_eq!(specs.len(), 40);
    let mut per_family: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for spec in &specs {
        assert!(ids.insert(spec.id), "duplicate contract id {}", spec.id);
        *per_family.entry(spec.family).or_default() += 1;
    }
    assert_eq!(per_family.len(), 10);
    for family in FAMILIES {
        assert_eq!(
            per_family.get(family).copied().unwrap_or(0),
            4,
            "family {family} must have four contracts"
        );
    }
    let ground_truths: Vec<GroundTruth> = specs.iter().map(ground_truth).collect();
    for truth in &ground_truths {
        for err in &truth.custom_errors {
            assert!(
                !truth.selectors.contains(err),
                "error/selector collision in fixture"
            );
            assert!(
                err != &hex4(BUILTIN_ERROR_STRING_SELECTOR) && err != &hex4(BUILTIN_PANIC_SELECTOR),
                "built-in revert selectors must not be listed as custom errors"
            );
        }
    }
}

#[test]
fn all_forty_fixture_bytecodes_are_distinct() {
    let specs = contract_specs();
    let mut hashes = BTreeSet::new();
    for spec in &specs {
        let code = build_contract_bytecode(spec);
        let hash = hex32(keccak256(&code));
        assert!(
            hashes.insert(hash),
            "fixture {} shares bytecode with another contract",
            spec.id
        );
    }
    assert_eq!(hashes.len(), 40);
}

#[test]
fn computed_eip1967_slot_matches_proxy_analyzer_constant() {
    assert_eq!(
        hex32(eip1967_slot("eip1967.proxy.implementation")),
        "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    );
    assert_eq!(hex4(selector_for("facets()")), "0x7a0ed627");
}

#[test]
fn nan_safe_set_metrics_edge_cases() {
    let empty = BTreeSet::new();
    let m = set_metrics(&empty, &empty);
    assert_eq!(m.precision, 1.0);
    assert_eq!(m.recall, 1.0);
    assert_eq!(m.f1, 1.0);
    assert!(!m.f1.is_nan());

    let some: BTreeSet<String> = ["0x11111111".to_string()].into_iter().collect();
    let only_gt = set_metrics(&some, &empty);
    assert_eq!(only_gt.precision, 0.0);
    assert_eq!(only_gt.recall, 0.0);
    assert_eq!(only_gt.f1, 0.0);
    assert!(!only_gt.f1.is_nan());

    let only_pred = set_metrics(&empty, &some);
    assert_eq!(only_pred.precision, 0.0);
    assert_eq!(only_pred.recall, 0.0);
    assert_eq!(only_pred.f1, 0.0);
    assert!(!only_pred.f1.is_nan());

    let partial_pred: BTreeSet<String> = ["0x11111111".to_string(), "0x22222222".to_string()]
        .into_iter()
        .collect();
    let partial = set_metrics(&some, &partial_pred);
    assert_eq!(partial.true_positives, 1);
    assert_eq!(partial.precision, 0.5);
    assert_eq!(partial.recall, 1.0);
    assert!((partial.f1 - (2.0 / 3.0)).abs() < 1e-12);
}

fn assert_family_perfect(family: &str) -> BenchmarkScorecard {
    let specs: Vec<ContractSpec> = contract_specs()
        .into_iter()
        .filter(|spec| spec.family == family)
        .collect();
    assert_eq!(specs.len(), 4, "family {family}");
    let scorecard = run_benchmark(&specs, false);
    assert_eq!(scorecard.contracts.len(), 4);
    for report in &scorecard.contracts {
        assert_eq!(
            report.selector.f1, 1.0,
            "{} selector mismatch: predicted {:?}",
            report.id, report.recovered_selectors
        );
        assert_eq!(
            report.event_topic.f1, 1.0,
            "{} event mismatch: predicted {:?}",
            report.id, report.recovered_event_topics
        );
        assert_eq!(
            report.custom_error.f1, 1.0,
            "{} error mismatch: predicted {:?}",
            report.id, report.recovered_custom_errors
        );
        assert!(
            report.proxy_correct,
            "{} proxy expected {} actual {}",
            report.id, report.expected_proxy, report.actual_proxy
        );
        assert!(
            report.fallback_correct,
            "{} fallback expected {} actual {}",
            report.id, report.expected_fallback, report.actual_fallback
        );
        assert!(
            report.metadata_correct,
            "{} metadata expected {:?} actual {:?}",
            report.id, report.expected_metadata_compiler, report.metadata_compiler
        );
    }
    scorecard
}

#[test]
fn family_tokens_scores_perfectly() {
    let scorecard = assert_family_perfect("tokens");
    assert_eq!(scorecard.aggregate.selector_macro_f1, 1.0);
}

#[test]
fn family_vaults_yield_scores_perfectly() {
    let scorecard = assert_family_perfect("vaults_yield");
    assert_eq!(scorecard.aggregate.custom_error_recovery_rate, 1.0);
}

#[test]
fn family_dex_amms_scores_perfectly() {
    let scorecard = assert_family_perfect("dex_amms");
    assert_eq!(scorecard.aggregate.event_topic_macro_f1, 1.0);
}

#[test]
fn family_lending_cdps_scores_perfectly() {
    let scorecard = assert_family_perfect("lending_cdps");
    assert_eq!(scorecard.aggregate.proxy_classification_accuracy, 1.0);
}

#[test]
fn family_proxies_upgrades_scores_perfectly() {
    let scorecard = assert_family_perfect("proxies_upgrades");
    let kinds: BTreeMap<String, String> = scorecard
        .contracts
        .iter()
        .map(|c| (c.id.clone(), c.actual_proxy.clone()))
        .collect();
    assert_eq!(
        kinds.get("eip1967_transparent_proxy").map(String::as_str),
        Some("eip1967_transparent_or_uups")
    );
    assert_eq!(
        kinds.get("eip1167_minimal_clone").map(String::as_str),
        Some("eip1167_minimal_proxy")
    );
    assert_eq!(
        kinds.get("eip2535_diamond").map(String::as_str),
        Some("eip2535_diamond")
    );
}

#[test]
fn family_aa_meta_tx_scores_perfectly() {
    let scorecard = assert_family_perfect("aa_meta_tx");
    let eip7702 = scorecard
        .contracts
        .iter()
        .find(|c| c.id == "eip7702_smart_eoa_delegate")
        .expect("eip7702 fixture present");
    assert_eq!(eip7702.actual_proxy, "eip7702_delegation");
    assert_eq!(eip7702.selector.f1, 1.0);
    assert_eq!(eip7702.selector.ground_truth, 0);
    assert_eq!(eip7702.selector.predicted, 0);
}

#[test]
fn family_governance_multisig_scores_perfectly() {
    assert_family_perfect("governance_multisig");
}

#[test]
fn family_bridges_oracles_scores_perfectly() {
    assert_family_perfect("bridges_oracles");
}

#[test]
fn family_nft_markets_auctions_scores_perfectly() {
    assert_family_perfect("nft_markets_auctions");
}

#[test]
fn family_compilers_adversarial_scores_perfectly() {
    let scorecard = assert_family_perfect("compilers_adversarial");
    assert_eq!(scorecard.aggregate.selector_macro_f1, 1.0);
}

#[test]
fn binary_search_dispatcher_recovers_all_thirty_two_selectors() {
    let specs = contract_specs();
    let spec = specs
        .iter()
        .find(|s| s.id == "binary_search_32_selector")
        .expect("binary search fixture");
    let report = evaluate_contract(spec, false);
    assert_eq!(report.recovered_selectors.len(), 32);
    assert_eq!(report.selector.ground_truth, 32);
    assert_eq!(report.selector.predicted, 32);
    assert_eq!(report.selector.true_positives, 32);
    assert_eq!(report.selector.f1, 1.0);
}

#[test]
fn cbor_data_section_decoy_is_ignored_by_reachable_extraction() {
    let specs = contract_specs();
    let spec = specs
        .iter()
        .find(|s| s.id == "cbor_data_decoy_malformed")
        .expect("decoy fixture");
    let code = build_contract_bytecode(spec);
    let (analysis, insns, cfg) = analyze(&code);
    assert!(
        analysis.metadata.is_none(),
        "malformed trailer must not parse"
    );
    let recovered_events = extract_reachable_event_topics(&insns, &cfg);
    let recovered_errors = extract_reachable_custom_errors(&insns, &cfg);
    assert!(!recovered_events.contains(&hex32(decoy_topic())));
    assert!(!recovered_errors.contains(&hex4(decoy_error())));
    let truth = ground_truth(spec);
    assert_eq!(recovered_events, truth.event_topics);
    assert_eq!(recovered_errors, truth.custom_errors);
}

#[test]
fn malformed_trailer_bytes_are_not_stripped_as_metadata() {
    let specs = contract_specs();
    let spec = specs
        .iter()
        .find(|s| s.id == "cbor_data_decoy_malformed")
        .expect("decoy fixture");
    let code = build_contract_bytecode(spec);
    let (analysis, _, _) = analyze(&code);
    assert!(analysis.metadata.is_none());
    assert_eq!(analysis.exec_len, analysis.raw_len);
}

#[test]
fn vyper_post_cbor_immutables_metadata_is_recovered() {
    let specs = contract_specs();
    let spec = specs
        .iter()
        .find(|s| s.id == "vyper_04_post_cbor_immutables")
        .expect("vyper fixture");
    let code = build_contract_bytecode(spec);
    let (analysis, _, _) = analyze(&code);
    let metadata = analysis.metadata.expect("vyper metadata");
    assert_eq!(metadata.compiler.as_deref(), Some("vyper"));
    assert!(
        analysis.exec_len < analysis.raw_len,
        "executable slice should exclude CBOR plus immutables"
    );
    assert_eq!(analysis.raw_len - analysis.exec_len, metadata.tail_len);
}

#[test]
fn via_ir_cancun_opcodes_are_present_and_selectors_recovered() {
    let specs = contract_specs();
    let spec = specs
        .iter()
        .find(|s| s.id == "solidity_via_ir_cancun")
        .expect("cancun fixture");
    let code = build_contract_bytecode(spec);
    let (analysis, insns, _) = analyze(&code);
    let bytes: BTreeSet<u8> = insns.iter().map(|i| i.opcode.byte).collect();
    assert!(bytes.contains(&0x5c), "TLOAD present");
    assert!(bytes.contains(&0x5d), "TSTORE present");
    assert!(bytes.contains(&0x5f), "PUSH0 present");
    assert_eq!(analysis.dispatch.functions.len(), spec.functions.len());
}

#[test]
fn minimal_clone_and_eip7702_fixtures_are_classified_without_panics() {
    let specs = contract_specs();
    let clone_spec = specs
        .iter()
        .find(|s| s.id == "eip1167_minimal_clone")
        .unwrap();
    let delegate_spec = specs
        .iter()
        .find(|s| s.id == "eip7702_smart_eoa_delegate")
        .unwrap();
    let clone_report = evaluate_contract(clone_spec, false);
    let delegate_report = evaluate_contract(delegate_spec, false);
    assert_eq!(clone_report.actual_proxy, "eip1167_minimal_proxy");
    assert_eq!(delegate_report.actual_proxy, "eip7702_delegation");
    assert_eq!(clone_report.raw_len, 45);
    assert_eq!(delegate_report.raw_len, 23);
    assert_eq!(clone_report.selector.f1, 1.0);
    assert_eq!(delegate_report.selector.f1, 1.0);
}

#[test]
fn log_arity_one_through_four_are_exercised() {
    let specs = contract_specs();
    let mut arities = BTreeSet::new();
    for spec in &specs {
        if spec.functions.is_empty() || spec.events.is_empty() {
            continue;
        }
        let code = build_contract_bytecode(spec);
        let (_, insns, cfg) = analyze(&code);
        for block_pc in reachable_blocks(&cfg) {
            if let Some(block) = cfg.blocks.get(&block_pc) {
                for insn in &insns[block.insn_start..block.insn_end] {
                    if (0xa1..=0xa4).contains(&insn.opcode.byte) {
                        arities.insert(insn.opcode.byte - 0xa0);
                    }
                }
            }
        }
    }
    assert_eq!(arities, [1, 2, 3, 4].into_iter().collect());
}

#[test]
fn unreachable_log_and_revert_decoy_helpers_are_filtered() {
    // Tiny handcrafted program: reachable LOG1 + reachable custom error via JUMP,
    // followed by an unreachable block after REVERT.
    let reachable_topic = event_topic_for("ReachableEvent(uint256)");
    let reachable_error = selector_for("ReachableError(uint256)");
    let hidden_topic = event_topic_for("HiddenEvent(uint256)");
    let hidden_error = selector_for("HiddenError(uint256)");

    let mut a = Assembler::new();
    let ok = a.new_label();
    let after_revert = a.new_label();
    // Direct reachable event.
    emit_event_log(&mut a, "ReachableEvent(uint256)", 1);
    // Conditional error branch.
    a.push1(0x00);
    a.op(0x35);
    a.op(0x15);
    a.push2_label(after_revert);
    a.op(0x57);
    emit_error_revert(&mut a, reachable_error);
    a.bind(after_revert);
    a.op(0x5b);
    a.push2_label(ok);
    a.op(0x56);
    // Unreachable decoy after unconditional jump but before ok target.
    let hidden_label = a.new_label();
    a.bind(hidden_label);
    emit_event_log(&mut a, "HiddenEvent(uint256)", 1);
    emit_error_revert(&mut a, hidden_error);
    a.bind(ok);
    a.op(0x5b);
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let events = extract_reachable_event_topics(&insns, &cfg);
    let errors = extract_reachable_custom_errors(&insns, &cfg);
    assert!(events.contains(&hex32(reachable_topic)));
    assert!(!events.contains(&hex32(hidden_topic)));
    assert!(errors.contains(&hex4(reachable_error)));
    assert!(!errors.contains(&hex4(hidden_error)));
}

#[test]
fn shuffled_corpus_produces_byte_identical_deterministic_json() {
    let mut forward = contract_specs();
    let mut shuffled = forward.clone();
    deterministic_shuffle(&mut shuffled, 0x270_c0ffee);
    assert_ne!(
        forward.iter().map(|s| s.id).collect::<Vec<_>>(),
        shuffled.iter().map(|s| s.id).collect::<Vec<_>>()
    );

    let score_a = run_benchmark(&forward, false);
    let score_b = run_benchmark(&shuffled, false);
    assert!(score_a.deterministic);
    assert!(score_a.latency.is_none());
    assert_eq!(canonical_json(&score_a), canonical_json(&score_b));
    forward.reverse();
    let score_c = run_benchmark(&forward, false);
    assert_eq!(canonical_json(&score_a), canonical_json(&score_c));
}

#[test]
fn canonical_json_roundtrips_through_serde() {
    let specs: Vec<ContractSpec> = contract_specs()
        .into_iter()
        .filter(|s| s.family == "tokens")
        .collect();
    let scorecard = run_benchmark(&specs, false);
    let json = canonical_json(&scorecard);
    let decoded: BenchmarkScorecard = serde_json::from_str(&json).expect("valid json");
    assert_eq!(decoded, scorecard);
    assert!(json.starts_with("{\"schema\":\"evm-atlas.stage3.40-contract-abi-benchmark.v1\""));
}

#[test]
fn full_forty_contract_benchmark_regression_gate() {
    let specs = contract_specs();
    let scorecard = run_benchmark(&specs, true);
    let agg = &scorecard.aggregate;

    assert_eq!(scorecard.contract_count, 40);
    assert_eq!(scorecard.family_count, 10);
    assert_eq!(scorecard.families.len(), 10);
    assert!(scorecard.families.iter().all(|f| f.contract_count == 4));
    assert!(scorecard.families.iter().all(|f| f.all_contracts_perfect));
    assert_eq!(agg.selector_macro_f1, 1.0);
    assert_eq!(agg.selector_precision_macro, 1.0);
    assert_eq!(agg.selector_recall_macro, 1.0);
    assert_eq!(agg.event_topic_macro_f1, 1.0);
    assert_eq!(agg.event_topic_recall, 1.0);
    assert_eq!(agg.custom_error_recovery_rate, 1.0);
    assert_eq!(agg.custom_error_macro_f1, 1.0);
    assert_eq!(agg.proxy_classification_accuracy, 1.0);
    assert_eq!(agg.fallback_classification_accuracy, 1.0);

    let json = canonical_json(&scorecard);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("canonical json");
    assert_eq!(parsed["contract_count"], 40);
    assert_eq!(parsed["aggregate"]["selector_macro_f1"], 1.0);
    println!("{json}");

    let latency = scorecard.latency.as_ref().expect("latency report");
    assert!(
        latency.within_budget,
        "latency exceeded budget: {latency:?}"
    );
    assert!(latency.total_ms > 0.0);
    assert!(latency.total_ms < 2000.0, "total_ms={}", latency.total_ms);
    assert!(latency.max_ms < 2000.0, "max_ms={}", latency.max_ms);
    assert!(latency.p95_ms <= latency.max_ms);
    assert!(latency.mean_ms > 0.0);
}

#[test]
fn push32_eip1967_slot_is_not_leaked_as_log_topic() {
    let slot = eip1967_slot("eip1967.proxy.implementation");
    let real_topic = event_topic_for("ProxyUpgraded(address)");
    let mut a = Assembler::new();
    // SLOAD of the EIP-1967 implementation slot followed by a LOG1 whose stack is
    // intentionally missing its topic0 operand: the slot must not be borrowed from below.
    a.push32(slot);
    a.op(0x54); // SLOAD
    a.op(0x50); // POP
    a.push1(0x20);
    a.push0();
    a.op(0xa1); // LOG1(offset=0, size=0x20, topic0=<missing/unknown>)
    // Then a valid LOG1 to prove the extractor still finds real consumed topics.
    a.push32(real_topic);
    a.push1(0x20);
    a.push0();
    a.op(0xa1);
    a.op(0x00);
    let code = a.finish();
    let (_, insns, cfg) = analyze(&code);
    let topics = extract_reachable_event_topics(&insns, &cfg);
    assert!(
        !topics.contains(&hex32(slot)),
        "EIP-1967 slot leaked: {topics:?}"
    );
    assert!(topics.contains(&hex32(real_topic)));
    assert_eq!(topics.len(), 1);
}

#[test]
fn log0_zero_topics_is_not_an_event_topic_false_positive() {
    let decoy = event_topic_for("ZeroTopicDecoy(uint256)");
    let mut a = Assembler::new();
    a.push32(decoy);
    a.push1(0x20);
    a.push0();
    a.op(0xa0); // LOG0 consumes offset and size only; it emits zero topics.
    a.op(0x00);
    let code = a.finish();
    let (_, insns, cfg) = analyze(&code);
    let topics = extract_reachable_event_topics(&insns, &cfg);
    assert!(topics.is_empty(), "LOG0 leaked a topic: {topics:?}");
    assert!(!topics.contains(&hex32(decoy)));
}

#[test]
fn bare_revert_zero_size_does_not_extract_stale_memory_error() {
    let stale = selector_for("StaleCustomError(uint256)");
    let mut a = Assembler::new();
    a.push4(stale);
    a.push1(0xe0);
    a.op(0x1b); // SHL(224, stale)
    a.push0();
    a.op(0x52); // MSTORE(0, stale << 224) -> stale selector sits in memory[0..4]
    a.push0(); // size = 0
    a.push0(); // offset = 0
    a.op(0xfd); // bare REVERT(0, 0)
    let code = a.finish();
    let (_, insns, cfg) = analyze(&code);
    let reverts = extract_reachable_revert_selectors(&insns, &cfg);
    assert!(
        reverts.is_empty(),
        "stale memory leaked on REVERT(0, 0): {reverts:?}"
    );
    let custom = extract_reachable_custom_errors(&insns, &cfg);
    assert!(custom.is_empty());
}

#[test]
fn custom_error_from_mstore_offset_minus_28_push4_is_extracted() {
    let error = selector_for("OffsetAdjustedError(uint256)");
    let revert_offset = 0x24usize;
    let expected: BTreeSet<String> = [hex4(error)].into_iter().collect();

    // Literal MSTORE(off - 28, PUSH4 sel): selector lands at off.
    let mut a = Assembler::new();
    a.push4(error);
    a.push1((revert_offset - 28) as u8);
    a.op(0x52); // MSTORE(0x08, PUSH4 sel)
    a.push1(0x04);
    a.push1(revert_offset as u8);
    a.op(0xfd); // REVERT(0x24, 4)
    let code = a.finish();
    let (_, insns, cfg) = analyze(&code);
    assert!(extract_reachable_revert_selectors(&insns, &cfg).contains(&error));
    assert_eq!(extract_reachable_custom_errors(&insns, &cfg), expected);

    // Computed off - 28 via PUSH1 28; PUSH1 off; SUB.
    let mut b = Assembler::new();
    b.push4(error);
    b.push1(28);
    b.push1(revert_offset as u8);
    b.op(0x03); // SUB: off - 28
    b.op(0x52);
    b.push1(0x04);
    b.push1(revert_offset as u8);
    b.op(0xfd);
    let code = b.finish();
    let (_, insns, cfg) = analyze(&code);
    assert!(extract_reachable_revert_selectors(&insns, &cfg).contains(&error));
}

#[test]
fn custom_error_from_push32_and_shl_encodings_is_extracted() {
    let error = selector_for("EncodedError(address,uint256)");
    let expected: BTreeSet<String> = [hex4(error)].into_iter().collect();

    // MSTORE(offset, PUSH32 sel || 28 zero bytes).
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&error);
    let mut a = Assembler::new();
    a.push32(word);
    a.push1(0x40);
    a.op(0x52); // MSTORE(0x40, word)
    a.push1(0x04);
    a.push1(0x40);
    a.op(0xfd); // REVERT(0x40, 4)
    let code = a.finish();
    let (_, insns, cfg) = analyze(&code);
    assert_eq!(extract_reachable_custom_errors(&insns, &cfg), expected);

    // MSTORE(offset, SHL(224, sel)) with a larger revert size.
    let mut b = Assembler::new();
    b.push4(error);
    b.push1(0xe0);
    b.op(0x1b); // SHL(224, sel)
    b.push1(0x20);
    b.op(0x52); // MSTORE(0x20, sel << 224)
    b.push1(0x24);
    b.push1(0x20);
    b.op(0xfd); // REVERT(0x20, 0x24)
    let code = b.finish();
    let (_, insns, cfg) = analyze(&code);
    assert_eq!(extract_reachable_custom_errors(&insns, &cfg), expected);
}

#[test]
fn builtin_error_string_and_panic_are_distinguished_from_custom_errors() {
    assert_eq!(hex4(BUILTIN_ERROR_STRING_SELECTOR), "0x08c379a0");
    assert_eq!(hex4(BUILTIN_PANIC_SELECTOR), "0x4e487b71");
    assert_eq!(selector_for("Error(string)"), BUILTIN_ERROR_STRING_SELECTOR);
    assert_eq!(selector_for("Panic(uint256)"), BUILTIN_PANIC_SELECTOR);

    for (signature, builtin) in [
        ("Error(string)", true),
        ("Panic(uint256)", true),
        ("CustomFailure(uint256)", false),
    ] {
        let selector = selector_for(signature);
        let mut a = Assembler::new();
        emit_error_revert(&mut a, selector);
        let code = a.finish();
        let (_, insns, cfg) = analyze(&code);
        let all_reverts = extract_reachable_revert_selectors(&insns, &cfg);
        let custom_errors = extract_reachable_custom_errors(&insns, &cfg);
        assert!(
            all_reverts.contains(&selector),
            "{signature} revert selector was not extracted"
        );
        assert_eq!(is_builtin_revert_selector(selector), builtin, "{signature}");
        if builtin {
            assert!(
                !custom_errors.contains(&hex4(selector)),
                "{signature} leaked into custom errors"
            );
            assert!(custom_errors.is_empty());
        } else {
            assert_eq!(custom_errors.len(), 1);
            assert!(custom_errors.contains(&hex4(selector)));
        }
    }
}

#[test]
fn p95_handles_empty_single_and_forty_values() {
    assert_eq!(p95(&[]), 0.0);
    assert!(p95(&[]).is_finite());
    assert_eq!(p95(&[12.5]), 12.5);

    let values: Vec<f64> = (1..=40).map(|n| n as f64).collect();
    assert_eq!(p95(&values), 38.0);
    let mut reversed = values.clone();
    reversed.reverse();
    assert_eq!(p95(&reversed), 38.0);
    assert!(p95(&[f64::NAN, f64::INFINITY, f64::NEG_INFINITY]).is_finite());
}

#[test]
fn scorer_handles_empty_single_and_forty_element_slices_without_nan() {
    let check_aggregate = |agg: &AggregateReport| {
        for (name, value) in [
            ("selector_macro_f1", agg.selector_macro_f1),
            ("selector_precision_macro", agg.selector_precision_macro),
            ("selector_recall_macro", agg.selector_recall_macro),
            ("event_topic_macro_f1", agg.event_topic_macro_f1),
            ("event_topic_recall", agg.event_topic_recall),
            ("event_topic_precision", agg.event_topic_precision),
            ("custom_error_recovery_rate", agg.custom_error_recovery_rate),
            ("custom_error_macro_f1", agg.custom_error_macro_f1),
            (
                "proxy_classification_accuracy",
                agg.proxy_classification_accuracy,
            ),
            (
                "fallback_classification_accuracy",
                agg.fallback_classification_accuracy,
            ),
        ] {
            assert!(value.is_finite(), "{name} must be finite, got {value}");
        }
    };
    let check_latency = |latency: &LatencyReport| {
        for (name, value) in [
            ("total_ms", latency.total_ms),
            ("mean_ms", latency.mean_ms),
            ("p95_ms", latency.p95_ms),
            ("max_ms", latency.max_ms),
            ("budget_ms", latency.budget_ms),
        ] {
            assert!(value.is_finite(), "{name} must be finite, got {value}");
        }
        assert!(latency.p95_ms <= latency.max_ms || latency.max_ms == 0.0);
    };

    let empty = run_benchmark(&[], false);
    assert_eq!(empty.contract_count, 0);
    assert_eq!(empty.family_count, 0);
    assert!(empty.contracts.is_empty());
    assert!(empty.families.is_empty());
    assert!(empty.latency.is_none());
    check_aggregate(&empty.aggregate);

    let empty_timed = run_benchmark(&[], true);
    check_aggregate(&empty_timed.aggregate);
    let empty_latency = empty_timed.latency.as_ref().expect("empty latency report");
    check_latency(empty_latency);
    assert_eq!(empty_latency.total_ms, 0.0);
    assert_eq!(empty_latency.mean_ms, 0.0);
    assert_eq!(empty_latency.p95_ms, 0.0);
    assert_eq!(empty_latency.max_ms, 0.0);

    let specs = contract_specs();
    let single = run_benchmark(&specs[..1], false);
    assert_eq!(single.contract_count, 1);
    check_aggregate(&single.aggregate);
    assert!(single.families.iter().all(|f| f.contract_count == 1));
    let single_timed = run_benchmark(&specs[..1], true);
    check_aggregate(&single_timed.aggregate);
    check_latency(
        single_timed
            .latency
            .as_ref()
            .expect("single latency report"),
    );

    let full = run_benchmark(&specs, false);
    assert_eq!(full.contract_count, 40);
    assert_eq!(full.family_count, 10);
    check_aggregate(&full.aggregate);
    for family in &full.families {
        for (name, value) in [
            ("selector_macro_f1", family.selector_macro_f1),
            ("event_topic_macro_f1", family.event_topic_macro_f1),
            ("event_topic_recall", family.event_topic_recall),
            (
                "custom_error_recovery_rate",
                family.custom_error_recovery_rate,
            ),
            ("custom_error_macro_f1", family.custom_error_macro_f1),
            (
                "proxy_classification_accuracy",
                family.proxy_classification_accuracy,
            ),
            (
                "fallback_classification_accuracy",
                family.fallback_classification_accuracy,
            ),
        ] {
            assert!(
                value.is_finite(),
                "{} {name} must be finite, got {value}",
                family.family
            );
        }
    }
    let full_timed = run_benchmark(&specs, true);
    check_aggregate(&full_timed.aggregate);
    check_latency(full_timed.latency.as_ref().expect("full latency report"));
}

#[test]
fn corpus_names_titles_bytecodes_unique_and_all_analyzable() {
    let specs = contract_specs();
    let mut names = BTreeSet::new();
    let mut titles = BTreeSet::new();
    let mut codehashes = BTreeSet::new();
    for spec in &specs {
        assert!(names.insert(spec.id), "duplicate contract name {}", spec.id);
        assert!(
            titles.insert(spec.title),
            "duplicate contract title {}",
            spec.title
        );
        let code = build_contract_bytecode(spec);
        let (analysis, insns, cfg) = analyze(&code);
        assert_eq!(analysis.codehash, hex32(keccak256(&code)));
        assert_eq!(analysis.raw_len, code.len());
        assert_eq!(analysis.instruction_count, insns.len());
        assert_eq!(analysis.block_count, cfg.blocks.len());
        assert!(
            codehashes.insert(analysis.codehash),
            "duplicate bytecode for {}",
            spec.id
        );
    }
    assert_eq!(specs.len(), 40);
    assert_eq!(names.len(), 40);
    assert_eq!(titles.len(), 40);
    assert_eq!(codehashes.len(), 40);
}

#[test]
fn json_escapes_special_characters_in_contract_and_family_names() {
    let spec = ContractSpec {
        id: "id\"quote\\backslash\nnewline\ttab",
        family: "family\"quote\\slash\nline\u{00e9}",
        title: "title \"quoted\" \\ path\nnext",
        functions: &[],
        events: &[],
        errors: &[],
        shape: FixtureShape::MinimalClone,
        expected_proxy: ExpectedProxy::Eip1167MinimalProxy,
        expected_fallback: false,
        expected_metadata_compiler: None,
    };
    let scorecard = run_benchmark(std::slice::from_ref(&spec), false);
    let json = canonical_json(&scorecard);
    assert!(!json.contains('\n'));
    assert!(!json.contains('\t'));
    assert!(json.contains("\\\""));
    assert!(json.contains("\\\\"));
    assert!(json.contains("\\n"));
    assert!(json.contains("\\t"));
    let parsed: BenchmarkScorecard = serde_json::from_str(&json).expect("escaped json parses");
    assert_eq!(parsed, scorecard);
    assert_eq!(parsed.contracts[0].id, spec.id);
    assert_eq!(parsed.contracts[0].family, spec.family);
    assert_eq!(parsed.contracts[0].title, spec.title);
    assert_eq!(parsed.families[0].family, spec.family);
}

#[test]
fn adversarial_24kib_bytecode_analysis_stays_under_one_second() {
    let slot = eip1967_slot("eip1967.proxy.implementation");
    let topic = event_topic_for("AdversarialHotPathEvent(uint256)");
    let mut code = Vec::with_capacity(24 * 1024);
    // Repeated reachable SLOAD-of-slot followed by a genuine LOG1 whose topic0 is
    // pushed separately; the storage slot must never be reported as a topic.
    while code.len() + 72 <= 24 * 1024 {
        code.push(0x7f);
        code.extend_from_slice(&slot);
        code.push(0x54); // SLOAD
        code.push(0x50); // POP
        code.push(0x7f);
        code.extend_from_slice(&topic);
        code.push(0x60);
        code.push(0x20);
        code.push(0x5f); // PUSH0 offset
        code.push(0xa1); // LOG1
    }
    code.extend_from_slice(&[0x5b, 0x00, 0xff, 0xff]);
    assert!(code.len() >= 24 * 1024 - 80);
    assert!(code.len() <= 24 * 1024);

    let start = Instant::now();
    let (analysis, insns, cfg) = analyze(&code);
    let topics = extract_reachable_event_topics(&insns, &cfg);
    let errors = extract_reachable_custom_errors(&insns, &cfg);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    let expected: BTreeSet<String> = [hex32(topic)].into_iter().collect();
    assert_eq!(topics, expected);
    assert!(!topics.contains(&hex32(slot)));
    assert!(errors.is_empty());
    assert!(!analysis.codehash.is_empty());
}
